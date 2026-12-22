#!/usr/bin/env python3
"""
Real-Time Visitor Stream, Bot/Human Classifier & IP Intelligence Service
========================================================================
Listens ONLY on 127.0.0.1:18790 and is reverse-proxied under
https://<portal_domain>/live/ (protected by Nginx HTTP Basic Auth + HTTPS).

Capabilities:
  1. Real-time read-only reverse-chunk tailing of all configured site Nginx logs
     (up to 32 MB per query, zero silent truncation with explicit truncation signal).
  2. Strict 4-tier traffic classification aligned with traffic_report.py:
       - human        : real browser GET 200/304 visitor (+ high-intent buyer scoring
                        & disguised-datacenter warning)
       - official_bot : 13 official search & generative AI crawlers (cross-vendor
                        spoofed-UA IPs automatically isolated into scanner)
       - other_bot    : generic crawlers / SEO scrapers / CLI tools
       - scanner      : exploit probes, spoofed-UA scanners & wp-login brute-force
  3. Per-IP visitor session grouping + full page trail + status code badges +
     multi-site cross-site IP correlation (/api/ip-cross-site) + read-only block snippet copy.
  4. Hardened Hybrid IP Intelligence with WAL SQLite + in-memory LRU cache:
       - Offline instant layer: DB-IP City MMDB + DB-IP ASN MMDB + Cloud/DC matcher
       - SSRF-safe HTTPS-only deep check: api.ipquery.io + ipwho.is HTTPS fallback
         + authoritative RIR RDAP (rdap.org) with private-IP redirect blocking.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime as dt
import gzip
import html
import io
import ipaddress
import json
import os
import re
import signal
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, OrderedDict, defaultdict, deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

try:
    import maxminddb  # type: ignore
except ImportError:
    maxminddb = None

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import config_loader
    import multi_site_dashboard as msd
    import traffic_report as rep
    NTP_VERSION = "1.3.1"
else:
    from . import __version__ as NTP_VERSION
    from . import config_loader
    from . import multi_site_dashboard as msd
    from . import traffic_report as rep


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18790
DEFAULT_ASN_DB = "/opt/nginx-traffic-pulse/data/dbip-asn-lite.mmdb"
DEFAULT_IPINFO_LITE_DB = rep.DEFAULT_IPINFO_LITE_DB
DEFAULT_CACHE_DB = "/var/lib/nginx-traffic-pulse/ip_intel_cache.db"
DEFAULT_TRENDS_DB = msd.DEFAULT_TRENDS_DB
DEFAULT_PAGE_SIZE = 50
ALLOWED_PAGE_SIZES = (50, 100, 200)
MAX_CSV_EXPORT_ROWS = 20000
LIVE_MICRO_CACHE_MAX_ENTRIES = 64
CACHE_TTL_SECONDS = 7 * 86400
CACHE_TTL_RISK_SECONDS = 3 * 86400
PRUNE_INTERVAL_SECONDS = 6 * 3600
MEM_CACHE_MAX_SIZE = 4096
MAX_TAIL_READ_BYTES = 32 * 1024 * 1024  # 32 MB reverse-chunk safety cap
CROSS_SITE_TAIL_BYTES = 32 * 1024 * 1024
LIVE_MICRO_CACHE_TTL = 3.0
FORCE_CHECK_COOLDOWN_SECONDS = 60.0
MAX_FORCED_CHECKS_PER_MINUTE = 20
MAX_CONCURRENT_REQUESTS = 16
REQUEST_SOCKET_TIMEOUT = 15.0
MAX_REDIRECT_HOPS = 3
CHANNEL_FILTER_ALIASES: dict[str, str] = {
    "Social": "Social & Messaging",
    "Referral": "External Referral",
}
_LOG_SCAN_SEM = threading.BoundedSemaphore(2)

DATACENTER_ORG_KEYWORDS = (
    "amazon",
    "aws",
    "google cloud",
    "google llc",
    "microsoft corporation",
    "azure",
    "hetzner",
    "digitalocean",
    "ovh",
    "linode",
    "akamai connected cloud",
    "vultr",
    "choopa",
    "alibaba",
    "aliyun",
    "tencent",
    "huawei cloud",
    "oracle",
    "contabo",
    "cloudflare",
    "leaseweb",
    "m247",
    "datacamp",
    "cdn77",
    "hostinger",
    "ionos",
    "scaleway",
    "upcloud",
    "kamatera",
    "rackspace",
    "softlayer",
    "ibm cloud",
    "zenlayer",
    "ucloud",
    "bandwagon",
    "it7 networks",
    "frantech",
    "buyvm",
    "psychz",
    "quadranet",
    "colocrossing",
    "cogent",
    "serverius",
    "worldstream",
    "netcup",
    "strato",
    "hostwinds",
    "dreamhost",
    "bluehost",
    "siteground",
    "fastly",
    "bunnyway",
    "g-core",
    "gcore",
    "selectel",
    "timeweb",
    "aeza",
    "stark industries",
    "hosting",
    "datacenter",
    "data center",
    "colocation",
    "vps",
    "dedicated server",
    "virtual server",
    "cloud server",
    "web server",
    "cloud computing",
    "cloud hosting",
    "cloud services",
    "cloud infrastructure",
)

EU_MEMBER_CODES = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR",
    "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK",
    "SI", "ES", "SE",
}

# Single-primary-timezone countries for instant offline timezone resolution before deep check.
# Multi-timezone countries (US, CA, RU, AU, BR, MX, ID, KZ) are resolved to their exact city
# IANA timezone by deep_check (ipquery.io / ipwho.is).
SINGLE_TZ_BY_COUNTRY: dict[str, str] = {
    "CN": "Asia/Shanghai",
    "HK": "Asia/Hong_Kong",
    "TW": "Asia/Taipei",
    "MO": "Asia/Macau",
    "SG": "Asia/Singapore",
    "MY": "Asia/Kuala_Lumpur",
    "JP": "Asia/Tokyo",
    "KR": "Asia/Seoul",
    "SA": "Asia/Riyadh",
    "AE": "Asia/Dubai",
    "QA": "Asia/Qatar",
    "KW": "Asia/Kuwait",
    "OM": "Asia/Muscat",
    "BH": "Asia/Bahrain",
    "IQ": "Asia/Baghdad",
    "JO": "Asia/Amman",
    "LB": "Asia/Beirut",
    "EG": "Africa/Cairo",
    "TR": "Europe/Istanbul",
    "IL": "Asia/Jerusalem",
    "IR": "Asia/Tehran",
    "PK": "Asia/Karachi",
    "IN": "Asia/Kolkata",
    "BD": "Asia/Dhaka",
    "TH": "Asia/Bangkok",
    "VN": "Asia/Ho_Chi_Minh",
    "PH": "Asia/Manila",
    "NG": "Africa/Lagos",
    "GH": "Africa/Accra",
    "KE": "Africa/Nairobi",
    "ET": "Africa/Addis_Ababa",
    "TZ": "Africa/Dar_es_Salaam",
    "ZA": "Africa/Johannesburg",
    "MA": "Africa/Casablanca",
    "DZ": "Africa/Algiers",
    "TN": "Africa/Tunis",
    "UZ": "Asia/Tashkent",
    "KG": "Asia/Bishkek",
    "AZ": "Asia/Baku",
    "GE": "Asia/Tbilisi",
    "AM": "Asia/Yerevan",
    "GB": "Europe/London",
    "IE": "Europe/Dublin",
    "DE": "Europe/Berlin",
    "FR": "Europe/Paris",
    "IT": "Europe/Rome",
    "ES": "Europe/Madrid",
    "NL": "Europe/Amsterdam",
    "BE": "Europe/Brussels",
    "PL": "Europe/Warsaw",
    "SE": "Europe/Stockholm",
    "NO": "Europe/Oslo",
    "CH": "Europe/Zurich",
    "AT": "Europe/Vienna",
    "CZ": "Europe/Prague",
    "RO": "Europe/Bucharest",
    "GR": "Europe/Athens",
    "UA": "Europe/Kyiv",
    "BY": "Europe/Minsk",
    "CO": "America/Bogota",
    "PE": "America/Lima",
    "AR": "America/Argentina/Buenos_Aires",
    "NZ": "Pacific/Auckland",
}

# Standard UTC offsets (seconds) used ONLY as fallback when ZoneInfo lacks local tzdata (e.g. Windows).
FALLBACK_TZ_OFFSETS_SEC: dict[str, int] = {
    "UTC": 0,
    "Etc/UTC": 0,
    "Europe/London": 0,
    "Europe/Dublin": 0,
    "Africa/Accra": 0,
    "Europe/Berlin": 3600,
    "Europe/Paris": 3600,
    "Europe/Rome": 3600,
    "Europe/Madrid": 3600,
    "Europe/Amsterdam": 3600,
    "Europe/Brussels": 3600,
    "Europe/Warsaw": 3600,
    "Europe/Stockholm": 3600,
    "Europe/Oslo": 3600,
    "Europe/Zurich": 3600,
    "Europe/Vienna": 3600,
    "Europe/Prague": 3600,
    "Africa/Lagos": 3600,
    "Africa/Algiers": 3600,
    "Africa/Tunis": 3600,
    "Africa/Casablanca": 3600,
    "Africa/Cairo": 7200,
    "Africa/Johannesburg": 7200,
    "Europe/Bucharest": 7200,
    "Europe/Athens": 7200,
    "Europe/Kyiv": 7200,
    "Asia/Jerusalem": 7200,
    "Asia/Beirut": 7200,
    "Asia/Riyadh": 10800,
    "Asia/Qatar": 10800,
    "Asia/Kuwait": 10800,
    "Asia/Bahrain": 10800,
    "Asia/Baghdad": 10800,
    "Asia/Amman": 10800,
    "Europe/Istanbul": 10800,
    "Europe/Moscow": 10800,
    "Europe/Minsk": 10800,
    "Africa/Nairobi": 10800,
    "Africa/Addis_Ababa": 10800,
    "Africa/Dar_es_Salaam": 10800,
    "Asia/Tehran": 12600,
    "Asia/Dubai": 14400,
    "Asia/Muscat": 14400,
    "Asia/Baku": 14400,
    "Asia/Tbilisi": 14400,
    "Asia/Yerevan": 14400,
    "Asia/Karachi": 18000,
    "Asia/Tashkent": 18000,
    "Asia/Kolkata": 19800,
    "Asia/Dhaka": 21600,
    "Asia/Bishkek": 21600,
    "Asia/Bangkok": 25200,
    "Asia/Ho_Chi_Minh": 25200,
    "Asia/Jakarta": 25200,
    "Asia/Shanghai": 28800,
    "Asia/Hong_Kong": 28800,
    "Asia/Taipei": 28800,
    "Asia/Macau": 28800,
    "Asia/Singapore": 28800,
    "Asia/Kuala_Lumpur": 28800,
    "Asia/Manila": 28800,
    "Asia/Tokyo": 32400,
    "Asia/Seoul": 32400,
    "Australia/Sydney": 36000,
    "Pacific/Auckland": 43200,
    "America/Los_Angeles": -28800,
    "America/Denver": -25200,
    "America/Chicago": -21600,
    "America/Mexico_City": -21600,
    "America/New_York": -18000,
    "America/Toronto": -18000,
    "America/Bogota": -18000,
    "America/Lima": -18000,
    "America/Sao_Paulo": -10800,
    "America/Argentina/Buenos_Aires": -10800,
}

CHINESE_SPEAKING_COUNTRIES = {"CN", "HK", "TW", "MO", "SG", "MY"}

EXPECTED_LANGS_BY_COUNTRY: dict[str, set[str]] = {
    "SA": {"ar", "en"},
    "AE": {"ar", "en", "hi", "ur"},
    "QA": {"ar", "en"},
    "KW": {"ar", "en"},
    "OM": {"ar", "en"},
    "BH": {"ar", "en"},
    "IQ": {"ar", "en", "ku"},
    "JO": {"ar", "en"},
    "LB": {"ar", "fr", "en"},
    "EG": {"ar", "en"},
    "MA": {"ar", "fr", "en"},
    "DZ": {"ar", "fr", "en"},
    "TN": {"ar", "fr", "en"},
    "LY": {"ar", "en"},
    "SD": {"ar", "en"},
    "YE": {"ar", "en"},
    "US": {"en", "es"},
    "GB": {"en"},
    "IE": {"en"},
    "CA": {"en", "fr"},
    "AU": {"en"},
    "NZ": {"en"},
    "RU": {"ru", "en"},
    "BY": {"ru", "be", "en"},
    "KZ": {"ru", "kk", "en"},
    "KG": {"ru", "ky", "en"},
    "UZ": {"uz", "ru", "en"},
    "UA": {"uk", "ru", "en"},
    "AZ": {"az", "ru", "tr", "en"},
    "GE": {"ka", "ru", "en"},
    "AM": {"hy", "ru", "en"},
    "CN": {"zh", "en"},
    "HK": {"zh", "en"},
    "TW": {"zh", "en"},
    "MO": {"zh", "pt", "en"},
    "SG": {"en", "zh", "ms", "ta"},
    "MY": {"ms", "en", "zh", "ta"},
    "NG": {"en", "fr"},
    "GH": {"en"},
    "KE": {"en", "sw"},
    "TZ": {"sw", "en"},
    "UG": {"en", "sw"},
    "ET": {"am", "en"},
    "ZA": {"en", "af"},
    "SN": {"fr", "en"},
    "CI": {"fr", "en"},
    "CM": {"fr", "en"},
    "BR": {"pt", "en"},
    "PT": {"pt", "en"},
    "AO": {"pt", "en"},
    "MZ": {"pt", "en"},
    "ES": {"es", "ca", "en"},
    "MX": {"es", "en"},
    "CO": {"es", "en"},
    "PE": {"es", "en"},
    "CL": {"es", "en"},
    "AR": {"es", "en"},
    "EC": {"es", "en"},
    "VE": {"es", "en"},
    "DO": {"es", "en"},
    "PA": {"es", "en"},
    "CR": {"es", "en"},
    "UY": {"es", "en"},
    "DE": {"de", "en"},
    "AT": {"de", "en"},
    "CH": {"de", "fr", "it", "en"},
    "FR": {"fr", "en"},
    "BE": {"fr", "nl", "en"},
    "NL": {"nl", "en"},
    "IT": {"it", "en"},
    "PL": {"pl", "en"},
    "RO": {"ro", "en"},
    "GR": {"el", "en"},
    "SE": {"sv", "en"},
    "NO": {"nb", "no", "nn", "en"},
    "DK": {"da", "en"},
    "FI": {"fi", "sv", "en"},
    "CZ": {"cs", "en"},
    "HU": {"hu", "en"},
    "TR": {"tr", "en"},
    "IR": {"fa", "en"},
    "IL": {"he", "iw", "ar", "ru", "en"},
    "PK": {"ur", "en"},
    "IN": {"en", "hi", "ta", "te", "bn", "mr", "gu", "kn", "ml"},
    "BD": {"bn", "en"},
    "JP": {"ja", "en"},
    "KR": {"ko", "en"},
    "VN": {"vi", "en"},
    "TH": {"th", "en"},
    "ID": {"id", "ms", "en"},
    "PH": {"en", "tl", "fil"},
}

MODERN_FETCH_BROWSERS = {"Chrome", "Edge", "Firefox"}


def parse_localtime_offset_seconds(localtime_str: str, ref_utc: dt.datetime | None = None) -> int | None:
    """Derive UTC offset in seconds from an API naive localtime ISO string (rounded to 15 min)."""
    if not localtime_str:
        return None
    cleaned = localtime_str.strip().replace(" ", "T")
    if cleaned.endswith("Z"):
        return 0
    try:
        parsed = dt.datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        off = parsed.utcoffset()
        return int(off.total_seconds()) if off is not None else None
    now_utc = (ref_utc or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc).replace(tzinfo=None)
    delta_sec = (parsed - now_utc).total_seconds()
    rounded = int(round(delta_sec / 900.0) * 900)
    if -43200 <= rounded <= 50400:
        return rounded
    return None


def _format_utc_offset(offset_td: dt.timedelta | None) -> str:
    if offset_td is None:
        return ""
    total_min = int(round(offset_td.total_seconds() / 60))
    sign = "+" if total_min >= 0 else "-"
    abs_min = abs(total_min)
    hrs, mins = divmod(abs_min, 60)
    if mins:
        return f"UTC{sign}{hrs}:{mins:02d}"
    return f"UTC{sign}{hrs}"


def format_visitor_local_time(
    ts_epoch: float,
    tz_name: str,
    tz_offset_sec: int | None = None,
) -> dict[str, Any]:
    """
    Convert a Unix timestamp into the visitor's local time using IANA ZoneInfo
    (DST-aware on Linux/macOS) with clean UTC-offset fallback on tzdata-less hosts.
    """
    tz_clean = (tz_name or "").strip()
    tzinfo: dt.tzinfo | None = None
    if tz_clean:
        try:
            tzinfo = ZoneInfo(tz_clean)
        except (ZoneInfoNotFoundError, ValueError, KeyError):
            tzinfo = None

    if tzinfo is None and isinstance(tz_offset_sec, int) and -43200 <= tz_offset_sec <= 50400:
        tzinfo = dt.timezone(dt.timedelta(seconds=tz_offset_sec))

    if tzinfo is None and tz_clean in FALLBACK_TZ_OFFSETS_SEC:
        tzinfo = dt.timezone(dt.timedelta(seconds=FALLBACK_TZ_OFFSETS_SEC[tz_clean]))

    if tzinfo is None:
        return {
            "timezone": tz_clean,
            "local_time": "",
            "local_datetime": "",
            "utc_offset": "",
            "period_code": "",
            "period_label": "",
        }

    local_dt = dt.datetime.fromtimestamp(ts_epoch, tz=dt.timezone.utc).astimezone(tzinfo)
    hour = local_dt.hour
    if 8 <= hour <= 18:
        period_code, period_label = "work", "☀️ 工作时间"
    elif 19 <= hour <= 22:
        period_code, period_label = "evening", "🌆 晚间"
    elif 6 <= hour <= 7:
        period_code, period_label = "morning", "🌅 清晨"
    else:
        period_code, period_label = "night", "🌙 深夜/凌晨"

    return {
        "timezone": tz_clean,
        "local_time": local_dt.strftime("%H:%M"),
        "local_datetime": local_dt.strftime("%m-%d %H:%M"),
        "utc_offset": _format_utc_offset(local_dt.utcoffset()),
        "period_code": period_code,
        "period_label": period_label,
    }


def evaluate_locale_consistency(
    country_code: str,
    lang_info: dict[str, Any],
    sec_fetch_mode: str,
    sec_fetch_site: str,
    browser: str,
    category: str,
) -> dict[str, Any]:
    """
    Cross-check visitor IP country against browser Accept-Language & Sec-Fetch headers.
    Strictly distinguishes legacy logs where headers were not logged (captured=False)
    from extended logs where the client genuinely omitted browser headers ('-').
    """
    if category != "human":
        return {"status": "na", "label": "", "suspicious": False, "mismatch": False, "detail": ""}

    if not lang_info.get("captured"):
        return {
            "status": "uncollected",
            "label": "",
            "suspicious": False,
            "mismatch": False,
            "detail": "日志未开启扩展语言头字段",
        }

    if not lang_info.get("present"):
        return {
            "status": "missing_lang",
            "label": "缺语言头·疑似脚本",
            "suspicious": True,
            "mismatch": False,
            "detail": "扩展日志已开启，但客户端访问页面未发送 Accept-Language 请求头",
        }

    fetch_captured = bool(sec_fetch_mode or sec_fetch_site)
    if (
        fetch_captured
        and browser in MODERN_FETCH_BROWSERS
        and sec_fetch_mode == "-"
        and sec_fetch_site == "-"
    ):
        return {
            "status": "missing_fetch",
            "label": "缺 Fetch 头·疑似伪装",
            "suspicious": True,
            "mismatch": False,
            "detail": f"UA 宣称 {browser}，但缺失现代浏览器必备的 Sec-Fetch 请求头",
        }

    cc = (country_code or "").upper().strip()
    primary = str(lang_info.get("primary") or "")
    base = str(lang_info.get("base") or "").lower()
    region = str(lang_info.get("region") or "").upper()

    if not cc:
        return {
            "status": "collected",
            "label": "已采集语言",
            "suspicious": False,
            "mismatch": False,
            "detail": f"浏览器主语言 {primary}（IP 国家待解析）",
        }

    if base == "zh" and cc not in CHINESE_SPEAKING_COUNTRIES:
        return {
            "status": "mismatch",
            "label": f"跨境中文 ({cc} IP·{primary})",
            "suspicious": False,
            "mismatch": True,
            "detail": f"IP 归属 {cc}（非华语区），但浏览器主语言为 {primary}（可能为海外代理或海外华人）",
        }

    expected = EXPECTED_LANGS_BY_COUNTRY.get(cc)
    if expected is not None:
        if base in expected or (region and region == cc):
            return {
                "status": "match",
                "label": "地域语言一致",
                "suspicious": False,
                "mismatch": False,
                "detail": f"IP 归属 {cc} 与浏览器语言 {primary} 一致",
            }
        if base == "en":
            return {
                "status": "match",
                "label": "通用英语",
                "suspicious": False,
                "mismatch": False,
                "detail": f"IP 归属 {cc}，使用国际通用商务英语 ({primary})",
            }
        return {
            "status": "mismatch",
            "label": f"语言跨区 ({cc} IP·{primary})",
            "suspicious": False,
            "mismatch": True,
            "detail": f"IP 归属 {cc}，但浏览器主语言为 {primary}",
        }

    if base == "en" or (region and region == cc):
        return {
            "status": "match",
            "label": "语言正常",
            "suspicious": False,
            "mismatch": False,
            "detail": f"IP 归属 {cc}，浏览器语言 {primary}",
        }

    return {
        "status": "collected",
        "label": "已采集语言",
        "suspicious": False,
        "mismatch": False,
        "detail": f"IP 归属 {cc}，浏览器语言 {primary}",
    }


def detect_browser(ua: str) -> str:
    u = ua.lower()
    if "edg/" in u or "edge/" in u:
        return "Edge"
    if "opr/" in u or "opera" in u:
        return "Opera"
    if "samsungbrowser" in u:
        return "Samsung"
    if "micromessenger" in u:
        return "WeChat"
    if "whatsapp" in u:
        return "WhatsApp"
    if "yabrowser" in u:
        return "Yandex"
    if "ucbrowser" in u:
        return "UC"
    if "firefox/" in u or "fxios/" in u:
        return "Firefox"
    if "crios/" in u or "chrome/" in u:
        return "Chrome"
    if "safari/" in u:
        return "Safari"
    return "Other"


def is_valid_public_ip(ip: str) -> bool:
    try:
        obj = ipaddress.ip_address(ip)
        return not (
            obj.is_private
            or obj.is_loopback
            or obj.is_reserved
            or obj.is_multicast
            or obj.is_link_local
            or obj.is_unspecified
        )
    except ValueError:
        return False


def validate_public_https_url(url: str) -> None:
    """
    Validate that an outbound URL uses strictly HTTPS and that all DNS-resolved
    addresses are globally routable public IPs (SSRF defense).
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Blocked non-HTTPS outbound URL scheme: {parsed.scheme}")
    host = (parsed.hostname or "").strip()
    if not host:
        raise ValueError("Outbound URL missing hostname")
    port = parsed.port or 443
    if port not in (443, 8443):
        raise ValueError(f"Blocked non-standard outbound port: {port}")

    # Direct IP literal check first
    try:
        ipaddress.ip_address(host)
        if not is_valid_public_ip(host):
            raise ValueError(f"Blocked non-public IP literal: {host}")
        return
    except ValueError as exc:
        if "Blocked" in str(exc):
            raise

    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError(f"DNS lookup failed for {host}")
    for info in infos:
        sockaddr = info[4]
        addr = sockaddr[0]
        if not is_valid_public_ip(addr):
            raise ValueError(f"Blocked private/reserved DNS target {host} -> {addr}")


class SafeHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that enforces HTTPS-only public-IP targets and bounded hops."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        hops = getattr(req, "_safe_hops", 0) + 1
        if hops > MAX_REDIRECT_HOPS:
            raise urllib.error.HTTPError(newurl, code, "Too many redirects", headers, fp)
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_public_https_url(resolved)
        new_req = super().redirect_request(req, fp, code, msg, headers, resolved)
        if new_req is not None:
            setattr(new_req, "_safe_hops", hops)
        return new_req


_SAFE_HTTPS_OPENER = urllib.request.build_opener(SafeHTTPSRedirectHandler())


def is_datacenter_org_name(org: str) -> bool:
    o = (org or "").lower()
    if not o:
        return False
    return any(kw in o for kw in DATACENTER_ORG_KEYWORDS)


def evaluate_broadcast_status(geo_cc: str, rdap_cc: str) -> tuple[str, str]:
    """
    Compare authoritative RIR registration country vs actual geo country code.
    Returns (status_code, zh_label):
      - ('native', '原生 IP (US→US)')
      - ('broadcast', '广播 IP (US→HK)')
      - ('unknown', '待深度体检')
    """
    g = (geo_cc or "").upper().strip()
    r = (rdap_cc or "").upper().strip()
    if not g or not r:
        return ("unknown", "待深度体检")
    if r == g:
        return ("native", f"原生 IP ({r}→{g})")
    if r == "EU" and g in EU_MEMBER_CODES:
        return ("native", f"原生 IP (EU→{g})")
    return ("broadcast", f"广播 IP ({r}→{g})")


def evaluate_cleanliness(intel: dict[str, Any]) -> tuple[str, str]:
    """
    Return (level, zh_label):
      - 'clean'  : 🟢 干净
      - 'warn'   : 🟡 机房/疑似代理
      - 'risk'   : 🔴 高风险/代理/黑名单
      - 'offline': ⚪ 离线初判
    """
    deep = bool(intel.get("deep_checked"))
    is_tor = bool(intel.get("is_tor"))
    is_vpn = bool(intel.get("is_vpn"))
    is_proxy = bool(intel.get("is_proxy"))
    is_dc = bool(intel.get("is_datacenter"))
    risk_score = intel.get("risk_score")

    if is_tor or (isinstance(risk_score, (int, float)) and risk_score >= 70):
        score_txt = f" ({int(risk_score)}分)" if isinstance(risk_score, (int, float)) else ""
        return ("risk", f"高风险{score_txt}")
    if is_vpn or is_proxy:
        tags = []
        if is_vpn:
            tags.append("VPN")
        if is_proxy:
            tags.append("代理")
        score_txt = f" {int(risk_score)}分" if isinstance(risk_score, (int, float)) else ""
        return ("risk", f"{'/'.join(tags)}{score_txt}")
    if is_dc:
        if deep and isinstance(risk_score, (int, float)):
            return ("warn", f"机房 IP ({int(risk_score)}分)")
        if not deep:
            return ("warn", "离线初判·机房")
        return ("warn", "机房特征·未评分")
    if isinstance(risk_score, (int, float)) and risk_score >= 35:
        return ("warn", f"中风险 ({int(risk_score)}分)")
    if deep:
        score_txt = f" ({int(risk_score)}分)" if isinstance(risk_score, (int, float)) else ""
        return ("clean", f"干净{score_txt}")
    return ("offline", "离线初判·正常")


def classify_live_entry(
    entry: rep.LogEntry,
    internal_ips: set[str],
) -> tuple[str, str]:
    """
    Classify any Nginx log entry into (category, detail_label) aligned with
    traffic_report.py:
      - ('internal', '本机回环')
      - ('scanner', '恶意扫描/探测' | 'wp-login 撞库探测' | '伪造官方爬虫 UA 扫描')
      - ('official_bot', '<CrawlerName>')
      - ('other_bot', '普通爬虫/脚本')
      - ('skip', '后台/API' | '静态资源')
      - ('human', '真人访客' | '规格书下载')      # ONLY GET 200/304
      - ('human_other', '非200/非GET (...)')      # visible in raw stream, NOT counted in human PV
    """
    if entry.ip in internal_ips:
        return ("internal", "本机回环")

    ua_lower = entry.ua.lower()

    if rep.is_scanner_request(entry, ua_lower):
        if entry.clean_path.lower().startswith("/wp-login.php"):
            return ("scanner", "wp-login 撞库探测")
        if rep.match_official_crawler(ua_lower) is not None:
            return ("scanner", "伪造官方爬虫 UA 扫描")
        return ("scanner", "漏洞/路径扫描")

    crawler = rep.match_official_crawler(ua_lower)
    if crawler is not None:
        return ("official_bot", crawler)

    if rep.is_generic_bot(entry.ua, ua_lower):
        if not entry.ua or entry.ua == "-":
            return ("other_bot", "空 UA 自动化")
        for label, needle in (
            ("AhrefsBot", "ahrefs"),
            ("SemrushBot", "semrush"),
            ("Bytespider", "bytespider"),
            ("PetalBot", "petalbot"),
            ("BaiduSpider", "baiduspider"),
            ("FacebookBot", "facebookexternalhit"),
            ("Applebot", "applebot"),
            ("DuckDuckBot", "duckduckbot"),
            ("Amazonbot", "amazonbot"),
            ("MetaAgent", "meta-externalagent"),
            ("GoogleOther", "googleother"),
            ("curl/wget", "curl/"),
            ("Python脚本", "python-"),
            ("Go脚本", "go-http-client"),
            ("无头浏览器", "headlesschrome"),
        ):
            if needle in ua_lower:
                return ("other_bot", label)
        return ("other_bot", "其他爬虫/脚本")

    # Recognise PDF spec-sheet download as a high-value human action before skipping /wp-json/
    if rep.SPEC_SHEET_RE.match(entry.clean_path) and entry.method == "GET" and entry.status == 200:
        return ("human", "规格书下载")

    path_lc = entry.clean_path.lower()
    if any(path_lc.startswith(pref) for pref in rep.ADMIN_SYSTEM_PREFIXES):
        return ("skip", "后台/API")
    if rep.is_static_or_non_page(entry.clean_path):
        return ("skip", "静态资源")

    if entry.method != "GET" or entry.status not in (200, 304):
        return ("human_other", f"非200/非GET ({entry.method} {entry.status})")

    return ("human", "真人访客")


def evaluate_high_intent(
    session: dict[str, Any],
    intel: dict[str, Any],
    disguised_warning: bool,
    locale_check: dict[str, Any] | None = None,
    lang_info: dict[str, Any] | None = None,
    sec_fetch_mode: str = "",
) -> tuple[bool, int, list[str]]:
    """
    Score a real human session purely from server logs to surface high-intent
    B2B buyers without any frontend JS tracking.
    """
    if session.get("category") != "human" or disguised_warning:
        return (False, 0, [])

    score = 0
    reasons: list[str] = []
    unique_paths = session.get("unique_paths", set())
    product_paths = session.get("product_paths", set())
    channels = session.get("channels", set())
    locale_mismatch = bool(locale_check and locale_check.get("mismatch"))

    if session.get("hit_conversion_path"):
        score += 3
        reasons.append("触达询价/联系/规格书")

    if len(product_paths) >= 2:
        score += 2
        reasons.append(f"深度浏览{len(product_paths)}个产品/市场页")
    elif len(product_paths) == 1:
        score += 1
        reasons.append("浏览产品/市场页")

    if len(unique_paths) >= 3:
        score += 1
        reasons.append(f"浏览{len(unique_paths)}个页面")

    if "Organic Search" in channels or "AI Search & Assistants" in channels:
        score += 1
        reasons.append("搜索/AI主动引荐")

    if intel.get("clean_level") == "clean" and intel.get("broadcast_code") != "broadcast" and not locale_mismatch:
        score += 1
        reasons.append("干净原生住宅/商宽IP")

    if locale_check and locale_check.get("status") == "match" and sec_fetch_mode == "navigate":
        primary = (lang_info or {}).get("primary") or ""
        score += 1
        reasons.append(f"真实浏览器语言一致 ({primary})" if primary else "真实浏览器语言一致")
    elif locale_mismatch:
        score = max(0, score - 1)

    return (score >= 3, score, reasons)


class OfflineGeoAsn:
    """Thread-safe offline lookup supporting DB-IP Lite, MaxMind GeoLite2, and daily IPinfo Lite MMDB."""

    def __init__(
        self,
        city_db: str,
        asn_db: str,
        ipinfo_lite_db: str = "",
        fallback_city_db: str = "",
    ) -> None:
        self._city_db = city_db
        self._asn_db = asn_db
        self._ipinfo_lite_db = ipinfo_lite_db
        self._fallback_city_db = fallback_city_db
        self._lock = threading.RLock()
        self._city_reader = None
        self._asn_reader = None
        self._ipinfo_reader = None
        self.reload()

    def _open_one(self, path: str) -> Any:
        if maxminddb is None or not path or not os.path.isfile(path):
            return None
        try:
            return maxminddb.open_database(path)
        except Exception:
            return None

    def reload(self) -> bool:
        """Atomically reopen offline MMDB databases for zero-downtime refresh (SIGHUP)."""
        fb = self._fallback_city_db or rep.FALLBACK_GEOIP_DB
        city_path = self._city_db if (self._city_db and os.path.isfile(self._city_db)) else fb
        new_city = self._open_one(city_path)
        new_asn = self._open_one(self._asn_db)
        new_ipinfo = self._open_one(self._ipinfo_lite_db)

        with self._lock:
            old_readers = (self._city_reader, self._asn_reader, self._ipinfo_reader)
            self._city_reader = new_city
            self._asn_reader = new_asn
            self._ipinfo_reader = new_ipinfo

        for reader in old_readers:
            if reader is not None:
                try:
                    reader.close()
                except Exception:
                    pass
        return any(r is not None for r in (new_city, new_asn, new_ipinfo))

    def close(self) -> None:
        with self._lock:
            old_readers = (self._city_reader, self._asn_reader, self._ipinfo_reader)
            self._city_reader = None
            self._asn_reader = None
            self._ipinfo_reader = None
        for reader in old_readers:
            if reader is not None:
                try:
                    reader.close()
                except Exception:
                    pass

    def lookup(self, ip: str) -> dict[str, Any]:
        country_zh = "Unknown"
        country_code = ""
        city = "-"
        asn_num = ""
        asn_org = ""

        with self._lock:
            city_reader = self._city_reader
            asn_reader = self._asn_reader
            ipinfo_reader = self._ipinfo_reader

            if city_reader is not None:
                try:
                    rec = city_reader.get(ip) or {}
                    country_zh, city = rep.extract_geo_from_record(rec)
                    cobj = rec.get("country") or rec.get("registered_country") or {}
                    if isinstance(cobj, dict):
                        country_code = str(cobj.get("iso_code") or cobj.get("en_short_code") or "").upper()
                except Exception:
                    pass

            if asn_reader is not None:
                try:
                    arec = asn_reader.get(ip) or {}
                    num = arec.get("autonomous_system_number")
                    org = arec.get("autonomous_system_organization")
                    if num:
                        asn_num = f"AS{num}"
                    if org:
                        asn_org = str(org)
                except Exception:
                    pass

            # Daily IPinfo Lite MMDB (commercial-grade Country + ASN) overrides stale monthly ASN/country
            if ipinfo_reader is not None:
                try:
                    irec = ipinfo_reader.get(ip) or {}
                    if isinstance(irec, dict):
                        icc = str(irec.get("country_code") or "").upper().strip()
                        if icc:
                            if icc != country_code or country_zh == "Unknown":
                                country_zh = rep.COUNTRY_NAME_ZH.get(icc) or str(irec.get("country") or icc)
                            country_code = icc
                        iasn = str(irec.get("asn") or "").strip()
                        if iasn:
                            asn_num = iasn if iasn.upper().startswith("AS") else f"AS{iasn}"
                        ias_name = str(irec.get("as_name") or "").strip()
                        if ias_name:
                            asn_org = ias_name
                except Exception:
                    pass

        is_dc = is_datacenter_org_name(asn_org)
        return {
            "ip": ip,
            "country": country_zh,
            "country_code": country_code,
            "city": city,
            "timezone": SINGLE_TZ_BY_COUNTRY.get(country_code, ""),
            "tz_offset_sec": None,
            "asn": asn_num,
            "org": asn_org,
            "isp": asn_org,
            "is_datacenter": is_dc,
            "is_vpn": False,
            "is_proxy": False,
            "is_tor": False,
            "is_mobile": False,
            "risk_score": None,
            "rdap_country": "",
            "rdap_name": "",
            "deep_checked": False,
            "source": "offline",
        }


class IpIntelService:
    """
    Hybrid offline + live deep check IP intelligence engine with:
      - WAL-mode SQLite persistent cache (tiered 3d/7d TTL + automatic pruning)
      - In-memory LRU cache + batch SQLite IN(...) lookup (eliminates per-row connect overhead)
      - Batch api.ipquery.io prefetch for background deep checks
      - Per-IP & global rate limiting on forced re-checks
      - SSRF-safe HTTPS-only outbound requests & SIGHUP zero-downtime MMDB reload
    """

    def __init__(
        self,
        city_db: str,
        asn_db: str,
        cache_db: str,
        ipinfo_lite_db: str = "",
        fallback_city_db: str = "",
        force_cooldown_seconds: float = FORCE_CHECK_COOLDOWN_SECONDS,
    ) -> None:
        self.offline = OfflineGeoAsn(
            city_db,
            asn_db,
            ipinfo_lite_db=ipinfo_lite_db,
            fallback_city_db=fallback_city_db,
        )
        self.cache_db = cache_db
        self._force_cooldown_seconds = max(1.0, float(force_cooldown_seconds))
        self._lock = threading.Lock()
        self._inflight: set[str] = set()
        self._mem_cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._last_prune = 0.0
        self._force_ip_ts: dict[str, float] = {}
        self._force_global_ts: deque[float] = deque()
        self._version = 0
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="ipintel")
        self._init_db()

    @staticmethod
    def _ttl_for_record(data: dict[str, Any]) -> int:
        risk_score = data.get("risk_score")
        if (
            data.get("is_vpn")
            or data.get("is_proxy")
            or data.get("is_tor")
            or data.get("is_mobile")
            or (isinstance(risk_score, (int, float)) and risk_score >= 60)
        ):
            return CACHE_TTL_RISK_SECONDS
        return CACHE_TTL_SECONDS

    def reload_offline_dbs(self) -> bool:
        ok = self.offline.reload()
        with self._lock:
            self._version += 1
        return ok

    @property
    def version(self) -> int:
        return self._version

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.cache_db, timeout=10)
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _init_db(self) -> None:
        os.makedirs(os.path.dirname(self.cache_db) or "/tmp", exist_ok=True)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS ip_intel (
                        ip TEXT PRIMARY KEY,
                        data_json TEXT NOT NULL,
                        updated_at INTEGER NOT NULL
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ip_intel_updated ON ip_intel(updated_at)")
                conn.commit()
            finally:
                conn.close()
        self.prune_expired(force=True)

    def close(self) -> None:
        self.offline.close()
        self._executor.shutdown(wait=False)

    def prune_expired(self, force: bool = False) -> int:
        now = time.time()
        if not force and (now - self._last_prune) < PRUNE_INTERVAL_SECONDS:
            return 0
        cutoff = int(now) - CACHE_TTL_SECONDS
        deleted = 0
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM ip_intel WHERE updated_at < ?", (cutoff,))
                deleted = cur.rowcount or 0
                conn.commit()
            finally:
                conn.close()
            self._last_prune = now
            # Also evict expired in-memory entries
            stale_keys = [k for k, (ts, _) in self._mem_cache.items() if now - ts > CACHE_TTL_SECONDS]
            for k in stale_keys:
                self._mem_cache.pop(k, None)
        return deleted

    def _mem_put(self, ip: str, updated_at: float, data: dict[str, Any]) -> None:
        self._mem_cache[ip] = (updated_at, data)
        self._mem_cache.move_to_end(ip)
        while len(self._mem_cache) > MEM_CACHE_MAX_SIZE:
            self._mem_cache.popitem(last=False)

    def get_cached(self, ip: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            mem = self._mem_cache.get(ip)
            if mem is not None:
                ts, payload = mem
                if now - ts <= self._ttl_for_record(payload):
                    self._mem_cache.move_to_end(ip)
                    return payload
                self._mem_cache.pop(ip, None)

            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT data_json, updated_at FROM ip_intel WHERE ip = ?",
                    (ip,),
                ).fetchone()
            finally:
                conn.close()
            if not row:
                return None
            data_json, updated_at = row
            if now - int(updated_at) > CACHE_TTL_SECONDS:
                return None
            try:
                parsed = json.loads(data_json)
            except json.JSONDecodeError:
                return None
            if now - int(updated_at) > self._ttl_for_record(parsed):
                return None
            self._mem_put(ip, float(updated_at), parsed)
            return parsed

    def save_cache(self, ip: str, data: dict[str, Any]) -> None:
        now = int(time.time())
        payload = json.dumps(data, ensure_ascii=False)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT OR REPLACE INTO ip_intel (ip, data_json, updated_at) VALUES (?, ?, ?)",
                    (ip, payload, now),
                )
                conn.commit()
            finally:
                conn.close()
            self._mem_put(ip, float(now), data)
            self._version += 1

    def get_fast(self, ip: str) -> dict[str, Any]:
        """Return cached deep intel if available, otherwise instant offline intel."""
        cached = self.get_cached(ip)
        if cached is not None:
            return self._decorate(cached)
        return self._decorate(self.offline.lookup(ip))

    def get_fast_many(self, ips: Iterable[str]) -> dict[str, dict[str, Any]]:
        """Batch-resolve a set of IPs using RAM cache + single SQLite IN(...) query + offline fallback."""
        unique_ips = list(dict.fromkeys(ips))
        if not unique_ips:
            return {}

        now = time.time()
        raw_hits: dict[str, dict[str, Any]] = {}
        missing: list[str] = []

        with self._lock:
            for ip in unique_ips:
                mem = self._mem_cache.get(ip)
                if mem is not None and (now - mem[0]) <= self._ttl_for_record(mem[1]):
                    self._mem_cache.move_to_end(ip)
                    raw_hits[ip] = mem[1]
                else:
                    missing.append(ip)

            if missing:
                conn = self._connect()
                try:
                    # Query in chunks of 400 to stay safely below SQLite parameter limit
                    for i in range(0, len(missing), 400):
                        chunk = missing[i : i + 400]
                        placeholders = ",".join("?" for _ in chunk)
                        rows = conn.execute(
                            f"SELECT ip, data_json, updated_at FROM ip_intel WHERE ip IN ({placeholders})",
                            chunk,
                        ).fetchall()
                        for r_ip, data_json, updated_at in rows:
                            if now - int(updated_at) <= CACHE_TTL_SECONDS:
                                try:
                                    parsed = json.loads(data_json)
                                except json.JSONDecodeError:
                                    continue
                                if now - int(updated_at) > self._ttl_for_record(parsed):
                                    continue
                                raw_hits[r_ip] = parsed
                                self._mem_put(r_ip, float(updated_at), parsed)
                finally:
                    conn.close()

        out: dict[str, dict[str, Any]] = {}
        for ip in unique_ips:
            if ip in raw_hits:
                out[ip] = self._decorate(raw_hits[ip], include_local_time=False)
            else:
                out[ip] = self._decorate(self.offline.lookup(ip), include_local_time=False)
        return out

    def schedule_background_check(self, ips: list[str], max_new: int = 8) -> None:
        """
        Queue uncached public IPs (plus legacy multi-timezone cache entries missing
        an IANA timezone once) for non-blocking background deep checks.
        Batches >=2 IPs through a single api.ipquery.io multi-IP request to cut outbound load.
        """
        self.prune_expired(force=False)
        queued_items: list[tuple[str, bool]] = []
        for ip in ips:
            if len(queued_items) >= max_new:
                break
            if not is_valid_public_ip(ip):
                continue
            cached = self.get_cached(ip)
            refresh_tz = False
            if cached is not None:
                if cached.get("timezone") or cached.get("tz_backfill_tried"):
                    continue
                cc = str(cached.get("country_code") or "").upper().strip()
                if cc in SINGLE_TZ_BY_COUNTRY:
                    continue
                refresh_tz = True
            with self._lock:
                if ip in self._inflight:
                    continue
                self._inflight.add(ip)
            queued_items.append((ip, refresh_tz))

        if len(queued_items) == 1:
            ip0, rtz0 = queued_items[0]
            self._executor.submit(self._run_bg_check, ip0, rtz0)
        elif len(queued_items) >= 2:
            self._executor.submit(self._run_bg_batch, queued_items)

    def _run_bg_check(self, ip: str, refresh_tz: bool = False) -> None:
        try:
            self.deep_check(ip, force=False, refresh_tz=refresh_tz)
        finally:
            with self._lock:
                self._inflight.discard(ip)

    def _run_bg_batch(self, items: list[tuple[str, bool]]) -> None:
        try:
            ip_list = [ip for ip, _ in items]
            prefetched: dict[str, dict[str, Any]] = {}
            joined = ",".join(urllib.parse.quote(ip) for ip in ip_list)
            batch_res = self._http_get_json(f"https://api.ipquery.io/{joined}", timeout=6.5)
            if isinstance(batch_res, list):
                for obj in batch_res:
                    if isinstance(obj, dict) and obj.get("ip"):
                        prefetched[str(obj["ip"])] = obj
            elif isinstance(batch_res, dict) and batch_res.get("ip"):
                prefetched[str(batch_res["ip"])] = batch_res

            for ip, refresh_tz in items:
                try:
                    self.deep_check(
                        ip,
                        force=False,
                        refresh_tz=refresh_tz,
                        prefetched_ipq=prefetched.get(ip),
                    )
                except Exception:
                    pass
        finally:
            with self._lock:
                for ip, _ in items:
                    self._inflight.discard(ip)

    def _check_force_rate_limit(self, ip: str) -> bool:
        """Return True if forced refresh is allowed, False if in cooldown / global quota exceeded."""
        now = time.monotonic()
        with self._lock:
            last_ip = self._force_ip_ts.get(ip, 0.0)
            if last_ip and (now - last_ip) < self._force_cooldown_seconds:
                return False
            while self._force_global_ts and (now - self._force_global_ts[0]) > 60.0:
                self._force_global_ts.popleft()
            if len(self._force_global_ts) >= MAX_FORCED_CHECKS_PER_MINUTE:
                return False
            self._force_ip_ts[ip] = now
            self._force_global_ts.append(now)
            # Keep dict bounded
            if len(self._force_ip_ts) > 1000:
                cutoff = now - self._force_cooldown_seconds * 2
                self._force_ip_ts = {k: v for k, v in self._force_ip_ts.items() if v >= cutoff}
            return True

    def _http_get_json(self, url: str, timeout: float = 5.0) -> Any:
        try:
            validate_public_https_url(url)
        except Exception:
            return None
        req = urllib.request.Request(
            url,
            headers={"User-Agent": f"Nginx-Traffic-Pulse/{NTP_VERSION}", "Accept": "application/json"},
        )
        setattr(req, "_safe_hops", 0)
        try:
            with _SAFE_HTTPS_OPENER.open(req, timeout=timeout) as resp:
                if resp.status != 200:
                    return None
                raw = resp.read(512 * 1024)
                return json.loads(raw.decode("utf-8", errors="replace"))
        except Exception:
            return None

    def deep_check(
        self,
        ip: str,
        force: bool = False,
        refresh_tz: bool = False,
        prefetched_ipq: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run SSRF-safe HTTPS deep check via ipquery.io + ipwho.is fallback + RDAP, cached with tiered TTL."""
        if force and not self._check_force_rate_limit(ip):
            res = self.get_fast(ip)
            res["cooldown"] = True
            return res

        prev_cached = self.get_cached(ip)
        if not force and not refresh_tz and prev_cached is not None:
            return self._decorate(prev_cached)

        data = self.offline.lookup(ip)
        if not is_valid_public_ip(ip):
            data["deep_checked"] = True
            data["source"] = "private"
            return self._decorate(data)

        sources_used: list[str] = ["offline"]

        # 1. api.ipquery.io (HTTPS: risk_score, datacenter, vpn, proxy, tor, mobile, asn, location)
        ipq = (
            prefetched_ipq
            if isinstance(prefetched_ipq, dict) and prefetched_ipq.get("ip")
            else self._http_get_json(f"https://api.ipquery.io/{urllib.parse.quote(ip)}", timeout=5.5)
        )
        if isinstance(ipq, dict) and ipq.get("ip"):
            sources_used.append("ipquery.io")
            isp_obj = ipq.get("isp") or {}
            loc_obj = ipq.get("location") or {}
            risk_obj = ipq.get("risk") or {}
            if isp_obj.get("asn"):
                data["asn"] = str(isp_obj["asn"])
            if isp_obj.get("org"):
                data["org"] = str(isp_obj["org"])
            if isp_obj.get("isp"):
                data["isp"] = str(isp_obj["isp"])
            online_cc = str(loc_obj.get("country_code") or "").upper().strip()
            if online_cc:
                if online_cc != data["country_code"] or data["country"] == "Unknown":
                    data["country"] = rep.COUNTRY_NAME_ZH.get(online_cc) or str(loc_obj.get("country") or online_cc)
                data["country_code"] = online_cc
            elif data["country"] == "Unknown" and loc_obj.get("country"):
                data["country"] = str(loc_obj["country"])
            online_city = str(loc_obj.get("city") or "").strip()
            if online_city and (data["city"] == "-" or not online_cc or online_cc == data["country_code"]):
                data["city"] = online_city
            if loc_obj.get("timezone"):
                data["timezone"] = str(loc_obj["timezone"]).strip()
            if loc_obj.get("localtime"):
                parsed_off = parse_localtime_offset_seconds(str(loc_obj["localtime"]))
                if parsed_off is not None:
                    data["tz_offset_sec"] = parsed_off
            data["is_datacenter"] = bool(risk_obj.get("is_datacenter")) or is_datacenter_org_name(data["org"])
            data["is_vpn"] = bool(risk_obj.get("is_vpn"))
            data["is_proxy"] = bool(risk_obj.get("is_proxy"))
            data["is_tor"] = bool(risk_obj.get("is_tor"))
            data["is_mobile"] = bool(risk_obj.get("is_mobile"))
            if isinstance(risk_obj.get("risk_score"), (int, float)):
                data["risk_score"] = int(risk_obj["risk_score"])

        # 2. HTTPS-only fallback: ipwho.is (replaces cleartext http://ip-api.com)
        if "ipquery.io" not in sources_used:
            ipw = self._http_get_json(f"https://ipwho.is/{urllib.parse.quote(ip)}", timeout=4.5)
            if isinstance(ipw, dict) and ipw.get("success") is True:
                sources_used.append("ipwho.is")
                online_cc = str(ipw.get("country_code") or "").upper().strip()
                if online_cc:
                    if online_cc != data["country_code"] or data["country"] == "Unknown":
                        data["country"] = rep.COUNTRY_NAME_ZH.get(online_cc) or str(ipw.get("country") or online_cc)
                    data["country_code"] = online_cc
                elif data["country"] == "Unknown" and ipw.get("country"):
                    data["country"] = str(ipw["country"])
                online_city = str(ipw.get("city") or "").strip()
                if online_city and (data["city"] == "-" or not online_cc or online_cc == data["country_code"]):
                    data["city"] = online_city
                tz_obj = ipw.get("timezone") or {}
                if isinstance(tz_obj, dict):
                    if tz_obj.get("id"):
                        data["timezone"] = str(tz_obj["id"]).strip()
                    if isinstance(tz_obj.get("offset"), int):
                        data["tz_offset_sec"] = tz_obj["offset"]
                conn_obj = ipw.get("connection") or {}
                if conn_obj.get("asn"):
                    data["asn"] = f"AS{conn_obj['asn']}"
                if conn_obj.get("org"):
                    data["org"] = str(conn_obj["org"])
                if conn_obj.get("isp"):
                    data["isp"] = str(conn_obj["isp"])
                data["is_datacenter"] = is_datacenter_org_name(data["org"]) or is_datacenter_org_name(data["isp"])

        # 3. Authoritative RIR RDAP (HTTPS redirect validated against private IPs)
        rdap = self._http_get_json(f"https://rdap.org/ip/{urllib.parse.quote(ip)}", timeout=5.5)
        if isinstance(rdap, dict):
            rc = str(rdap.get("country") or "").upper().strip()
            if rc:
                data["rdap_country"] = rc
                sources_used.append("RDAP")
            rname = str(rdap.get("name") or "").strip()
            if rname:
                data["rdap_name"] = rname

        data["deep_checked"] = len(sources_used) > 1
        data["source"] = "+".join(sources_used)
        data["checked_at"] = dt.datetime.now(rep.BJT).strftime("%Y-%m-%d %H:%M UTC+8")
        if refresh_tz or data.get("timezone"):
            data["tz_backfill_tried"] = True

        if data["deep_checked"]:
            self.save_cache(ip, data)
        elif refresh_tz and prev_cached is not None:
            merged = dict(prev_cached)
            merged["tz_backfill_tried"] = True
            self.save_cache(ip, merged)
            return self._decorate(merged)

        return self._decorate(data)

    @staticmethod
    def _decorate(raw: dict[str, Any], include_local_time: bool = True) -> dict[str, Any]:
        out = dict(raw)
        b_code, b_label = evaluate_broadcast_status(out.get("country_code", ""), out.get("rdap_country", ""))
        c_level, c_label = evaluate_cleanliness(out)

        if out.get("is_datacenter"):
            ip_type = "数据中心/云"
            ip_type_code = "datacenter"
        elif out.get("is_mobile"):
            ip_type = "移动蜂窝 IP"
            ip_type_code = "mobile"
        elif out.get("deep_checked"):
            ip_type = "住宅/商宽 IP"
            ip_type_code = "residential"
        else:
            ip_type = "常规宽带/未知"
            ip_type_code = "residential"

        out["broadcast_code"] = b_code
        out["broadcast_label"] = b_label
        out["clean_level"] = c_level
        out["clean_label"] = c_label
        out["ip_type"] = ip_type
        out["ip_type_code"] = ip_type_code
        tz_name = str(out.get("timezone") or "").strip()
        if not tz_name:
            tz_name = SINGLE_TZ_BY_COUNTRY.get(str(out.get("country_code") or "").upper(), "")
            out["timezone"] = tz_name
        if include_local_time:
            out["current_local_time"] = format_visitor_local_time(
                time.time(),
                tz_name,
                out.get("tz_offset_sec") if isinstance(out.get("tz_offset_sec"), int) else None,
            )
        return out


def _csv_safe_cell(val: Any) -> str:
    """Neutralize spreadsheet formula injection (CSV/Excel DDE) while keeping plain text intact."""
    s = "" if val is None else str(val)
    if not s or s == "-":
        return s
    if s[0] in ("=", "+", "@", "\t", "\r") or (s[0] == "-" and len(s) > 1):
        return "'" + s
    return s


def export_sessions_csv(live_payload: dict[str, Any]) -> bytes:
    """Serialize all filtered sessions from query_live_data(return_all_sessions=True) to UTF-8 BOM CSV."""
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(
        [
            "最近活跃(UTC+8)",
            "访客当地时间",
            "时区",
            "IP",
            "访客类型",
            "高意向",
            "意向分",
            "意向原因",
            "伪装/风险告警",
            "访问次数(PV)",
            "独立页面数",
            "国家/地区",
            "国家代码",
            "城市",
            "ASN/运营商",
            "IP类型",
            "干净度",
            "原生/广播",
            "浏览器语言",
            "地域语言校验",
            "设备",
            "系统",
            "浏览器",
            "来源渠道",
            "主要来源",
            "最近访问路径",
            "最近状态码",
        ]
    )
    for s in live_payload.get("sessions") or []:
        intel = s.get("intel") or {}
        lt = s.get("local_time") or {}
        lang = s.get("lang") or {}
        lc = s.get("locale_check") or {}
        local_str = ""
        if lt.get("local_time"):
            local_str = f"{lt.get('period_label', '')} {lt.get('local_time', '')} ({lt.get('utc_offset', '')})".strip()
        org_str = " ".join(p for p in (intel.get("asn") or "", intel.get("org") or intel.get("isp") or "") if p)
        lang_str = lang.get("label") or lang.get("primary") or ("缺失" if (lang.get("captured") and not lang.get("present")) else "-")
        channels_str = ", ".join(s.get("channels") or []) or "Direct"
        row = [
            s.get("last_time") or "",
            local_str or "-",
            lt.get("timezone") or intel.get("timezone") or "-",
            s.get("ip") or "",
            s.get("category_detail") or s.get("category") or "",
            "是" if s.get("high_intent") else "否",
            s.get("intent_score", 0),
            " / ".join(s.get("intent_reasons") or []),
            " / ".join(s.get("disguised_reasons") or []),
            s.get("hits", 0),
            s.get("unique_path_count", 0),
            intel.get("country") or "Unknown",
            intel.get("country_code") or "",
            intel.get("city") or "-",
            org_str or "-",
            intel.get("ip_type") or "-",
            intel.get("clean_label") or "-",
            intel.get("broadcast_label") or "-",
            lang_str,
            lc.get("label") or "-",
            s.get("device") or "-",
            s.get("os") or "-",
            s.get("browser") or "-",
            channels_str,
            s.get("source") or "-",
            s.get("latest_path") or "/",
            s.get("latest_status", 200),
        ]
        writer.writerow([_csv_safe_cell(cell) for cell in row])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def _evaluate_disguised_session(
    cat_name: str,
    intel_obj: dict[str, Any],
    locale_chk: dict[str, Any],
) -> tuple[bool, list[str]]:
    reasons_d: list[str] = []
    if cat_name == "human":
        if (
            intel_obj.get("is_datacenter")
            or intel_obj.get("is_vpn")
            or intel_obj.get("is_proxy")
            or intel_obj.get("is_tor")
            or (isinstance(intel_obj.get("risk_score"), (int, float)) and intel_obj["risk_score"] >= 60)
        ):
            reasons_d.append("机房/代理疑似伪装")
        if locale_chk.get("suspicious"):
            reasons_d.append(locale_chk["label"])
    return (bool(reasons_d), reasons_d)


def _compute_facets_from_rows(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    country_facets: Counter = Counter()
    country_labels: dict[str, str] = {}
    lang_facets: Counter = Counter()
    lang_labels: dict[str, str] = {}
    for r in rows:
        cc = r["_cc"]
        c_label = r["_country"]
        c_key = cc or c_label
        country_facets[c_key] += 1
        country_labels[c_key] = f"{c_label} ({cc})" if cc and cc not in c_label else c_label

        lang_info = r["lang"]
        if lang_info.get("captured"):
            if lang_info.get("present"):
                l_base = str(lang_info.get("base") or "").lower()
                if l_base:
                    lang_facets[l_base] += 1
                    lang_labels[l_base] = str(lang_info.get("label") or l_base)
            else:
                lang_facets["missing"] += 1
                lang_labels["missing"] = "缺失语言头"
    return {
        "countries": [
            {"code": k, "label": country_labels.get(k, k), "count": cnt}
            for k, cnt in country_facets.most_common(40)
        ],
        "langs": [
            {"code": k, "label": lang_labels.get(k, k), "count": cnt}
            for k, cnt in lang_facets.most_common(25)
        ],
    }


def refresh_snapshot_intel(snapshot: dict[str, Any], intel_svc: IpIntelService) -> None:
    """In-memory O(N) refresh of snapshot IP intel when intel_svc.version advances (zero disk I/O)."""
    cur_ver = intel_svc.version
    if snapshot.get("_intel_version") == cur_ver:
        return
    lock = snapshot.get("_lock")
    if lock is None:
        return
    with lock:
        if snapshot.get("_intel_version") == intel_svc.version:
            return
        rows = snapshot["scored_rows"]
        raw_events = snapshot.get("_raw_events") or []
        needed_ips = [r["ip"] for r in rows] + [ev["ip"] for ev in raw_events]
        intel_map = intel_svc.get_fast_many(needed_ips)
        high_intent_count = 0
        for r in rows:
            intel = intel_map.get(r["ip"]) or intel_svc.get_fast(r["ip"])
            r["intel"] = intel
            cc = str(intel.get("country_code") or "").upper().strip()
            c_label = str(intel.get("country") or "Unknown").strip()
            r["_cc"] = cc
            r["_country"] = c_label
            locale_check = evaluate_locale_consistency(
                country_code=cc,
                lang_info=r["lang"],
                sec_fetch_mode=r["sec_fetch_mode"],
                sec_fetch_site=r["sec_fetch_site"],
                browser=r["browser"],
                category=r["category"],
            )
            disguised_warning, disguised_reasons = _evaluate_disguised_session(r["category"], intel, locale_check)
            sess_stub = {
                "category": r["category"],
                "unique_paths": r["_unique_paths"],
                "product_paths": r["_product_paths"],
                "channels": r["channels"],
                "hit_conversion_path": r["_hit_conversion_path"],
            }
            high_intent, intent_score, intent_reasons = evaluate_high_intent(
                sess_stub,
                intel,
                disguised_warning,
                locale_check=locale_check,
                lang_info=r["lang"],
                sec_fetch_mode=r["sec_fetch_mode"],
            )
            r["locale_check"] = locale_check
            r["disguised_warning"] = disguised_warning
            r["disguised_reasons"] = disguised_reasons
            r["high_intent"] = high_intent
            r["intent_score"] = intent_score
            r["intent_reasons"] = intent_reasons
            if high_intent:
                high_intent_count += 1
        for ev in raw_events:
            ev["intel"] = intel_map.get(ev["ip"]) or intel_svc.get_fast(ev["ip"])
        if snapshot.get("_snapshot_cat") == "all":
            snapshot["counts"]["high_intent_ips"] = high_intent_count
        snapshot["facets"] = _compute_facets_from_rows(rows)
        snapshot["_intel_version"] = intel_svc.version


def build_live_snapshot(
    domain: str,
    window_key: str,
    category_filter: str,
    log_dir: str,
    intel_svc: IpIntelService,
    auto_deep_check: bool = True,
    internal_ips: set[str] | None = None,
    now_bjt: dt.datetime | None = None,
    *,
    sites: list[dict[str, Any]] | None = None,
    max_tail_bytes: int = MAX_TAIL_READ_BYTES,
) -> dict[str, Any]:
    """Scan logs once and build a full-window scored snapshot for fast multi-tab slicing/pagination/CSV."""
    if now_bjt is None:
        now_bjt = dt.datetime.now(rep.BJT)
    elif now_bjt.tzinfo is None:
        now_bjt = now_bjt.replace(tzinfo=rep.BJT)
    else:
        now_bjt = now_bjt.astimezone(rep.BJT)

    if window_key == "today":
        window_key = "24h"
    if window_key == "5m":
        since = now_bjt - dt.timedelta(minutes=5)
        window_label = "最近 5 分钟"
    elif window_key == "30m":
        since = now_bjt - dt.timedelta(minutes=30)
        window_label = "最近 30 分钟"
    elif window_key == "2h":
        since = now_bjt - dt.timedelta(hours=2)
        window_label = "最近 2 小时"
    else:
        window_key = "24h"
        since = now_bjt - dt.timedelta(hours=24)
        window_label = "过去 24 小时"

    prod_prefixes, conv_keywords = msd.get_site_rules(domain, sites=sites)
    tail_cap = max(1024 * 1024, int(max_tail_bytes))

    log_path = os.path.join(log_dir, f"{domain}.log")
    with _LOG_SCAN_SEM:
        lines, truncated, bytes_read = rep.tail_log_files_since(
            log_path, since, max_bytes=tail_cap
        )
    site_hosts = msd.build_site_hosts(domain)
    internal_ips = internal_ips if internal_ips is not None else set(rep.DEFAULT_INTERNAL_IPS)
    now_date = now_bjt.date()

    # First pass: parse entries within window into compact tuples and identify scanner/spoofed-UA crawler IPs
    parsed_items: list[
        tuple[str, float, dt.date, str, str, str, int, str, str, str, str, str, str, str]
    ] = []
    scanner_ips_in_window: set[str] = set()
    crawler_families_by_ip: dict[str, set[str]] = defaultdict(set)

    for raw_line in lines:
        entry = rep.parse_log_line(raw_line)
        if entry is None or entry.ts_bjt < since:
            continue
        cat, detail_label = classify_live_entry(entry, internal_ips)
        if cat in ("internal", "skip"):
            continue
        if cat == "scanner":
            scanner_ips_in_window.add(entry.ip)
        elif cat == "official_bot":
            fam = rep.OFFICIAL_CRAWLER_FAMILIES.get(detail_label, detail_label)
            crawler_families_by_ip[entry.ip].add(fam)
        parsed_items.append(
            (
                entry.ip,
                entry.ts_bjt.timestamp(),
                entry.ts_bjt.date(),
                entry.ts_bjt.strftime("%H:%M:%S"),
                entry.method,
                entry.clean_path,
                entry.status,
                entry.referer,
                entry.ua[:220],
                entry.accept_lang,
                entry.sec_fetch_site,
                entry.sec_fetch_mode,
                cat,
                detail_label,
            )
        )
    lines.clear()
    del lines

    spoofed_crawler_ips: set[str] = set(scanner_ips_in_window)
    for ip, fams in crawler_families_by_ip.items():
        if len(fams) >= 2:
            spoofed_crawler_ips.add(ip)

    counts_by_cat: Counter = Counter()
    ips_by_cat: dict[str, set[str]] = defaultdict(set)
    sessions: dict[tuple[str, str], dict[str, Any]] = {}
    # Always track human sessions across the entire window so high_intent_ips is 100% accurate on any tab
    extra_human_sessions: dict[str, dict[str, Any]] = {}
    track_extra_humans = category_filter not in ("all", "human", "high_intent")
    events: deque[dict[str, Any]] = deque(maxlen=150)

    for (
        ip,
        ts_epoch,
        ts_date,
        ts_hms,
        method,
        clean_path,
        status,
        referer,
        ua_trunc,
        accept_lang,
        sec_fetch_site,
        sec_fetch_mode,
        cat,
        detail_label,
    ) in parsed_items:
        # Unify spoofed-UA crawler hits into scanner so one scanner IP does not pollute official_bot
        if cat == "official_bot" and ip in spoofed_crawler_ips:
            cat = "scanner"
            detail_label = "伪造官方爬虫 UA 扫描"

        if cat != "human_other":
            counts_by_cat[cat] += 1
            ips_by_cat[cat].add(ip)

        if track_extra_humans and cat == "human":
            hs = extra_human_sessions.get(ip)
            if hs is None:
                hs = {
                    "ip": ip,
                    "category": "human",
                    "last_ts": ts_epoch,
                    "browser": detect_browser(ua_trunc),
                    "accept_lang": accept_lang,
                    "sec_fetch_site": sec_fetch_site,
                    "sec_fetch_mode": sec_fetch_mode,
                    "channels": set(),
                    "unique_paths": set(),
                    "product_paths": set(),
                    "hit_conversion_path": False,
                }
                extra_human_sessions[ip] = hs
            hs["unique_paths"].add(clean_path)
            if rep.is_product_content_path(clean_path, prefixes=prod_prefixes):
                hs["product_paths"].add(clean_path)
            if rep.is_high_intent_path(clean_path, keywords=conv_keywords) or detail_label == "规格书下载":
                hs["hit_conversion_path"] = True
            if accept_lang and (not hs["accept_lang"] or hs["accept_lang"] == "-" or ts_epoch >= hs["last_ts"]):
                hs["accept_lang"] = accept_lang
            if sec_fetch_site and (not hs["sec_fetch_site"] or hs["sec_fetch_site"] == "-"):
                hs["sec_fetch_site"] = sec_fetch_site
            if sec_fetch_mode and (not hs["sec_fetch_mode"] or hs["sec_fetch_mode"] == "-" or sec_fetch_mode == "navigate"):
                hs["sec_fetch_mode"] = sec_fetch_mode
            if ts_epoch >= hs["last_ts"]:
                hs["last_ts"] = ts_epoch
                hs["browser"] = detect_browser(ua_trunc)
            ref_info_h = rep.classify_referer(referer, site_hosts=site_hosts)
            if ref_info_h is not None:
                hs["channels"].add(ref_info_h[0])

        # Category filtering (high_intent filters human sessions post-scoring)
        if category_filter == "high_intent":
            if cat != "human":
                continue
        elif category_filter != "all":
            if cat != category_filter:
                continue

        device, os_name = rep.classify_device_and_os(ua_trunc)
        browser = detect_browser(ua_trunc)
        ref_info = rep.classify_referer(referer, site_hosts=site_hosts)
        source_label = ref_info[1] if ref_info is not None else "站内跳转"
        channel = ref_info[0] if ref_info is not None else "Internal"

        ts_str = ts_hms if ts_date == now_date else f"{ts_date.strftime('%m-%d')} {ts_hms}"

        events.append(
            {
                "time": ts_str,
                "ts": ts_epoch,
                "ip": ip,
                "category": cat,
                "category_detail": detail_label,
                "method": method,
                "path": clean_path,
                "status": status,
                "device": device,
                "os": os_name,
                "browser": browser,
                "_accept_lang": accept_lang,
                "sec_fetch_site": sec_fetch_site,
                "sec_fetch_mode": sec_fetch_mode,
                "source": source_label,
                "channel": channel,
                "ua": ua_trunc,
            }
        )

        # Keep human_other in raw event stream for debugging, NOT as a fake human session
        if cat == "human_other":
            continue

        skey = (ip, cat)
        sess = sessions.get(skey)
        if sess is None:
            sess = {
                "ip": ip,
                "category": cat,
                "category_detail": detail_label,
                "first_time": ts_str,
                "last_time": ts_str,
                "last_ts": ts_epoch,
                "hits": 0,
                "device": device,
                "os": os_name,
                "browser": browser,
                "ua": ua_trunc,
                "accept_lang": accept_lang,
                "sec_fetch_site": sec_fetch_site,
                "sec_fetch_mode": sec_fetch_mode,
                "sources": Counter(),
                "channels": set(),
                "unique_paths": set(),
                "product_paths": set(),
                "hit_conversion_path": False,
                "statuses": Counter(),
                "trail": deque(maxlen=25),
            }
            sessions[skey] = sess

        sess["hits"] += 1
        sess["statuses"][status] += 1
        sess["unique_paths"].add(clean_path)
        if rep.is_product_content_path(clean_path, prefixes=prod_prefixes):
            sess["product_paths"].add(clean_path)
        if rep.is_high_intent_path(clean_path, keywords=conv_keywords) or detail_label == "规格书下载":
            sess["hit_conversion_path"] = True
        if accept_lang:
            if not sess["accept_lang"] or (sess["accept_lang"] == "-" and accept_lang != "-"):
                sess["accept_lang"] = accept_lang
            elif accept_lang != "-" and ts_epoch >= sess["last_ts"]:
                sess["accept_lang"] = accept_lang
        if sec_fetch_site:
            if not sess["sec_fetch_site"] or (sess["sec_fetch_site"] == "-" and sec_fetch_site != "-"):
                sess["sec_fetch_site"] = sec_fetch_site
        if sec_fetch_mode:
            if not sess["sec_fetch_mode"] or (sess["sec_fetch_mode"] == "-" and sec_fetch_mode != "-"):
                sess["sec_fetch_mode"] = sec_fetch_mode
            elif sec_fetch_mode == "navigate":
                sess["sec_fetch_mode"] = "navigate"
        if ts_epoch >= sess["last_ts"]:
            sess["last_ts"] = ts_epoch
            sess["last_time"] = ts_str
            sess["device"] = device
            sess["os"] = os_name
            sess["browser"] = browser
            sess["ua"] = ua_trunc
        if channel != "Internal":
            sess["sources"][source_label] += 1
            sess["channels"].add(channel)
        sess["trail"].append(
            {
                "time": ts_str,
                "method": method,
                "status": status,
                "path": clean_path,
                "source": source_label,
            }
        )

    parsed_items.clear()
    del parsed_items

    # Full-window scan: keep ALL sessions in window (never truncate at 150 before scoring/filtering!)
    all_sessions_list = list(sessions.values())
    recent_events = list(reversed(events))

    # Batch-fetch intel for all distinct IPs in ONE SQLite/RAM lookup
    intel_ver_before = intel_svc.version
    all_needed_ips = (
        [s["ip"] for s in all_sessions_list]
        + [ev["ip"] for ev in recent_events]
        + list(extra_human_sessions.keys())
    )
    intel_map = intel_svc.get_fast_many(all_needed_ips)

    high_intent_count = 0
    if track_extra_humans:
        for hs in extra_human_sessions.values():
            h_intel = intel_map.get(hs["ip"]) or intel_svc.get_fast(hs["ip"])
            h_lang = rep.parse_accept_language(hs["accept_lang"])
            h_lc = evaluate_locale_consistency(
                country_code=str(h_intel.get("country_code") or ""),
                lang_info=h_lang,
                sec_fetch_mode=hs["sec_fetch_mode"],
                sec_fetch_site=hs["sec_fetch_site"],
                browser=hs["browser"],
                category="human",
            )
            h_disg, _ = _evaluate_disguised_session("human", h_intel, h_lc)
            is_hi, _sc, _rs = evaluate_high_intent(
                hs,
                h_intel,
                h_disg,
                locale_check=h_lc,
                lang_info=h_lang,
                sec_fetch_mode=hs["sec_fetch_mode"],
            )
            if is_hi:
                high_intent_count += 1

    total_in_category = 0
    scored_rows: list[dict[str, Any]] = []
    deep_check_priority: list[tuple[int, float, str]] = []

    for s in all_sessions_list:
        intel = intel_map.get(s["ip"]) or intel_svc.get_fast(s["ip"])
        lang_info = rep.parse_accept_language(s["accept_lang"])
        locale_check = evaluate_locale_consistency(
            country_code=str(intel.get("country_code") or ""),
            lang_info=lang_info,
            sec_fetch_mode=s["sec_fetch_mode"],
            sec_fetch_site=s["sec_fetch_site"],
            browser=s["browser"],
            category=s["category"],
        )
        disguised_warning, disguised_reasons = _evaluate_disguised_session(s["category"], intel, locale_check)
        high_intent, intent_score, intent_reasons = evaluate_high_intent(
            s,
            intel,
            disguised_warning,
            locale_check=locale_check,
            lang_info=lang_info,
            sec_fetch_mode=s["sec_fetch_mode"],
        )
        if not track_extra_humans and high_intent:
            high_intent_count += 1
        if category_filter == "high_intent" and not high_intent:
            continue

        total_in_category += 1

        if auto_deep_check and s["category"] == "human":
            deep_check_priority.append((1 if high_intent else 0, s["last_ts"], s["ip"]))

        cc = str(intel.get("country_code") or "").upper().strip()
        c_label = str(intel.get("country") or "Unknown").strip()
        primary_source = s["sources"].most_common(1)[0][0] if s["sources"] else "Direct / No Referrer"
        latest_path = s["trail"][-1]["path"] if s["trail"] else "/"
        latest_status = s["trail"][-1]["status"] if s["trail"] else 200
        scored_rows.append(
            {
                "_last_ts": s["last_ts"],
                "_cc": cc,
                "_country": c_label,
                "_unique_paths": tuple(s["unique_paths"]),
                "_product_paths": tuple(s["product_paths"]),
                "_hit_conversion_path": bool(s["hit_conversion_path"]),
                "ip": s["ip"],
                "category": s["category"],
                "category_detail": s["category_detail"],
                "disguised_warning": disguised_warning,
                "disguised_reasons": disguised_reasons,
                "high_intent": high_intent,
                "intent_score": intent_score,
                "intent_reasons": intent_reasons,
                "last_time": s["last_time"],
                "hits": s["hits"],
                "unique_path_count": len(s["unique_paths"]),
                "latest_status": latest_status,
                "device": s["device"],
                "os": s["os"],
                "browser": s["browser"],
                "ua": s["ua"],
                "lang": lang_info,
                "locale_check": locale_check,
                "sec_fetch_site": s["sec_fetch_site"],
                "sec_fetch_mode": s["sec_fetch_mode"],
                "channels": sorted(s["channels"]),
                "source": primary_source,
                "latest_path": latest_path,
                "trail": list(reversed(s["trail"])),
                "intel": intel,
            }
        )

    if auto_deep_check and deep_check_priority:
        deep_check_priority.sort(key=lambda t: (-t[0], -t[1]))
        human_ips = [t[2] for t in deep_check_priority[:10]]
        intel_svc.schedule_background_check(human_ips, max_new=6)

    for ev in recent_events:
        ev_lang = rep.parse_accept_language(ev.pop("_accept_lang", ""))
        ev["lang_primary"] = ev_lang["primary"] if ev_lang["captured"] else ""
        ev["lang_label"] = ev_lang["label"] if ev_lang["captured"] else ""
        ev["intel"] = intel_map.get(ev["ip"]) or intel_svc.get_fast(ev["ip"])

    return {
        "_lock": threading.Lock(),
        "_intel_version": intel_ver_before,
        "_snapshot_cat": category_filter,
        "_raw_events": recent_events,
        "domain": domain,
        "window": window_key,
        "window_label": window_label,
        "updated": now_bjt.strftime("%Y-%m-%d %H:%M:%S UTC+8"),
        "truncated": truncated,
        "scanned_mb": round(bytes_read / (1024 * 1024), 2),
        "max_tail_mb": int(tail_cap // (1024 * 1024)),
        "total_in_category": total_in_category,
        "counts": {
            "human_hits": counts_by_cat["human"],
            "human_ips": len(ips_by_cat["human"]),
            "high_intent_ips": high_intent_count,
            "official_bot_hits": counts_by_cat["official_bot"],
            "official_bot_ips": len(ips_by_cat["official_bot"]),
            "other_bot_hits": counts_by_cat["other_bot"],
            "other_bot_ips": len(ips_by_cat["other_bot"]),
            "scanner_hits": counts_by_cat["scanner"],
            "scanner_ips": len(ips_by_cat["scanner"]),
        },
        "facets": _compute_facets_from_rows(scored_rows),
        "scored_rows": scored_rows,
        "events": recent_events,
    }


def slice_live_snapshot(
    snapshot: dict[str, Any],
    *,
    category_filter: str = "",
    page: int = 1,
    page_size: int = DEFAULT_PAGE_SIZE,
    sort_by: str = "recent",
    country_filter: str = "",
    lang_filter: str = "",
    channel_filter: str = "",
    q_filter: str = "",
    hide_disguised: bool = False,
    return_all_sessions: bool = False,
    include_events: bool = True,
    intel_svc: IpIntelService | None = None,
) -> dict[str, Any]:
    """Filter, sort, and paginate a shared live snapshot in milliseconds without re-reading logs."""
    if intel_svc is not None:
        refresh_snapshot_intel(snapshot, intel_svc)

    if sort_by not in ("recent", "pv", "intent"):
        sort_by = "recent"
    if page_size not in ALLOWED_PAGE_SIZES:
        page_size = DEFAULT_PAGE_SIZE
    page = max(1, int(page or 1))
    cf = (country_filter or "").strip()
    cf_up = cf.upper()
    cf_low = cf.lower()
    lf = (lang_filter or "").strip().lower()
    chf_raw = (channel_filter or "").strip()
    chf = CHANNEL_FILTER_ALIASES.get(chf_raw, chf_raw)
    qf = (q_filter or "").strip().lower()

    active_cat = (category_filter or "").strip()
    if active_cat and active_cat != "all" and snapshot.get("_snapshot_cat") == "all":
        if active_cat == "high_intent":
            cat_rows = [r for r in snapshot["scored_rows"] if r["high_intent"]]
        else:
            cat_rows = [r for r in snapshot["scored_rows"] if r["category"] == active_cat]
        total_in_cat = len(cat_rows)
        facets_out = _compute_facets_from_rows(cat_rows)
    else:
        cat_rows = snapshot["scored_rows"]
        total_in_cat = snapshot["total_in_category"]
        facets_out = snapshot["facets"]

    filtered: list[dict[str, Any]] = []
    for r in cat_rows:
        if hide_disguised and r["disguised_warning"]:
            continue
        if cf:
            if cf_up != r["_cc"] and cf_low != r["_country"].lower():
                continue
        if lf:
            lang_info = r["lang"]
            if lf == "exclude_zh":
                if lang_info.get("present") and str(lang_info.get("base") or "").lower() == "zh":
                    continue
            elif lf == "missing":
                if not (lang_info.get("captured") and not lang_info.get("present")):
                    continue
            else:
                if not lang_info.get("present"):
                    continue
                if (
                    str(lang_info.get("base") or "").lower() != lf
                    and str(lang_info.get("primary") or "").lower() != lf
                ):
                    continue
        if chf:
            chans = r["channels"]
            if chf == "Direct":
                if "Direct" not in chans and chans:
                    continue
            elif chf not in chans:
                continue
        if qf:
            intel = r["intel"]
            haystack_parts = (
                r["ip"],
                r["latest_path"],
                r["source"],
                r["_country"],
                r["_cc"],
                str(intel.get("city") or ""),
                str(intel.get("org") or ""),
                str(intel.get("isp") or ""),
                str(intel.get("asn") or ""),
                r["ua"],
            )
            if not any(qf in part.lower() for part in haystack_parts if part):
                if not any(qf in up.lower() for up in r["_unique_paths"]):
                    continue
        filtered.append(r)

    if sort_by == "pv":
        filtered.sort(key=lambda r: (-r["hits"], -r["_last_ts"]))
    elif sort_by == "intent":
        filtered.sort(key=lambda r: (-int(r["high_intent"]), -r["intent_score"], -r["hits"], -r["_last_ts"]))
    else:
        filtered.sort(key=lambda r: -r["_last_ts"])

    filtered_total = len(filtered)
    total_pages = max(1, (filtered_total + page_size - 1) // page_size)
    if return_all_sessions:
        selected_rows = filtered[:MAX_CSV_EXPORT_ROWS]
        page = 1
    else:
        page = min(page, total_pages)
        start_idx = (page - 1) * page_size
        selected_rows = filtered[start_idx : start_idx + page_size]

    session_out: list[dict[str, Any]] = []
    for row in selected_rows:
        out_row = dict(row)
        last_ts = out_row.pop("_last_ts")
        out_row.pop("_cc", None)
        out_row.pop("_country", None)
        out_row.pop("_unique_paths", None)
        out_row.pop("_product_paths", None)
        out_row.pop("_hit_conversion_path", None)
        intel = out_row["intel"]
        out_row["local_time"] = format_visitor_local_time(
            last_ts,
            str(intel.get("timezone") or ""),
            intel.get("tz_offset_sec") if isinstance(intel.get("tz_offset_sec"), int) else None,
        )
        session_out.append(out_row)

    events_out: list[dict[str, Any]] = []
    if include_events:
        raw_events = snapshot.get("_raw_events") or snapshot.get("events") or []
        hi_ips = {r["ip"] for r in cat_rows} if active_cat == "high_intent" else None
        for ev in raw_events:
            if active_cat and active_cat != "all" and snapshot.get("_snapshot_cat") == "all":
                if active_cat == "high_intent":
                    if ev["category"] != "human" or (hi_ips is not None and ev["ip"] not in hi_ips):
                        continue
                elif ev["category"] != active_cat:
                    continue
            ev_copy = dict(ev)
            ev_intel = ev_copy.get("intel") or {}
            ev_copy["local_time"] = format_visitor_local_time(
                ev_copy["ts"],
                str(ev_intel.get("timezone") or ""),
                ev_intel.get("tz_offset_sec") if isinstance(ev_intel.get("tz_offset_sec"), int) else None,
            )
            events_out.append(ev_copy)

    return {
        "domain": snapshot["domain"],
        "window": snapshot["window"],
        "window_label": snapshot["window_label"],
        "updated": snapshot["updated"],
        "truncated": snapshot["truncated"],
        "scanned_mb": snapshot["scanned_mb"],
        "max_tail_mb": snapshot["max_tail_mb"],
        "counts": snapshot["counts"],
        "pagination": {
            "page": page,
            "page_size": page_size,
            "total_sessions": total_in_cat,
            "filtered_sessions": filtered_total,
            "total_pages": total_pages,
            "has_prev": page > 1,
            "has_next": page < total_pages,
            "sort": sort_by,
        },
        "facets": facets_out,
        "sessions": session_out,
        "events": events_out,
    }


def query_live_data(
    domain: str,
    window_key: str,
    category_filter: str,
    log_dir: str,
    intel_svc: IpIntelService,
    auto_deep_check: bool = True,
    internal_ips: set[str] | None = None,
    now_bjt: dt.datetime | None = None,
    *,
    sites: list[dict[str, Any]] | None = None,
    page: int = 1,
    page_size: int = DEFAULT_PAGE_SIZE,
    sort_by: str = "recent",
    country_filter: str = "",
    lang_filter: str = "",
    channel_filter: str = "",
    q_filter: str = "",
    hide_disguised: bool = False,
    return_all_sessions: bool = False,
    include_events: bool = True,
    max_tail_bytes: int = MAX_TAIL_READ_BYTES,
) -> dict[str, Any]:
    """Build real-time visitor sessions (full-window scan, server-side filter/sort/pagination) and raw hit stream."""
    snap = build_live_snapshot(
        domain=domain,
        window_key=window_key,
        category_filter=category_filter,
        log_dir=log_dir,
        intel_svc=intel_svc,
        auto_deep_check=auto_deep_check,
        internal_ips=internal_ips,
        now_bjt=now_bjt,
        sites=sites,
        max_tail_bytes=max_tail_bytes,
    )
    return slice_live_snapshot(
        snap,
        category_filter=category_filter,
        page=page,
        page_size=page_size,
        sort_by=sort_by,
        country_filter=country_filter,
        lang_filter=lang_filter,
        channel_filter=channel_filter,
        q_filter=q_filter,
        hide_disguised=hide_disguised,
        return_all_sessions=return_all_sessions,
        include_events=include_events,
    )


def query_ip_cross_site(
    ip: str,
    log_dir: str,
    sites: list[dict[str, str]],
    internal_ips: set[str] | None = None,
    now_bjt: dt.datetime | None = None,
) -> dict[str, Any]:
    """Read-only scan of rolling 24h activity for a single IP across all monitored sites."""
    if now_bjt is None:
        now_bjt = dt.datetime.now(rep.BJT)
    elif now_bjt.tzinfo is None:
        now_bjt = now_bjt.replace(tzinfo=rep.BJT)
    else:
        now_bjt = now_bjt.astimezone(rep.BJT)
    now_date = now_bjt.date()
    since = now_bjt - dt.timedelta(hours=24)
    internal_ips_set = internal_ips if internal_ips is not None else set(rep.DEFAULT_INTERNAL_IPS)
    needle = ip + " "
    prefix_bytes = needle.encode("utf-8")
    matches: list[dict[str, Any]] = []
    truncated_sites: list[str] = []

    for site in sites:
        domain = site["domain"]
        log_path = os.path.join(log_dir, f"{domain}.log")
        lines, trunc, _br = rep.tail_log_files_since(
            log_path,
            since,
            max_bytes=CROSS_SITE_TAIL_BYTES,
            line_prefix=prefix_bytes,
        )
        if trunc:
            truncated_sites.append(domain)
        hits = 0
        cats: Counter = Counter()
        statuses: Counter = Counter()
        latest_time = ""
        latest_path = ""
        for raw in lines:
            if not raw.startswith(needle):
                continue
            entry = rep.parse_log_line(raw)
            if entry is None or entry.ts_bjt < since or entry.ip != ip:
                continue
            cat, detail = classify_live_entry(entry, internal_ips_set)
            if cat in ("internal", "skip"):
                continue
            hits += 1
            cats[detail if cat in ("official_bot", "scanner") else cat] += 1
            statuses[str(entry.status)] += 1
            hms = entry.ts_bjt.strftime("%H:%M:%S")
            latest_time = hms if entry.ts_bjt.date() == now_date else f"{entry.ts_bjt.strftime('%m-%d')} {hms}"
            latest_path = entry.clean_path
        lines.clear()
        if hits > 0:
            matches.append(
                {
                    "domain": domain,
                    "label": site["label"],
                    "hits": hits,
                    "top_category": cats.most_common(1)[0][0] if cats else "-",
                    "statuses": dict(statuses),
                    "latest_time": latest_time,
                    "latest_path": latest_path,
                }
            )

    matches.sort(key=lambda m: -m["hits"])
    return {
        "ip": ip,
        "window": "24h",
        "window_label": "过去 24 小时",
        "date": f"{since.strftime('%m-%d %H:%M')} ~ {now_bjt.strftime('%m-%d %H:%M UTC+8')}",
        "sites_hit": len(matches),
        "total_hits": sum(m["hits"] for m in matches),
        "truncated_sites": truncated_sites,
        "matches": matches,
    }


def render_live_ui_html(
    sites: list[dict[str, Any]],
    portal_domain: str = "analytics.example.com",
) -> str:
    default_site = sites[0]["domain"] if sites else "example.com"
    site_options = "".join(
        f'<option value="{html.escape(s["domain"])}">{html.escape(s["domain"])}（{html.escape(s["label"])}）</option>'
        for s in sites
    )
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow, noarchive">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%23C8102E'/%3E%3Ccircle cx='16' cy='16' r='7' fill='%23fff'/%3E%3C/svg%3E">
<title>实时访客监控与 IP 体检 · {html.escape(portal_domain)}</title>
<style>
  :root {{
    --ink: #101418; --muted: #64748B; --bg: #F4F6F8; --card: #FFFFFF; --line: #E2E8F0;
    --accent: #C8102E; --green: #0F766E; --green-bg: #CCFBF1;
    --blue: #1D4ED8; --blue-bg: #DBEAFE; --purple: #6D28D9; --purple-bg: #EDE9FE;
    --red: #B91C1C; --red-bg: #FEE2E2; --amber: #92400E; --amber-bg: #FEF3C7;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--ink); font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei","Segoe UI",sans-serif; font-size:13.5px; line-height:1.5; }}
  .topbar {{ background:var(--ink); color:#FFF; border-bottom:3px solid var(--accent); padding:10px 16px; position:sticky; top:0; z-index:50; }}
  .topbar-inner {{ max-width:1440px; margin:0 auto; display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; }}
  .brand-row {{ display:flex; align-items:center; gap:8px; flex-wrap:wrap; }}
  .back-btn {{ background:var(--accent); color:#FFF; text-decoration:none; font-weight:600; padding:6px 11px; border-radius:6px; font-size:12.5px; }}
  .back-btn:hover {{ background:#A50D26; }}
  .ga-btn {{ background:#1E293B; color:#E2E8F0; text-decoration:none; border:1px solid #334155; padding:5px 10px; border-radius:6px; font-size:12.5px; }}
  .ga-btn:hover {{ background:#334155; color:#FFF; }}
  .topbar select {{ background:#1E293B; color:#FFF; border:1px solid #334155; border-radius:6px; padding:5px 9px; font-size:12.5px; height:32px; }}
  .ctrl-row {{ display:flex; align-items:center; gap:7px; flex-wrap:wrap; }}
  .pill-btn {{ background:#1E293B; color:#CBD5E1; border:1px solid #334155; border-radius:6px; padding:5px 9px; font-size:12px; cursor:pointer; }}
  .pill-btn.active, .pill-btn:hover {{ background:#FFF; color:var(--ink); border-color:#FFF; font-weight:600; }}
  .wrap {{ max-width:1440px; margin:16px auto 38px; padding:0 14px; }}
  .stats-grid {{ display:grid; grid-template-columns:repeat(4, minmax(0,1fr)); gap:11px; margin-bottom:12px; }}
  .stat-card {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px 14px; cursor:pointer; transition:border-color .15s, box-shadow .15s; }}
  .stat-card:hover, .stat-card.active {{ border-color:var(--accent); box-shadow:0 4px 14px rgba(16,20,24,.07); }}
  .stat-lbl {{ font-size:12px; color:var(--muted); display:flex; align-items:center; justify-content:space-between; }}
  .stat-val {{ font-size:21px; font-weight:700; margin-top:3px; font-variant-numeric:tabular-nums; }}
  .stat-sub {{ font-size:11.5px; color:#475569; margin-top:2px; }}
  .toolbar {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:10px 12px; margin-bottom:10px; display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; }}
  .filter-bar {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:9px 12px; margin-bottom:12px; display:flex; flex-wrap:wrap; align-items:center; gap:8px; }}
  .filter-bar select, .filter-bar input[type=text] {{ background:#F8FAFC; color:var(--ink); border:1px solid #CBD5E1; border-radius:6px; padding:4px 8px; font-size:12px; height:30px; }}
  .filter-bar input[type=text] {{ width:195px; }}
  .chk-lbl {{ display:inline-flex; align-items:center; gap:5px; font-size:12px; color:#334155; cursor:pointer; user-select:none; padding:0 4px; }}
  .filter-right {{ margin-left:auto; display:flex; align-items:center; gap:6px; flex-wrap:wrap; }}
  .tabs {{ display:flex; gap:5px; flex-wrap:wrap; }}
  .tab {{ border:1px solid #CBD5E1; background:#FFF; color:var(--ink); border-radius:6px; padding:5px 10px; font-size:12.5px; cursor:pointer; font-weight:600; }}
  .tab.active {{ background:var(--ink); color:#FFF; border-color:var(--ink); }}
  .tab.gold {{ border-color:#F59E0B; color:#92400E; background:#FFFBEB; }}
  .tab.gold.active {{ background:#D97706; color:#FFF; border-color:#D97706; }}
  .lookup-box {{ display:flex; align-items:center; gap:6px; }}
  .lookup-box input {{ background:#F8FAFC; color:var(--ink); border:1px solid #CBD5E1; border-radius:6px; padding:5px 9px; font-size:12.5px; height:30px; width:185px; }}
  .btn-sm {{ border:1px solid #CBD5E1; background:#FFF; color:var(--ink); border-radius:6px; padding:4px 8px; font-size:11.5px; cursor:pointer; font-weight:600; white-space:nowrap; }}
  .btn-sm:hover {{ background:#F1F5F9; }}
  .btn-sm:disabled {{ opacity:.45; cursor:not-allowed; }}
  .btn-sm.red {{ background:var(--accent); color:#FFF; border-color:var(--accent); }}
  .btn-sm.red:hover {{ background:#A50D26; }}
  .btn-sm.green {{ background:var(--green); color:#FFF; border-color:var(--green); }}
  .btn-sm.green:hover {{ background:#115E59; }}
  .panel {{ background:var(--card); border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
  .table-wrap {{ overflow-x:auto; }}
  table {{ width:100%; border-collapse:collapse; font-size:12.5px; }}
  th {{ background:#F8FAFC; color:#475569; font-weight:600; text-align:left; padding:8px 8px; border-bottom:1px solid #CBD5E1; white-space:nowrap; }}
  table.live-tbl th {{ white-space:normal; word-break:keep-all; line-height:1.3; font-size:12px; }}
  td {{ padding:8px 8px; border-bottom:1px solid #EEF2F6; vertical-align:top; }}
  tr:hover td {{ background:#FAFBFD; }}
  .col-time {{ width:94px; white-space:nowrap; }}
  .col-type {{ min-width:112px; max-width:162px; }}
  .col-ip {{ min-width:148px; max-width:190px; }}
  .col-intel {{ min-width:148px; max-width:205px; }}
  .col-dev {{ min-width:138px; max-width:186px; }}
  .path-cell {{ min-width:170px; max-width:265px; }}
  .path-url {{ overflow-wrap:break-word; word-break:break-word; font-size:12px; }}
  .actions-col {{ position:sticky; right:0; background:var(--card); box-shadow:-6px 0 12px -8px rgba(15,23,42,.15); z-index:2; white-space:nowrap; width:142px; }}
  th.actions-col {{ background:#F8FAFC; z-index:3; white-space:nowrap !important; }}
  tr:hover td.actions-col {{ background:#FAFBFD; }}
  .action-btns {{ display:flex; flex-wrap:nowrap; gap:4px; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; }}
  .tag {{ display:inline-block; font-size:11px; font-weight:600; padding:1.5px 6px; border-radius:999px; margin:0 3px 3px 0; white-space:normal; max-width:100%; line-height:1.3; vertical-align:top; }}
  .t-human {{ background:var(--green-bg); color:var(--green); }}
  .t-intent {{ background:#FEF3C7; color:#92400E; border:1px solid #F59E0B; }}
  .t-official {{ background:var(--blue-bg); color:var(--blue); }}
  .t-bot {{ background:var(--purple-bg); color:var(--purple); }}
  .t-scanner {{ background:var(--red-bg); color:var(--red); }}
  .t-clean {{ background:#DCFCE7; color:#166534; }}
  .t-warn {{ background:var(--amber-bg); color:var(--amber); }}
  .t-risk {{ background:var(--red-bg); color:var(--red); }}
  .t-neutral {{ background:#F1F5F9; color:#334155; }}
  .t-broadcast {{ background:#FFEDD5; color:#9A3412; }}
  .t-native {{ background:#E0F2FE; color:#075985; }}
  .st {{ display:inline-block; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:11px; font-weight:700; padding:1px 5px; border-radius:4px; }}
  .st-2xx {{ background:#DCFCE7; color:#166534; }}
  .st-3xx {{ background:#F1F5F9; color:#475569; }}
  .st-4xx {{ background:#FEF3C7; color:#92400E; }}
  .st-5xx {{ background:#FEE2E2; color:#B91C1C; }}
  .muted {{ color:var(--muted); font-size:11.5px; }}
  .trail-box {{ margin:0; background:#F8FAFC; border:1px solid #E2E8F0; border-left:3px solid var(--accent); border-radius:6px; padding:10px 12px; font-size:12px; }}
  .trail-tr td {{ background:#FAFBFD; padding-top:4px; padding-bottom:12px; }}
  .trail-row {{ display:flex; gap:12px; align-items:center; padding:4px 0; border-bottom:1px dashed #E2E8F0; }}
  .trail-row:last-child {{ border-bottom:none; }}
  .trail-path {{ overflow-wrap:anywhere; word-break:break-word; flex:1; }}
  .manual-res {{ background:#FFF; border:1px solid #CBD5E1; border-left:4px solid var(--accent); border-radius:8px; padding:12px 16px; margin-bottom:12px; display:none; }}
  .trunc-warn {{ background:#FFFBEB; border:1px solid #FCD34D; color:#92400E; border-radius:8px; padding:8px 14px; margin-bottom:10px; font-size:12.5px; display:none; }}
  .cross-wrap {{ overflow-x:auto; margin-top:8px; }}
  .cross-tbl {{ width:100%; font-size:12px; border:1px solid #E2E8F0; border-radius:6px; overflow:hidden; }}
  .cross-tbl th, .cross-tbl td {{ padding:5px 8px; }}
  .live-dot {{ display:inline-block; width:8px; height:8px; border-radius:50%; background:#22C55E; margin-right:5px; }}
  .tab-sep {{ width:1px; background:#CBD5E1; margin:0 4px; }}
  .pager-bar {{ display:none; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:10px; padding:10px 14px; background:#F8FAFC; border-top:1px solid var(--line); font-size:12.5px; }}
  .pager-ctrl {{ display:flex; align-items:center; gap:6px; flex-wrap:wrap; }}
  .pager-ctrl select {{ background:#FFF; color:var(--ink); border:1px solid #CBD5E1; border-radius:6px; padding:3px 7px; font-size:12px; height:28px; }}
  .trends-wrap {{ padding:16px; }}
  .trends-head {{ display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:10px; margin-bottom:12px; }}
  .trends-kpis {{ display:grid; grid-template-columns:repeat(4, minmax(0,1fr)); gap:10px; margin-bottom:14px; }}
  .trends-kpi {{ background:#F8FAFC; border:1px solid #E2E8F0; border-radius:8px; padding:10px 12px; }}
  .trends-kpi .k-lbl {{ font-size:11.5px; color:var(--muted); }}
  .trends-kpi .k-val {{ font-size:19px; font-weight:700; margin-top:2px; font-variant-numeric:tabular-nums; }}
  .trends-svg-box {{ background:#FFF; border:1px solid #E2E8F0; border-radius:8px; padding:12px; margin-bottom:14px; overflow-x:auto; }}
  .trends-legend {{ display:flex; gap:14px; flex-wrap:wrap; font-size:12px; color:#475569; margin-bottom:6px; }}
  .lg-dot {{ display:inline-block; width:10px; height:10px; border-radius:2px; margin-right:5px; vertical-align:middle; }}
  @media (max-width: 1180px) {{
    .path-cell {{ min-width:150px; max-width:220px; }}
  }}
  @media (max-width: 960px) {{
    .stats-grid, .trends-kpis {{ grid-template-columns:repeat(2, minmax(0,1fr)); }}
  }}
  @media (max-width: 768px) {{
    .topbar {{ padding:10px 12px; position:static; }}
    .topbar-inner {{ gap:8px; }}
    .brand-row {{ width:100%; gap:6px; }}
    .brand-row select {{ flex:1 1 100%; width:100%; height:36px; }}
    .back-btn, .ga-btn {{ font-size:12px; padding:6px 10px; }}
    .ctrl-row {{ width:100%; gap:6px; }}
    .pill-btn {{ padding:6px 9px; font-size:12px; min-height:34px; }}
    #updated-at {{ width:100%; font-size:11.5px; }}
    .wrap {{ margin:12px auto 28px; padding:0 10px; }}
    .stats-grid {{ gap:8px; margin-bottom:10px; }}
    .stat-card {{ padding:10px 12px; }}
    .stat-lbl .tag {{ display:none; }}
    .stat-val {{ font-size:17px; }}
    .stat-sub {{ font-size:11px; }}
    .toolbar, .filter-bar {{ padding:10px; gap:7px; margin-bottom:10px; }}
    .filter-bar select, .filter-bar input[type=text] {{ flex:1 1 calc(50% - 6px); min-width:0; width:auto; height:34px; }}
    .filter-right {{ width:100%; margin-left:0; }}
    .filter-right .btn-sm {{ flex:1 1 auto; min-height:34px; text-align:center; }}
    .tabs {{ width:100%; gap:5px; }}
    .tab-sep {{ display:none; }}
    .tab {{ padding:6px 9px; font-size:12px; min-height:34px; }}
    .lookup-box {{ width:100%; }}
    .lookup-box input {{ flex:1; min-width:0; width:auto; height:36px; }}
    .lookup-box .btn-sm {{ min-height:36px; padding:6px 12px; }}
    .panel {{ background:transparent; border:none; overflow:visible; }}
    .table-wrap {{ overflow:visible; }}
    .pager-bar {{ border:1px solid var(--line); border-radius:10px; background:var(--card); margin-top:8px; }}
    .trends-wrap {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px; }}
    table.live-tbl, table.live-tbl tbody, table.live-tbl tr, table.live-tbl td {{ display:block; width:100%; }}
    table.live-tbl thead {{ display:none; }}
    table.live-tbl tr.visitor-row {{ background:var(--card); border:1px solid var(--line); border-radius:10px; margin-bottom:10px; padding:10px 12px; box-shadow:0 1px 3px rgba(15,23,42,.04); }}
    table.live-tbl tr.visitor-row.has-trail {{ border-bottom-left-radius:0; border-bottom-right-radius:0; margin-bottom:0; border-bottom:none; }}
    table.live-tbl tr.trail-tr {{ background:#F8FAFC; border:1px solid var(--line); border-top:none; border-radius:0 0 10px 10px; margin-bottom:10px; padding:0 10px 10px; }}
    table.live-tbl tr.trail-tr td {{ padding:0; border:none; background:transparent; }}
    table.live-tbl tr.visitor-row td {{ padding:5px 0; border-bottom:1px dashed #EEF2F6; max-width:none !important; min-width:0 !important; width:100% !important; white-space:normal !important; }}
    table.live-tbl tr.visitor-row td:last-child {{ border-bottom:none; padding-bottom:0; padding-top:8px; }}
    table.live-tbl tr.visitor-row td[data-label]::before {{ content:attr(data-label); display:block; font-size:11px; font-weight:600; color:var(--muted); margin-bottom:2px; }}
    table.live-tbl td.actions-col {{ position:static; box-shadow:none; background:transparent !important; }}
    table.live-tbl td.actions-col::before {{ display:none !important; }}
    .action-btns {{ flex-wrap:wrap; gap:6px; }}
    .action-btns .btn-sm {{ flex:1 1 auto; min-height:36px; text-align:center; }}
    .trail-row {{ flex-wrap:wrap; gap:6px; align-items:flex-start; }}
    .trail-path {{ flex:1 1 100%; order:3; font-size:11.5px; }}
  }}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand-row">
      <a class="back-btn" href="../index.html">← 多站总览</a>
      <select id="site-select" aria-label="选择监控站点">{site_options}</select>
      <a id="ga-link" class="ga-btn" href="../sites/{html.escape(default_site)}/7d.html">进入中文 GoAccess 报表</a>
    </div>
    <div class="ctrl-row">
      <button class="pill-btn" data-win="5m">最近 5 分钟</button>
      <button class="pill-btn active" data-win="30m">最近 30 分钟</button>
      <button class="pill-btn" data-win="2h">最近 2 小时</button>
      <button class="pill-btn" data-win="24h">过去 24 小时</button>
      <button id="auto-btn" class="pill-btn active"><span class="live-dot"></span>每 5 秒刷新</button>
      <span id="updated-at" style="font-size:12px;color:#94A3B8;">加载中...</span>
    </div>
  </div>
</header>

<main class="wrap">
  <section class="stats-grid" aria-label="真人与爬虫分流统计">
    <div class="stat-card" data-cat="human">
      <div class="stat-lbl"><span>🟢 真人访客 (GET 200)</span><span class="tag t-human">点击筛选</span></div>
      <div class="stat-val" id="c-human">-</div>
      <div class="stat-sub" id="c-human-sub">严格口径与 GoAccess 报表一致</div>
    </div>
    <div class="stat-card" data-cat="official_bot">
      <div class="stat-lbl"><span>🔵 搜索与 AI 官方爬虫</span><span class="tag t-official">点击筛选</span></div>
      <div class="stat-val" id="c-official">-</div>
      <div class="stat-sub" id="c-official-sub">已自动剔除伪造 UA 扫描器</div>
    </div>
    <div class="stat-card" data-cat="other_bot">
      <div class="stat-lbl"><span>🟣 普通爬虫 / 脚本</span><span class="tag t-bot">点击筛选</span></div>
      <div class="stat-val" id="c-bot">-</div>
      <div class="stat-sub" id="c-bot-sub">SEO 抓取 / curl / 采集器</div>
    </div>
    <div class="stat-card" data-cat="scanner">
      <div class="stat-lbl"><span>🔴 恶意扫描 / 伪造爬虫</span><span class="tag t-scanner">点击筛选</span></div>
      <div class="stat-val" id="c-scanner">-</div>
      <div class="stat-sub" id="c-scanner-sub">wp-login / .env / 假爬虫探测</div>
    </div>
  </section>

  <div id="trunc-warn" class="trunc-warn"></div>
  <div id="manual-res" class="manual-res"></div>

  <div class="toolbar">
    <div class="tabs">
      <button class="tab active" data-cat-tab="all">全部流量</button>
      <button class="tab" data-cat-tab="human">🟢 仅真人访客</button>
      <button class="tab gold" data-cat-tab="high_intent" id="tab-high-intent">🔥 高意向买家</button>
      <button class="tab" data-cat-tab="official_bot">🔵 搜索/AI 爬虫</button>
      <button class="tab" data-cat-tab="other_bot">🟣 普通爬虫</button>
      <button class="tab" data-cat-tab="scanner">🔴 恶意扫描</button>
      <span class="tab-sep"></span>
      <button class="tab active" data-view="sessions">按访客 IP 聚合</button>
      <button class="tab" data-view="events">秒级原始流水</button>
      <button class="tab" data-view="trends">📈 长期趋势</button>
    </div>
    <div class="lookup-box">
      <input id="manual-ip" type="text" placeholder="输入任意 IP 体检 + 多站关联..." aria-label="手动体检 IP">
      <button id="manual-btn" class="btn-sm red">🔍 IP 体检 &amp; 跨站</button>
    </div>
  </div>

  <div class="filter-bar" id="filter-bar">
    <select id="sort-select" aria-label="排序方式">
      <option value="recent">排序：最近活跃</option>
      <option value="pv">排序：访问次数 (PV)</option>
      <option value="intent">排序：高意向评分</option>
    </select>
    <select id="country-select" aria-label="按国家筛选">
      <option value="">全部国家/地区</option>
    </select>
    <select id="lang-select" aria-label="按浏览器语言筛选">
      <option value="">全部浏览器语言</option>
      <option value="exclude_zh">仅海外语言（排除中文）</option>
      <option value="missing">缺失语言头（疑似脚本）</option>
    </select>
    <select id="channel-select" aria-label="按来源渠道筛选">
      <option value="">全部来源渠道</option>
      <option value="Organic Search">Organic Search</option>
      <option value="AI Search &amp; Assistants">AI Search &amp; Assistants</option>
      <option value="Direct">Direct</option>
      <option value="Social &amp; Messaging">Social &amp; Messaging</option>
      <option value="External Referral">External Referral</option>
    </select>
    <input id="filter-q" type="text" placeholder="搜 IP / 路径 / 来源 / 运营商..." aria-label="关键字筛选">
    <label class="chk-lbl"><input type="checkbox" id="hide-disguised"> 隐藏疑似伪装</label>
    <div class="filter-right">
      <button id="reset-filters" class="btn-sm">重置筛选</button>
      <button id="export-csv-btn" class="btn-sm green">⬇ 导出 CSV</button>
    </div>
  </div>

  <section class="panel">
    <div class="table-wrap" id="table-container">
      <div style="padding:36px;text-align:center;color:#64748B;">正在读取实时访问日志...</div>
    </div>
    <div class="pager-bar" id="pager-bar">
      <div id="pager-info" class="muted"></div>
      <div class="pager-ctrl">
        <span>每页</span>
        <select id="page-size-select" aria-label="每页显示条数">
          <option value="50">50</option>
          <option value="100">100</option>
          <option value="200">200</option>
        </select>
        <button id="prev-page-btn" class="btn-sm">← 上一页</button>
        <button id="next-page-btn" class="btn-sm">下一页 →</button>
      </div>
    </div>
  </section>
</main>

<script>
(function() {{
  const params = new URLSearchParams(location.search);
  const $ = id => document.getElementById(id);
  let state = {{
    site: params.get('site') || '{html.escape(default_site)}',
    win: (w => w === 'today' ? '24h' : (w || '30m'))(params.get('win')),
    cat: 'all',
    view: 'sessions',
    page: 1,
    pageSize: 50,
    sort: 'recent',
    country: '',
    lang: '',
    channel: '',
    q: '',
    hideDisguised: false,
    trendsDays: 90,
    trendsScope: 'site',
    auto: true,
    expanded: new Set(),
    lastData: null,
    lastTrends: null
  }};

  const siteSel = $('site-select');
  if ([...siteSel.options].some(o => o.value === state.site)) {{
    siteSel.value = state.site;
  }} else if (siteSel.options.length) {{
    state.site = siteSel.options[0].value;
  }}

  function esc(s) {{
    return String(s == null ? '' : s).replace(/[&<>"']/g, m => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[m]));
  }}

  function statusBadge(code) {{
    const n = Number(code) || 0;
    const cls = n >= 500 ? 'st-5xx' : (n >= 400 ? 'st-4xx' : (n >= 300 ? 'st-3xx' : 'st-2xx'));
    return '<span class="st ' + cls + '">' + esc(code) + '</span>';
  }}

  function syncLinks() {{
    $('ga-link').href = '../sites/' + encodeURIComponent(state.site) + '/7d.html';
    document.querySelectorAll('[data-win]').forEach(b => b.classList.toggle('active', b.dataset.win === state.win));
    document.querySelectorAll('[data-cat-tab]').forEach(b => b.classList.toggle('active', b.dataset.catTab === state.cat));
    document.querySelectorAll('.stat-card').forEach(c => c.classList.toggle('active', c.dataset.cat === state.cat));
    document.querySelectorAll('[data-view]').forEach(b => b.classList.toggle('active', b.dataset.view === state.view));
    $('filter-bar').style.display = state.view === 'sessions' ? 'flex' : 'none';
    if (state.view !== 'sessions') $('pager-bar').style.display = 'none';
  }}

  function buildFilterQuery(includePage) {{
    const sp = new URLSearchParams();
    sp.set('site', state.site);
    sp.set('window', state.win);
    sp.set('category', state.cat);
    sp.set('sort', state.sort);
    if (state.country) sp.set('country', state.country);
    if (state.lang) sp.set('lang', state.lang);
    if (state.channel) sp.set('channel', state.channel);
    if (state.q) sp.set('q', state.q);
    if (state.hideDisguised) sp.set('hide_disguised', '1');
    if (includePage) {{
      sp.set('page', String(state.page));
      sp.set('page_size', String(state.pageSize));
      sp.set('include_events', state.view === 'events' ? '1' : '0');
    }}
    return sp.toString();
  }}

  function syncFacets(facets) {{
    if (!facets) return;
    const cSel = $('country-select');
    const cPrev = state.country;
    let cHtml = '<option value="">全部国家/地区</option>';
    for (const item of (facets.countries || [])) {{
      cHtml += '<option value="' + esc(item.code) + '">' + esc(item.label) + ' (' + item.count + ')</option>';
    }}
    if (cPrev && !(facets.countries || []).some(i => i.code === cPrev)) {{
      cHtml += '<option value="' + esc(cPrev) + '">' + esc(cPrev) + '</option>';
    }}
    cSel.innerHTML = cHtml;
    cSel.value = cPrev;

    const lSel = $('lang-select');
    const lPrev = state.lang;
    let lHtml = '<option value="">全部浏览器语言</option>' +
      '<option value="exclude_zh">仅海外语言（排除中文）</option>' +
      '<option value="missing">缺失语言头（疑似脚本）</option>';
    for (const item of (facets.langs || [])) {{
      if (item.code === 'missing') continue;
      lHtml += '<option value="' + esc(item.code) + '">' + esc(item.label) + ' (' + item.count + ')</option>';
    }}
    lSel.innerHTML = lHtml;
    lSel.value = lPrev;
  }}

  function catBadge(cat, detail, disguised, highIntent, reasons, disguisedReasons) {{
    const map = {{
      human: ['t-human', '🟢 真人'],
      human_other: ['t-neutral', '⚪ ' + detail],
      official_bot: ['t-official', '🔵 ' + detail],
      other_bot: ['t-bot', '🟣 ' + detail],
      scanner: ['t-scanner', '🔴 ' + detail]
    }};
    const [cls, txt] = map[cat] || ['t-neutral', detail];
    let out = '<span class="tag ' + cls + '">' + esc(txt) + '</span>';
    if (highIntent) {{
      const tip = (reasons && reasons.length) ? (' title="' + esc(reasons.join(' · ')) + '"') : '';
      out += '<span class="tag t-intent"' + tip + '>🔥 高意向</span>';
    }}
    if (disguised) {{
      const dList = (disguisedReasons && disguisedReasons.length) ? disguisedReasons : ['机房/代理疑似伪装'];
      for (const dr of dList) {{
        out += '<span class="tag t-warn">⚠️ ' + esc(dr) + '</span>';
      }}
    }}
    if (highIntent && reasons && reasons.length) {{
      out += '<div class="muted">' + esc(reasons.slice(0, 2).join(' · ')) + '</div>';
    }}
    return out;
  }}

  function localTimeHtml(lt) {{
    if (!lt || !lt.local_time) return '';
    const title = [lt.timezone, lt.utc_offset, lt.local_datetime].filter(Boolean).join(' · ');
    return '<div class="muted" title="' + esc(title) + '">' + esc(lt.period_label) + ' 当地 ' + esc(lt.local_time) + ' (' + esc(lt.utc_offset) + ')</div>';
  }}

  function localeHtml(lang, lc, fetchMode) {{
    if (!lang || !lang.captured) return '';
    const parts = [];
    if (lang.present) {{
      parts.push('<span class="tag t-neutral" title="' + esc(lang.raw || '') + '">🌐 ' + esc(lang.label || lang.primary) + '</span>');
    }} else {{
      parts.push('<span class="tag t-risk">⚠️ 缺失语言头</span>');
    }}
    if (lc && lc.label) {{
      if (lc.status === 'match') {{
        parts.push('<span class="tag t-clean" title="' + esc(lc.detail || '') + '">✓ ' + esc(lc.label) + '</span>');
      }} else if (lc.status === 'mismatch') {{
        parts.push('<span class="tag t-warn" title="' + esc(lc.detail || '') + '">⚠️ ' + esc(lc.label) + '</span>');
      }} else if (lc.status === 'missing_fetch') {{
        parts.push('<span class="tag t-risk" title="' + esc(lc.detail || '') + '">🔴 ' + esc(lc.label) + '</span>');
      }}
    }}
    if (fetchMode && fetchMode !== '-' && lc && lc.status !== 'missing_fetch') {{
      parts.push('<span class="muted" style="font-size:11px;">fetch:' + esc(fetchMode) + '</span>');
    }}
    return '<div style="margin-top:4px;">' + parts.join('') + '</div>';
  }}

  function intelBadges(intel) {{
    if (!intel) return '<span class="muted">-</span>';
    const parts = [];
    const cCls = intel.clean_level === 'clean' ? 't-clean' : (intel.clean_level === 'risk' ? 't-risk' : (intel.clean_level === 'warn' ? 't-warn' : 't-neutral'));
    parts.push('<span class="tag ' + cCls + '">' + esc(intel.clean_label || '未知') + '</span>');

    const typeCls = intel.ip_type_code === 'datacenter' ? 't-warn' : 't-neutral';
    parts.push('<span class="tag ' + typeCls + '">' + esc(intel.ip_type || '') + '</span>');

    if (intel.broadcast_code === 'broadcast') {{
      parts.push('<span class="tag t-broadcast">📡 ' + esc(intel.broadcast_label) + '</span>');
    }} else if (intel.broadcast_code === 'native') {{
      parts.push('<span class="tag t-native">🏠 ' + esc(intel.broadcast_label) + '</span>');
    }}
    const orgLine = [intel.asn, intel.org || intel.isp].filter(Boolean).join(' ');
    if (orgLine) {{
      parts.push('<div class="muted">' + esc(orgLine) + '</div>');
    }}
    return parts.join('');
  }}

  function deviceText(dev, os, browser) {{
    const icon = dev === 'Mobile' ? '📱 手机' : (dev === 'Tablet' ? '📲 平板' : (dev === 'Desktop' ? '💻 电脑' : '🖥️ 其他'));
    return '<div><strong>' + icon + '</strong></div><div class="muted">' + esc(os) + ' · ' + esc(browser) + '</div>';
  }}

  function renderPager(p) {{
    const bar = $('pager-bar');
    if (state.view !== 'sessions' || !p) {{
      bar.style.display = 'none';
      return;
    }}
    bar.style.display = 'flex';
    const filterNote = p.filtered_sessions !== p.total_sessions
      ? ('（筛选命中 ' + p.filtered_sessions + ' 位 / 本类共 ' + p.total_sessions + ' 位）')
      : ('（全窗口共 ' + p.total_sessions + ' 位访客）');
    $('pager-info').textContent = '第 ' + p.page + ' / ' + p.total_pages + ' 页 ' + filterNote;
    $('page-size-select').value = String(p.page_size);
    $('prev-page-btn').disabled = !p.has_prev;
    $('next-page-btn').disabled = !p.has_next;
  }}

  function renderTrendsSvg(rows) {{
    if (!rows || !rows.length) return '';
    const W = 920, H = 240, padL = 48, padR = 20, padT = 18, padB = 34;
    const plotW = W - padL - padR, plotH = H - padT - padB;
    const maxUv = Math.max(1, ...rows.map(r => Number(r.human_uv) || 0));
    const maxHi = Math.max(1, ...rows.map(r => Number(r.high_intent_ips) || 0));
    const n = rows.length;
    const xAt = i => n === 1 ? (padL + plotW / 2) : (padL + (i / (n - 1)) * plotW);
    const yUv = v => padT + plotH - ((v / maxUv) * plotH);
    const barW = Math.max(4, Math.min(18, (plotW / Math.max(n, 1)) * 0.45));

    let grid = '';
    for (let k = 0; k <= 4; k++) {{
      const gy = padT + (plotH * k / 4);
      const val = Math.round(maxUv * (1 - k / 4));
      grid += '<line x1="' + padL + '" y1="' + gy.toFixed(1) + '" x2="' + (W - padR) + '" y2="' + gy.toFixed(1) + '" stroke="#E2E8F0" stroke-dasharray="3,3"/>';
      grid += '<text x="' + (padL - 6) + '" y="' + (gy + 4).toFixed(1) + '" text-anchor="end" font-size="11" fill="#64748B">' + val + '</text>';
    }}

    const uvPts = rows.map((r, i) => xAt(i).toFixed(1) + ',' + yUv(Number(r.human_uv) || 0).toFixed(1));
    const areaPath = 'M ' + xAt(0).toFixed(1) + ',' + (padT + plotH) + ' L ' + uvPts.join(' L ') + ' L ' + xAt(n - 1).toFixed(1) + ',' + (padT + plotH) + ' Z';
    let bars = '';
    let xLabels = '';
    const step = Math.max(1, Math.ceil(n / 8));
    rows.forEach((r, i) => {{
      const cx = xAt(i);
      const hi = Number(r.high_intent_ips) || 0;
      const bh = (hi / Math.max(maxUv, maxHi)) * plotH;
      if (bh > 0.5) {{
        bars += '<rect x="' + (cx - barW / 2).toFixed(1) + '" y="' + (padT + plotH - bh).toFixed(1) + '" width="' + barW.toFixed(1) + '" height="' + bh.toFixed(1) + '" rx="2" fill="#F59E0B" opacity="0.85"><title>' + esc(r.date) + ': 真人 UV ' + r.human_uv + ', 高意向 ' + hi + '</title></rect>';
      }}
      if (i % step === 0 || i === n - 1) {{
        xLabels += '<text x="' + cx.toFixed(1) + '" y="' + (H - 10) + '" text-anchor="middle" font-size="11" fill="#64748B">' + esc((r.date || '').slice(5)) + '</text>';
      }}
    }});
    const dots = rows.map((r, i) => '<circle cx="' + xAt(i).toFixed(1) + '" cy="' + yUv(Number(r.human_uv) || 0).toFixed(1) + '" r="3" fill="#0F766E"><title>' + esc(r.date) + ': 真人 UV ' + r.human_uv + ' / PV ' + r.human_pv + ' / 高意向 ' + r.high_intent_ips + '</title></circle>').join('');

    return '<svg viewBox="0 0 ' + W + ' ' + H + '" style="width:100%;max-width:920px;height:auto;display:block;" role="img" aria-label="每日真人访客与高意向买家趋势图">' +
      grid +
      '<path d="' + areaPath + '" fill="rgba(15,118,110,0.12)"/>' +
      bars +
      '<polyline fill="none" stroke="#0F766E" stroke-width="2.2" points="' + uvPts.join(' ') + '"/>' +
      dots + xLabels + '</svg>';
  }}

  function renderTrends(td) {{
    const container = $('table-container');
    $('pager-bar').style.display = 'none';
    const scopeLabel = state.trendsScope === 'all' ? '全站合计' : state.site;
    const controls =
      '<div class="trends-head">' +
        '<div><strong>📈 长期每日流量归档（' + esc(scopeLabel) + ' · 最近 ' + state.trendsDays + ' 天）</strong></div>' +
        '<div style="display:flex;gap:6px;flex-wrap:wrap;">' +
          '<button class="btn-sm' + (state.trendsScope === 'site' ? ' red' : '') + '" data-trends-scope="site">当前站点</button>' +
          '<button class="btn-sm' + (state.trendsScope === 'all' ? ' red' : '') + '" data-trends-scope="all">全站合计</button>' +
          '<button class="btn-sm' + (state.trendsDays === 30 ? ' red' : '') + '" data-trends-days="30">30 天</button>' +
          '<button class="btn-sm' + (state.trendsDays === 90 ? ' red' : '') + '" data-trends-days="90">90 天</button>' +
          '<button class="btn-sm' + (state.trendsDays === 365 ? ' red' : '') + '" data-trends-days="365">365 天</button>' +
        '</div>' +
      '</div>';

    if (!td || !td.rows || !td.rows.length) {{
      container.innerHTML = '<div class="trends-wrap">' + controls +
        '<div style="padding:28px;text-align:center;color:#64748B;">暂无长期归档数据，等待下次定时任务执行 multi_site_dashboard.py 自动回填过去 30 天历史数据。</div></div>';
      return;
    }}
    const s = td.summary || {{}};
    const kpis =
      '<div class="trends-kpis">' +
        '<div class="trends-kpi"><div class="k-lbl">区间真人 UV 合计</div><div class="k-val" style="color:var(--green);">' + esc(s.total_human_uv) + '</div></div>' +
        '<div class="trends-kpi"><div class="k-lbl">区间真人 PV 合计</div><div class="k-val">' + esc(s.total_human_pv) + '</div></div>' +
        '<div class="trends-kpi"><div class="k-lbl">🔥 高意向买家 IP</div><div class="k-val" style="color:#D97706;">' + esc(s.total_high_intent) + '</div></div>' +
        '<div class="trends-kpi"><div class="k-lbl">🤖 AI 助手引荐访问</div><div class="k-val" style="color:var(--blue);">' + esc(s.total_ai_referrals) + '</div></div>' +
      '</div>';
    const chartBox =
      '<div class="trends-svg-box">' +
        '<div class="trends-legend"><span><span class="lg-dot" style="background:#0F766E;"></span>每日真人 UV</span><span><span class="lg-dot" style="background:#F59E0B;"></span>高意向买家 IP</span></div>' +
        renderTrendsSvg(td.rows) +
      '</div>';

    const descRows = [...td.rows].reverse();
    let tbl = '<div class="table-wrap"><table class="live-tbl"><thead><tr><th>日期 (UTC+8)</th><th>真人 UV</th><th>真人 PV</th><th>🔥 高意向 IP</th><th>AI 引荐</th><th>搜索/AI 爬虫</th><th>恶意扫描</th><th>真 5xx</th><th>Top 国家</th></tr></thead><tbody>';
    for (const r of descRows) {{
      const tcStr = Array.isArray(r.top_countries)
        ? r.top_countries.map(c => Array.isArray(c) ? (c[0] + '(' + c[1] + ')') : String(c)).join(', ')
        : (r.top_countries || '-');
      tbl += '<tr class="visitor-row">' +
        '<td class="mono" data-label="日期"><strong>' + esc(r.date) + '</strong></td>' +
        '<td class="mono" data-label="真人 UV">' + esc(r.human_uv) + '</td>' +
        '<td class="mono" data-label="真人 PV">' + esc(r.human_pv) + '</td>' +
        '<td class="mono" data-label="高意向 IP"><strong>' + esc(r.high_intent_ips) + '</strong></td>' +
        '<td class="mono" data-label="AI 引荐">' + esc(r.ai_referrals) + '</td>' +
        '<td class="mono" data-label="搜索/AI 爬虫">' + esc(r.official_bots) + '</td>' +
        '<td class="mono" data-label="恶意扫描">' + esc(r.scanners) + '</td>' +
        '<td class="mono" data-label="真 5xx">' + esc(r.real_5xx) + '</td>' +
        '<td class="muted" data-label="Top 国家">' + esc(tcStr || '-') + '</td>' +
        '</tr>';
    }}
    tbl += '</tbody></table></div>';
    container.innerHTML = '<div class="trends-wrap">' + controls + kpis + chartBox + tbl + '</div>';
  }}

  function renderTable(data) {{
    if (state.view === 'trends') {{
      renderTrends(state.lastTrends);
      return;
    }}
    const container = $('table-container');
    if (state.view === 'sessions') {{
      renderPager(data.pagination);
      const rows = data.sessions || [];
      if (!rows.length) {{
        container.innerHTML = '<div style="padding:36px;text-align:center;color:#64748B;">当前条件暂无访客，可放宽筛选条件或切换「最近 2 小时」「过去 24 小时」。</div>';
        return;
      }}
      let h = '<table class="live-tbl"><thead><tr><th class="col-time">最近活跃</th><th class="col-type">访客类型</th><th class="col-ip">IP / 归属地 / 当地时间</th><th class="col-intel">IP 体检（干净度 / 机房 / 广播）</th><th class="col-dev">设备 / 浏览器语言</th><th class="path-cell">来源 / 最近访问页</th><th class="actions-col">操作</th></tr></thead><tbody>';
      for (const s of rows) {{
        const key = s.ip + '|' + s.category;
        const intel = s.intel || {{}};
        const loc = intel.city && intel.city !== '-' ? (intel.country + ' · ' + intel.city) : (intel.country || 'Unknown');
        const isOpen = state.expanded.has(key);
        const hdrMeta = [];
        if (s.lang && s.lang.captured) hdrMeta.push('Accept-Language: ' + (s.lang.raw || '-'));
        if (s.sec_fetch_site || s.sec_fetch_mode) hdrMeta.push('Sec-Fetch: ' + (s.sec_fetch_site || '-') + ' / ' + (s.sec_fetch_mode || '-'));
        if (s.local_time && s.local_time.timezone) hdrMeta.push('时区: ' + s.local_time.timezone + ' (' + s.local_time.utc_offset + ')');
        const metaLine = hdrMeta.length ? ('<div class="muted" style="margin-top:2px;overflow-wrap:anywhere;">' + esc(hdrMeta.join(' · ')) + '</div>') : '';
        const trailRowHtml = isOpen ? (
          '<tr class="trail-tr"><td colspan="7"><div class="trail-box">' +
          '<div style="overflow-wrap:anywhere;"><strong>完整访问轨迹（最近 ' + s.trail.length + ' 条）</strong> · <span class="muted">' + esc(s.ua) + '</span></div>' +
          metaLine +
          s.trail.map(t => '<div class="trail-row"><span class="mono muted" style="white-space:nowrap;">' + esc(t.time) + '</span>' + statusBadge(t.status) + '<span class="mono trail-path">' + esc(t.path) + '</span><span class="muted" style="white-space:nowrap;">' + esc(t.source) + '</span></div>').join('') +
          '</div></td></tr>'
        ) : '';
        const copyBtn = (s.category === 'scanner' || s.disguised_warning || intel.clean_level === 'risk')
          ? '<button class="btn-sm" data-copy-block="' + esc(s.ip) + '" title="复制只读封禁规则（CF表达式与Nginx deny）">封禁</button>'
          : '';

        h += '<tr class="visitor-row' + (isOpen ? ' has-trail' : '') + '">' +
          '<td class="mono col-time" data-label="最近活跃"><strong>' + esc(s.last_time) + '</strong><div class="muted">' + s.hits + ' 次 · ' + statusBadge(s.latest_status || 200) + '</div></td>' +
          '<td class="col-type" data-label="访客类型">' + catBadge(s.category, s.category_detail, s.disguised_warning, s.high_intent, s.intent_reasons, s.disguised_reasons) + '</td>' +
          '<td class="col-ip" data-label="IP / 归属地 / 当地时间"><div class="mono"><strong>' + esc(s.ip) + '</strong></div><div class="muted">' + esc(loc) + '</div>' + localTimeHtml(s.local_time) + '</td>' +
          '<td class="col-intel" data-label="IP 体检">' + intelBadges(intel) + '</td>' +
          '<td class="col-dev" data-label="设备 / 浏览器语言">' + deviceText(s.device, s.os, s.browser) + localeHtml(s.lang, s.locale_check, s.sec_fetch_mode) + '</td>' +
          '<td class="path-cell" data-label="来源 / 最近访问页"><div class="muted">' + esc(s.source) + '</div><div class="mono path-url">' + esc(s.latest_path) + '</div></td>' +
          '<td class="actions-col"><div class="action-btns">' +
            '<button class="btn-sm" data-trail-key="' + esc(key) + '">' + (isOpen ? '收起' : '轨迹') + '</button>' +
            '<button class="btn-sm' + (intel.deep_checked ? '' : ' red') + '" data-inspect-ip="' + esc(s.ip) + '">' + (intel.deep_checked ? '体检' : '深度体检') + '</button>' +
            copyBtn +
          '</div></td>' +
          '</tr>' + trailRowHtml;
      }}
      h += '</tbody></table>';
      container.innerHTML = h;
    }} else {{
      $('pager-bar').style.display = 'none';
      const rows = data.events || [];
      if (!rows.length) {{
        container.innerHTML = '<div style="padding:36px;text-align:center;color:#64748B;">当前条件下暂无请求流水。</div>';
        return;
      }}
      let h = '<table class="live-tbl"><thead><tr><th>时间</th><th>分类</th><th>IP / 国家 / 当地</th><th>IP 属性</th><th>设备与语言</th><th>状态</th><th>访问路径</th></tr></thead><tbody>';
      for (const e of rows) {{
        const intel = e.intel || {{}};
        const langChip = e.lang_primary ? ('<div class="muted">🌐 ' + esc(e.lang_label || e.lang_primary) + '</div>') : '';
        h += '<tr class="visitor-row">' +
          '<td class="mono" data-label="时间" style="white-space:nowrap;">' + esc(e.time) + '</td>' +
          '<td data-label="分类">' + catBadge(e.category, e.category_detail, false, false, null, null) + '</td>' +
          '<td data-label="IP / 归属地"><span class="mono">' + esc(e.ip) + '</span><div class="muted">' + esc(intel.country || '') + '</div>' + localTimeHtml(e.local_time) + '</td>' +
          '<td data-label="IP 属性">' + intelBadges(intel) + '</td>' +
          '<td data-label="设备与语言">' + deviceText(e.device, e.os, e.browser) + langChip + '</td>' +
          '<td data-label="状态">' + statusBadge(e.status) + '</td>' +
          '<td class="mono path-cell path-url" data-label="访问路径">' + esc(e.path) + '<div class="muted">' + esc(e.source) + '</div></td>' +
          '</tr>';
      }}
      h += '</tbody></table>';
      container.innerHTML = h;
    }}
  }}

  const API_BASE = location.origin + '/live/api/';
  let liveInFlight = false;
  let liveAbort = null;
  let pollTick = 0;

  async function fetchTrends() {{
    if (liveAbort) {{ try {{ liveAbort.abort(); }} catch (_e) {{}} }}
    try {{
      const targetSite = state.trendsScope === 'all' ? 'all' : state.site;
      const url = API_BASE + 'trends?site=' + encodeURIComponent(targetSite) + '&days=' + encodeURIComponent(String(state.trendsDays));
      const res = await fetch(url, {{ cache: 'no-store', credentials: 'same-origin' }});
      if (!res.ok) throw new Error('HTTP ' + res.status);
      state.lastTrends = await res.json();
      if (state.view === 'trends') renderTrends(state.lastTrends);
    }} catch (err) {{
      $('table-container').innerHTML = '<div style="padding:28px;text-align:center;color:#B91C1C;">长期趋势读取失败：' + esc(err.message) + '</div>';
    }}
  }}

  async function fetchLive(isManual) {{
    if (!isManual && liveInFlight) return;
    if (isManual && liveAbort) {{ try {{ liveAbort.abort(); }} catch (_e) {{}} }}
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    liveAbort = ctrl;
    liveInFlight = true;
    try {{
      const url = API_BASE + 'live?' + buildFilterQuery(true);
      const res = await fetch(url, {{ cache: 'no-store', credentials: 'same-origin', signal: ctrl ? ctrl.signal : undefined }});
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      state.lastData = data;
      if (data.pagination && data.pagination.page) state.page = data.pagination.page;
      $('updated-at').textContent = '更新：' + data.updated + ' · 扫尾 ' + data.scanned_mb + ' MB';
      const c = data.counts;
      $('c-human').textContent = c.human_ips + ' IP / ' + c.human_hits + ' PV';
      $('c-official').textContent = c.official_bot_ips + ' IP / ' + c.official_bot_hits + ' 次';
      $('c-bot').textContent = c.other_bot_ips + ' IP / ' + c.other_bot_hits + ' 次';
      $('c-scanner').textContent = c.scanner_ips + ' IP / ' + c.scanner_hits + ' 次';
      $('tab-high-intent').textContent = '🔥 高意向买家 (' + (c.high_intent_ips || 0) + ')';
      syncFacets(data.facets);

      const tw = $('trunc-warn');
      if (data.truncated) {{
        tw.style.display = 'block';
        tw.textContent = '⚠️ 当前站点「' + data.window_label + '」日志超出 ' + (data.max_tail_mb || 32) + ' MB 尾读安全上限，仅展示最近 ' + data.scanned_mb + ' MB；完整汇总请看 GoAccess 报表。';
      }} else {{
        tw.style.display = 'none';
      }}
      if (state.view !== 'trends') renderTable(data);
    }} catch (err) {{
      if (err && err.name === 'AbortError') return;
      $('updated-at').textContent = '刷新异常：' + err.message;
    }} finally {{
      if (liveAbort === ctrl) {{
        liveAbort = null;
        liveInFlight = false;
      }}
    }}
  }}

  async function inspectIp(ip, btn) {{
    const origText = btn ? btn.textContent : '';
    if (btn) {{ btn.disabled = true; btn.textContent = '体检中...'; }}
    try {{
      const [rIntel, rCross] = await Promise.all([
        fetch(API_BASE + 'ip-check?ip=' + encodeURIComponent(ip) + '&force=1', {{ cache: 'no-store', credentials: 'same-origin' }}),
        fetch(API_BASE + 'ip-cross-site?ip=' + encodeURIComponent(ip), {{ cache: 'no-store', credentials: 'same-origin' }})
      ]);
      const intel = await rIntel.json();
      const cross = rCross.ok ? await rCross.json() : null;
      if (intel.error) throw new Error(intel.error);
      showManualResult(intel, cross);
      await fetchLive(true);
    }} catch (err) {{
      alert('体检失败：' + err.message);
    }} finally {{
      if (btn) {{ btn.disabled = false; btn.textContent = origText; }}
    }}
  }}

  function showManualResult(intel, cross) {{
    const box = $('manual-res');
    const loc = intel.city && intel.city !== '-' ? (intel.country + ' · ' + intel.city) : (intel.country || 'Unknown');
    const cdNote = intel.cooldown ? ' <span class="tag t-neutral">60s 冷却中 · 已返回缓存</span>' : '';
    let crossHtml = '';
    if (cross && cross.matches) {{
      const tn = (cross.truncated_sites && cross.truncated_sites.length)
        ? (' <span class="muted">（超 32 MB：' + esc(cross.truncated_sites.join(', ')) + '）</span>')
        : '';
      if (cross.matches.length) {{
        crossHtml =
          '<div style="margin-top:10px;"><strong>近 24h 跨站关联命中（' + cross.sites_hit + ' 站 / 共 ' + cross.total_hits + ' 次）' + tn + '：</strong>' +
          '<div class="cross-wrap"><table class="cross-tbl"><thead><tr><th>站点</th><th>24h 命中</th><th>主要类型</th><th>状态码</th><th>最近路径</th></tr></thead><tbody>' +
          cross.matches.map(m =>
            '<tr><td><strong>' + esc(m.domain) + '</strong> <span class="muted">(' + esc(m.label) + ')</span></td>' +
            '<td class="mono">' + m.hits + '</td>' +
            '<td>' + esc(m.top_category) + '</td>' +
            '<td class="mono">' + esc(Object.entries(m.statuses || {{}}).map(([k,v]) => k + ':' + v).join(' ')) + '</td>' +
            '<td class="mono" style="word-break:break-all;">' + esc(m.latest_path) + ' <span class="muted">(' + esc(m.latest_time) + ')</span></td></tr>'
          ).join('') +
          '</tbody></table></div></div>';
      }} else {{
        crossHtml = '<div class="muted" style="margin-top:8px;">近 24h 在全部监控站点中暂无该 IP 记录。' + tn + '</div>';
      }}
    }}

    box.style.display = 'block';
    box.innerHTML =
      '<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">' +
        '<div><strong>IP 深度体检结果：<span class="mono">' + esc(intel.ip) + '</span></strong> &nbsp;(' + esc(loc) + ')' + cdNote + '</div>' +
        '<div style="display:flex;gap:6px;">' +
          '<button class="btn-sm" data-copy-block="' + esc(intel.ip) + '">复制封禁规则</button>' +
          '<button class="btn-sm" data-close-manual="1">关闭</button>' +
        '</div>' +
      '</div>' +
      '<div style="margin-top:8px;">' + intelBadges(intel) + '</div>' +
      '<div class="muted" style="margin-top:6px;">' +
        'VPN: ' + (intel.is_vpn ? '是' : '否') +
        ' · 代理: ' + (intel.is_proxy ? '是' : '否') +
        ' · Tor: ' + (intel.is_tor ? '是' : '否') +
        ' · 机房: ' + (intel.is_datacenter ? '是' : '否') +
        ' · 移动蜂窝: ' + (intel.is_mobile ? '是' : '否') +
        ' · 注册国(RDAP): ' + esc(intel.rdap_country || '未知') +
        ' · 定位国: ' + esc(intel.country_code || '未知') +
        (intel.timezone ? (' · 时区: ' + esc(intel.timezone) + (intel.current_local_time && intel.current_local_time.local_time ? (' (' + esc(intel.current_local_time.utc_offset) + ' · 当地 ' + esc(intel.current_local_time.local_time) + ' ' + esc(intel.current_local_time.period_label) + ')') : '')) : '') +
        ' · 数据源: ' + esc(intel.source || '-') +
      '</div>' +
      crossHtml;
  }}

  async function copyBlockSnippet(ip, btn) {{
    const snippet = '# Cloudflare WAF 表达式:\\n(ip.src eq ' + ip + ')\\n# Nginx / 宝塔封禁:\\ndeny ' + ip + ';';
    try {{
      await navigator.clipboard.writeText(snippet);
      const old = btn.textContent;
      btn.textContent = '已复制 ✓';
      setTimeout(() => {{ btn.textContent = old; }}, 1800);
    }} catch (_e) {{
      prompt('请手动复制只读封禁规则（不会自动修改防火墙）：', snippet);
    }}
  }}

  document.addEventListener('click', (ev) => {{
    const trailBtn = ev.target.closest('[data-trail-key]');
    if (trailBtn) {{
      const key = trailBtn.getAttribute('data-trail-key');
      if (state.expanded.has(key)) state.expanded.delete(key);
      else state.expanded.add(key);
      if (state.lastData) renderTable(state.lastData);
      return;
    }}
    const inspectBtn = ev.target.closest('[data-inspect-ip]');
    if (inspectBtn) {{
      inspectIp(inspectBtn.getAttribute('data-inspect-ip'), inspectBtn);
      return;
    }}
    const copyBtn = ev.target.closest('[data-copy-block]');
    if (copyBtn) {{
      copyBlockSnippet(copyBtn.getAttribute('data-copy-block'), copyBtn);
      return;
    }}
    const tsBtn = ev.target.closest('[data-trends-scope]');
    if (tsBtn) {{
      state.trendsScope = tsBtn.getAttribute('data-trends-scope');
      fetchTrends();
      return;
    }}
    const tdBtn = ev.target.closest('[data-trends-days]');
    if (tdBtn) {{
      state.trendsDays = Number(tdBtn.getAttribute('data-trends-days')) || 90;
      fetchTrends();
      return;
    }}
    if (ev.target.closest('[data-close-manual]')) {{
      $('manual-res').style.display = 'none';
    }}
  }});

  siteSel.addEventListener('change', () => {{
    state.site = siteSel.value; state.page = 1; state.expanded.clear(); syncLinks(); fetchLive(true);
    if (state.view === 'trends') fetchTrends();
  }});
  document.querySelectorAll('[data-win]').forEach(b => b.addEventListener('click', () => {{ state.win = b.dataset.win; state.page = 1; syncLinks(); fetchLive(true); }}));
  document.querySelectorAll('[data-cat-tab]').forEach(b => b.addEventListener('click', () => {{ state.cat = b.dataset.catTab; state.page = 1; syncLinks(); fetchLive(true); }}));
  document.querySelectorAll('.stat-card').forEach(c => c.addEventListener('click', () => {{
    state.cat = (state.cat === c.dataset.cat) ? 'all' : c.dataset.cat;
    state.page = 1;
    syncLinks(); fetchLive(true);
  }}));
  document.querySelectorAll('[data-view]').forEach(b => b.addEventListener('click', () => {{
    state.view = b.dataset.view;
    syncLinks();
    if (state.view === 'trends') {{ fetchTrends(); }}
    else if (state.view === 'events') {{ fetchLive(true); }}
    else if (state.lastData) {{ renderTable(state.lastData); }}
  }}));

  $('sort-select').addEventListener('change', () => {{ state.sort = $('sort-select').value; state.page = 1; fetchLive(true); }});
  $('country-select').addEventListener('change', () => {{ state.country = $('country-select').value; state.page = 1; fetchLive(true); }});
  $('lang-select').addEventListener('change', () => {{ state.lang = $('lang-select').value; state.page = 1; fetchLive(true); }});
  $('channel-select').addEventListener('change', () => {{ state.channel = $('channel-select').value; state.page = 1; fetchLive(true); }});
  $('hide-disguised').addEventListener('change', () => {{ state.hideDisguised = $('hide-disguised').checked; state.page = 1; fetchLive(true); }});

  let qTimer = null;
  $('filter-q').addEventListener('input', () => {{
    clearTimeout(qTimer);
    qTimer = setTimeout(() => {{ state.q = $('filter-q').value.trim(); state.page = 1; fetchLive(true); }}, 280);
  }});
  $('reset-filters').addEventListener('click', () => {{
    state.sort = 'recent'; state.country = ''; state.lang = ''; state.channel = ''; state.q = ''; state.hideDisguised = false; state.page = 1;
    $('sort-select').value = 'recent'; $('country-select').value = ''; $('lang-select').value = ''; $('channel-select').value = '';
    $('filter-q').value = ''; $('hide-disguised').checked = false;
    fetchLive(true);
  }});
  $('export-csv-btn').addEventListener('click', () => {{
    window.location.href = API_BASE + 'export.csv?' + buildFilterQuery(false);
  }});
  $('page-size-select').addEventListener('change', () => {{
    state.pageSize = Number($('page-size-select').value) || 50; state.page = 1; fetchLive(true);
  }});
  $('prev-page-btn').addEventListener('click', () => {{
    if (state.page > 1) {{ state.page -= 1; fetchLive(true); }}
  }});
  $('next-page-btn').addEventListener('click', () => {{
    const tp = state.lastData && state.lastData.pagination ? state.lastData.pagination.total_pages : 1;
    if (state.page < tp) {{ state.page += 1; fetchLive(true); }}
  }});

  const autoBtn = $('auto-btn');
  autoBtn.addEventListener('click', () => {{
    state.auto = !state.auto;
    autoBtn.classList.toggle('active', state.auto);
    autoBtn.innerHTML = state.auto ? '<span class="live-dot"></span>每 5 秒刷新' : '已暂停自动刷新';
  }});

  $('manual-btn').addEventListener('click', () => {{
    const ip = $('manual-ip').value.trim();
    if (!ip) return;
    inspectIp(ip, $('manual-btn'));
  }});

  syncLinks();
  fetchLive(true);
  setInterval(() => {{
    pollTick += 1;
    if (!state.auto || state.view === 'trends') return;
    if (state.win === '24h' && (pollTick % 3 !== 0)) return;
    fetchLive(false);
  }}, 5000);
}})();
</script>
</body>
</html>
"""


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Hardened ThreadingHTTPServer with daemon threads, bounded concurrency, and socket timeouts."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(self, server_address, RequestHandlerClass, max_workers: int = MAX_CONCURRENT_REQUESTS):
        self._concurrency_sem = threading.BoundedSemaphore(max_workers)
        super().__init__(server_address, RequestHandlerClass)

    def process_request_thread(self, request, client_address) -> None:
        if not self._concurrency_sem.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Connection: close\r\n\r\n"
                    b'{"error":"Server busy"}'
                )
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            request.settimeout(REQUEST_SOCKET_TIMEOUT)
            super().process_request_thread(request, client_address)
        finally:
            self._concurrency_sem.release()


def create_handler(
    log_dir: str,
    intel_svc: IpIntelService,
    sites: list[dict[str, Any]],
    portal_domain: str = "analytics.example.com",
    internal_ips: set[str] | None = None,
    trends_db: str = DEFAULT_TRENDS_DB,
    max_tail_bytes: int = MAX_TAIL_READ_BYTES,
) -> type[BaseHTTPRequestHandler]:
    allowed_domains = {s["domain"] for s in sites}
    ui_html_bytes = render_live_ui_html(sites, portal_domain=portal_domain).encode("utf-8")
    ui_html_gzip = gzip.compress(ui_html_bytes, compresslevel=6)

    snap_cache_lock = threading.Lock()
    snap_cache: OrderedDict[tuple[str, str], tuple[float, dict[str, Any]]] = OrderedDict()
    snap_key_locks: dict[tuple[str, str], threading.Lock] = {}
    SNAP_CACHE_MAX = 4

    def _get_snapshot(domain: str, window_key: str, auto_deep_check: bool = True) -> dict[str, Any]:
        skey = (domain, window_key)
        ttl = 20.0 if window_key == "24h" else 4.0
        now = time.monotonic()
        with snap_cache_lock:
            hit = snap_cache.get(skey)
            if hit is not None and (now - hit[0]) <= ttl:
                snap_cache.move_to_end(skey)
                return hit[1]
            klock = snap_key_locks.get(skey)
            if klock is None:
                klock = threading.Lock()
                snap_key_locks[skey] = klock

        with klock:
            now2 = time.monotonic()
            with snap_cache_lock:
                hit2 = snap_cache.get(skey)
                if hit2 is not None and (now2 - hit2[0]) <= ttl:
                    snap_cache.move_to_end(skey)
                    return hit2[1]
            snap = build_live_snapshot(
                domain=domain,
                window_key=window_key,
                category_filter="all",
                log_dir=log_dir,
                intel_svc=intel_svc,
                auto_deep_check=auto_deep_check,
                internal_ips=internal_ips,
                sites=sites,
                max_tail_bytes=max_tail_bytes,
            )
            with snap_cache_lock:
                snap_cache[skey] = (time.monotonic(), snap)
                snap_cache.move_to_end(skey)
                while len(snap_cache) > SNAP_CACHE_MAX:
                    snap_cache.popitem(last=False)
            return snap

    live_cache_lock = threading.Lock()
    live_cache: dict[tuple[Any, ...], tuple[float, tuple[int, int, int], bytes]] = {}

    def _log_signature(domain: str) -> tuple[int, int, int]:
        p = os.path.join(log_dir, f"{domain}.log")
        try:
            st = os.stat(p)
            return (st.st_size, st.st_mtime_ns, intel_svc.version)
        except OSError:
            return (0, 0, intel_svc.version)

    def _parse_live_qs(qs: dict[str, list[str]]) -> tuple[dict[str, Any] | None, str]:
        domain = (qs.get("site", [sites[0]["domain"]])[0]).strip()
        if domain not in allowed_domains:
            return (None, "Unknown site domain")
        window_key = (qs.get("window", ["30m"])[0]).strip()
        if window_key == "today":
            window_key = "24h"
        if window_key not in ("5m", "30m", "2h", "24h"):
            window_key = "30m"
        cat = (qs.get("category", ["all"])[0]).strip()
        if cat not in ("all", "human", "high_intent", "official_bot", "other_bot", "scanner"):
            cat = "all"
        sort_by = (qs.get("sort", ["recent"])[0]).strip()
        if sort_by not in ("recent", "pv", "intent"):
            sort_by = "recent"
        try:
            page = max(1, int((qs.get("page", ["1"])[0]).strip()))
        except ValueError:
            page = 1
        try:
            page_size = int((qs.get("page_size", [str(DEFAULT_PAGE_SIZE)])[0]).strip())
        except ValueError:
            page_size = DEFAULT_PAGE_SIZE
        if page_size not in ALLOWED_PAGE_SIZES:
            page_size = DEFAULT_PAGE_SIZE
        country_filter = (qs.get("country", [""])[0]).strip()[:64]
        lang_filter = (qs.get("lang", [""])[0]).strip()[:32]
        channel_filter = (qs.get("channel", [""])[0]).strip()[:48]
        q_filter = (qs.get("q", [""])[0]).strip()[:120]
        hide_disguised = (qs.get("hide_disguised", ["0"])[0]).strip() in ("1", "true", "yes")
        include_events = (qs.get("include_events", ["1"])[0]).strip().lower() not in ("0", "false", "no")
        return (
            {
                "domain": domain,
                "window_key": window_key,
                "cat": cat,
                "sort_by": sort_by,
                "page": page,
                "page_size": page_size,
                "country_filter": country_filter,
                "lang_filter": lang_filter,
                "channel_filter": channel_filter,
                "q_filter": q_filter,
                "hide_disguised": hide_disguised,
                "include_events": include_events,
            },
            "",
        )

    class LiveHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _accepts_gzip(self) -> bool:
            ae = (self.headers.get("Accept-Encoding") or "").lower()
            return "gzip" in ae

        def _send(
            self,
            status: int,
            content_type: str,
            body: bytes,
            precompressed_gz: bytes | None = None,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            use_gz = self._accepts_gzip() and (precompressed_gz is not None or len(body) >= 512)
            if use_gz:
                payload = precompressed_gz if precompressed_gz is not None else gzip.compress(body, compresslevel=5)
            else:
                payload = body if (body or precompressed_gz is None) else gzip.decompress(precompressed_gz)
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                if use_gz:
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Vary", "Accept-Encoding")
                self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
                self.send_header("X-Robots-Tag", "noindex, nofollow, noarchive")
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                return

        def _send_json(self, status: int, obj: Any) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self._send(status, "application/json; charset=utf-8", raw)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path.startswith("/live"):
                path = path[5:] or "/"

            if path in ("", "/", "/index.html"):
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", ui_html_bytes, precompressed_gz=ui_html_gzip)
                return

            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {"ok": True, "sites": len(sites), "cache_version": intel_svc.version})
                return

            if path == "/api/live":
                qparams, err = _parse_live_qs(qs)
                if qparams is None:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": err})
                    return

                ckey = (
                    qparams["domain"],
                    qparams["window_key"],
                    qparams["cat"],
                    qparams["sort_by"],
                    qparams["page"],
                    qparams["page_size"],
                    qparams["country_filter"],
                    qparams["lang_filter"],
                    qparams["channel_filter"],
                    qparams["q_filter"],
                    qparams["hide_disguised"],
                    qparams["include_events"],
                )
                sig = _log_signature(qparams["domain"])
                now = time.monotonic()
                with live_cache_lock:
                    cached = live_cache.get(ckey)
                    if cached is not None and cached[1] == sig and (now - cached[0]) <= LIVE_MICRO_CACHE_TTL:
                        self._send(HTTPStatus.OK, "application/json; charset=utf-8", b"", precompressed_gz=cached[2])
                        return

                snap = _get_snapshot(qparams["domain"], qparams["window_key"], auto_deep_check=True)
                payload = slice_live_snapshot(
                    snap,
                    category_filter=qparams["cat"],
                    page=qparams["page"],
                    page_size=qparams["page_size"],
                    sort_by=qparams["sort_by"],
                    country_filter=qparams["country_filter"],
                    lang_filter=qparams["lang_filter"],
                    channel_filter=qparams["channel_filter"],
                    q_filter=qparams["q_filter"],
                    hide_disguised=qparams["hide_disguised"],
                    include_events=qparams["include_events"],
                    intel_svc=intel_svc,
                )
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                gz = gzip.compress(raw, compresslevel=5)
                with live_cache_lock:
                    live_cache[ckey] = (time.monotonic(), sig, gz)
                    if len(live_cache) > LIVE_MICRO_CACHE_MAX_ENTRIES:
                        oldest = min(live_cache.items(), key=lambda kv: kv[1][0])[0]
                        live_cache.pop(oldest, None)
                self._send(HTTPStatus.OK, "application/json; charset=utf-8", raw, precompressed_gz=gz)
                return

            if path == "/api/export.csv":
                qparams, err = _parse_live_qs(qs)
                if qparams is None:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": err})
                    return
                snap = _get_snapshot(qparams["domain"], qparams["window_key"], auto_deep_check=False)
                payload = slice_live_snapshot(
                    snap,
                    category_filter=qparams["cat"],
                    sort_by=qparams["sort_by"],
                    country_filter=qparams["country_filter"],
                    lang_filter=qparams["lang_filter"],
                    channel_filter=qparams["channel_filter"],
                    q_filter=qparams["q_filter"],
                    hide_disguised=qparams["hide_disguised"],
                    return_all_sessions=True,
                    include_events=False,
                    intel_svc=intel_svc,
                )
                csv_bytes = export_sessions_csv(payload)
                safe_dom = re.sub(r"[^A-Za-z0-9._-]", "_", qparams["domain"])
                stamp = dt.datetime.now(rep.BJT).strftime("%Y%m%d-%H%M")
                fname = f"{safe_dom}-{qparams['window_key']}-{qparams['cat']}-{stamp}.csv"
                self._send(
                    HTTPStatus.OK,
                    "text/csv; charset=utf-8",
                    csv_bytes,
                    extra_headers={"Content-Disposition": f'attachment; filename="{fname}"'},
                )
                return

            if path == "/api/trends":
                req_site = (qs.get("site", [sites[0]["domain"]])[0]).strip()
                if req_site != "all" and req_site not in allowed_domains:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Unknown site domain"})
                    return
                try:
                    days = int((qs.get("days", ["90"])[0]).strip())
                except ValueError:
                    days = 90
                days = max(7, min(365, days))
                rows = msd.query_daily_site_stats(trends_db, domain=req_site, days=days)
                total_uv = sum(int(r.get("human_uv") or 0) for r in rows)
                total_pv = sum(int(r.get("human_pv") or 0) for r in rows)
                total_hi = sum(int(r.get("high_intent_ips") or 0) for r in rows)
                total_ai = sum(int(r.get("ai_referrals") or 0) for r in rows)
                total_bots = sum(int(r.get("official_bots") or 0) for r in rows)
                total_scanners = sum(int(r.get("scanners") or 0) for r in rows)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "domain": req_site,
                        "days": days,
                        "count": len(rows),
                        "summary": {
                            "total_human_uv": total_uv,
                            "total_human_pv": total_pv,
                            "total_high_intent": total_hi,
                            "total_ai_referrals": total_ai,
                            "total_official_bots": total_bots,
                            "total_scanners": total_scanners,
                            "avg_human_uv": round(total_uv / len(rows), 1) if rows else 0.0,
                        },
                        "rows": rows,
                    },
                )
                return

            if path == "/api/ip-check":
                ip = (qs.get("ip", [""])[0]).strip()
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid IP address"})
                    return
                force = qs.get("force", ["0"])[0] == "1"
                result = intel_svc.deep_check(ip, force=force)
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/ip-cross-site":
                ip = (qs.get("ip", [""])[0]).strip()
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid IP address"})
                    return
                with _LOG_SCAN_SEM:
                    result = query_ip_cross_site(ip=ip, log_dir=log_dir, sites=sites, internal_ips=internal_ips)
                self._send_json(HTTPStatus.OK, result)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    return LiveHandler


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Real-time visitor & IP intelligence server (Nginx Traffic Pulse).")
    p.add_argument("--config", help="Path to config.json (defaults to NTP_CONFIG or ./config.json).")
    p.add_argument("--host", help="Bind host override (default: 127.0.0.1).")
    p.add_argument("--port", type=int, help="Bind port override (default: 18790).")
    p.add_argument("--log-dir", help="Nginx access log directory override.")
    p.add_argument("--city-db", help="Offline DB-IP City MMDB path override.")
    p.add_argument("--asn-db", help="Offline DB-IP ASN MMDB path override.")
    p.add_argument("--cache-db", help="SQLite IP intel cache path override.")
    p.add_argument("--trends-db", help="SQLite long-term daily trends DB path override (read-only).")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = config_loader.load_config(args.config)
    rep.configure_timezone(cfg.get("timezone_offset_hours", 8))
    paths = cfg["paths"]
    lm_cfg = cfg["live_monitor"]
    sites = cfg.get("sites") or msd.DEFAULT_SITES
    portal_domain = cfg.get("portal_domain", "analytics.example.com")
    internal_ips = set(cfg.get("internal_ips") or rep.DEFAULT_INTERNAL_IPS)

    host = args.host or lm_cfg.get("host", DEFAULT_HOST)
    port = args.port if args.port is not None else int(lm_cfg.get("port", DEFAULT_PORT))
    max_tail_mb = max(1, int(lm_cfg.get("max_tail_mb", MAX_TAIL_READ_BYTES // (1024 * 1024))))
    max_tail_bytes = max_tail_mb * 1024 * 1024
    force_cooldown = float(lm_cfg.get("force_check_cooldown_seconds", FORCE_CHECK_COOLDOWN_SECONDS))

    log_dir = args.log_dir or paths["log_dir"]
    city_db = args.city_db if args.city_db is not None else paths["geoip_city_db"]
    asn_db = args.asn_db if args.asn_db is not None else paths["geoip_asn_db"]
    ipinfo_lite_db = paths.get("geoip_ipinfo_lite_db", DEFAULT_IPINFO_LITE_DB)
    fallback_city_db = paths.get("geoip_fallback_db", rep.FALLBACK_GEOIP_DB)
    cache_db = args.cache_db or paths["cache_db"]
    trends_db = args.trends_db or paths.get("trends_db", DEFAULT_TRENDS_DB)

    intel_svc = IpIntelService(
        city_db,
        asn_db,
        cache_db,
        ipinfo_lite_db=ipinfo_lite_db,
        fallback_city_db=fallback_city_db,
        force_cooldown_seconds=force_cooldown,
    )

    if hasattr(signal, "SIGHUP"):
        def _handle_sighup(_signum: int, _frame: Any) -> None:
            ok = intel_svc.reload_offline_dbs()
            print(f"[OK] SIGHUP received: reloaded offline MMDB databases (loaded={ok})", flush=True)

        signal.signal(signal.SIGHUP, _handle_sighup)

    handler_cls = create_handler(
        log_dir,
        intel_svc,
        sites,
        portal_domain=portal_domain,
        internal_ips=internal_ips,
        trends_db=trends_db,
        max_tail_bytes=max_tail_bytes,
    )
    server = BoundedThreadingHTTPServer((host, port), handler_cls)
    print(f"[OK] Live monitor listening on http://{host}:{port} ({len(sites)} sites)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        intel_svc.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
