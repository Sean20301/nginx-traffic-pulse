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
import datetime as dt
import gzip
import html
import ipaddress
import json
import os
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
else:
    from . import config_loader
    from . import multi_site_dashboard as msd
    from . import traffic_report as rep


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18790
DEFAULT_ASN_DB = "/opt/nginx-traffic-pulse/data/dbip-asn-lite.mmdb"
DEFAULT_CACHE_DB = "/var/lib/nginx-traffic-pulse/ip_intel_cache.db"
CACHE_TTL_SECONDS = 7 * 86400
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
    "vps",
    "cloud ",
    "server",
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
    """Thread-safe offline lookup using DB-IP City + DB-IP ASN MMDB."""

    def __init__(self, city_db: str, asn_db: str) -> None:
        self._city_reader = None
        self._asn_reader = None
        if maxminddb is not None:
            city_path = city_db if os.path.isfile(city_db) else rep.FALLBACK_GEOIP_DB
            if city_path and os.path.isfile(city_path):
                try:
                    self._city_reader = maxminddb.open_database(city_path)
                except Exception:
                    self._city_reader = None
            if asn_db and os.path.isfile(asn_db):
                try:
                    self._asn_reader = maxminddb.open_database(asn_db)
                except Exception:
                    self._asn_reader = None

    def close(self) -> None:
        for reader in (self._city_reader, self._asn_reader):
            if reader is not None:
                try:
                    reader.close()
                except Exception:
                    pass
        self._city_reader = None
        self._asn_reader = None

    def lookup(self, ip: str) -> dict[str, Any]:
        country_zh = "Unknown"
        country_code = ""
        city = "-"
        asn_num = ""
        asn_org = ""

        if self._city_reader is not None:
            try:
                rec = self._city_reader.get(ip) or {}
                country_zh, city = rep.extract_geo_from_record(rec)
                cobj = rec.get("country") or rec.get("registered_country") or {}
                if isinstance(cobj, dict):
                    country_code = str(cobj.get("iso_code") or cobj.get("en_short_code") or "").upper()
            except Exception:
                pass

        if self._asn_reader is not None:
            try:
                arec = self._asn_reader.get(ip) or {}
                num = arec.get("autonomous_system_number")
                org = arec.get("autonomous_system_organization")
                if num:
                    asn_num = f"AS{num}"
                if org:
                    asn_org = str(org)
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
      - WAL-mode SQLite persistent cache (7-day TTL + automatic pruning)
      - In-memory LRU cache + batch SQLite IN(...) lookup (eliminates per-row connect overhead)
      - Per-IP & global rate limiting on forced re-checks
      - SSRF-safe HTTPS-only outbound requests
    """

    def __init__(self, city_db: str, asn_db: str, cache_db: str) -> None:
        self.offline = OfflineGeoAsn(city_db, asn_db)
        self.cache_db = cache_db
        self._lock = threading.Lock()
        self._inflight: set[str] = set()
        self._mem_cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._last_prune = 0.0
        self._force_ip_ts: dict[str, float] = {}
        self._force_global_ts: deque[float] = deque()
        self._version = 0
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="ipintel")
        self._init_db()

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
                if now - ts <= CACHE_TTL_SECONDS:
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
                if mem is not None and (now - mem[0]) <= CACHE_TTL_SECONDS:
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
                                raw_hits[r_ip] = parsed
                                self._mem_put(r_ip, float(updated_at), parsed)
                finally:
                    conn.close()

        out: dict[str, dict[str, Any]] = {}
        for ip in unique_ips:
            if ip in raw_hits:
                out[ip] = self._decorate(raw_hits[ip])
            else:
                out[ip] = self._decorate(self.offline.lookup(ip))
        return out

    def schedule_background_check(self, ips: list[str], max_new: int = 8) -> None:
        """
        Queue uncached public IPs (plus legacy multi-timezone cache entries missing
        an IANA timezone once) for non-blocking background deep checks.
        """
        self.prune_expired(force=False)
        queued = 0
        for ip in ips:
            if queued >= max_new:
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
            queued += 1
            self._executor.submit(self._run_bg_check, ip, refresh_tz)

    def _run_bg_check(self, ip: str, refresh_tz: bool = False) -> None:
        try:
            self.deep_check(ip, force=False, refresh_tz=refresh_tz)
        finally:
            with self._lock:
                self._inflight.discard(ip)

    def _check_force_rate_limit(self, ip: str) -> bool:
        """Return True if forced refresh is allowed, False if in cooldown / global quota exceeded."""
        now = time.monotonic()
        with self._lock:
            last_ip = self._force_ip_ts.get(ip, 0.0)
            if last_ip and (now - last_ip) < FORCE_CHECK_COOLDOWN_SECONDS:
                return False
            while self._force_global_ts and (now - self._force_global_ts[0]) > 60.0:
                self._force_global_ts.popleft()
            if len(self._force_global_ts) >= MAX_FORCED_CHECKS_PER_MINUTE:
                return False
            self._force_ip_ts[ip] = now
            self._force_global_ts.append(now)
            # Keep dict bounded
            if len(self._force_ip_ts) > 1000:
                cutoff = now - FORCE_CHECK_COOLDOWN_SECONDS * 2
                self._force_ip_ts = {k: v for k, v in self._force_ip_ts.items() if v >= cutoff}
            return True

    def _http_get_json(self, url: str, timeout: float = 5.0) -> dict[str, Any] | None:
        try:
            validate_public_https_url(url)
        except Exception:
            return None
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Nginx-Traffic-Pulse/1.0", "Accept": "application/json"},
        )
        setattr(req, "_safe_hops", 0)
        try:
            with _SAFE_HTTPS_OPENER.open(req, timeout=timeout) as resp:
                if resp.status != 200:
                    return None
                raw = resp.read(256 * 1024)
                return json.loads(raw.decode("utf-8", errors="replace"))
        except Exception:
            return None

    def deep_check(self, ip: str, force: bool = False, refresh_tz: bool = False) -> dict[str, Any]:
        """Run SSRF-safe HTTPS deep check via ipquery.io + ipwho.is fallback + RDAP, cached 7 days."""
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
        ipq = self._http_get_json(f"https://api.ipquery.io/{urllib.parse.quote(ip)}", timeout=5.5)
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
            if loc_obj.get("country_code"):
                data["country_code"] = str(loc_obj["country_code"]).upper()
            if data["country"] == "Unknown" and loc_obj.get("country"):
                data["country"] = str(loc_obj["country"])
            if data["city"] == "-" and loc_obj.get("city"):
                data["city"] = str(loc_obj["city"])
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
                if ipw.get("country_code"):
                    data["country_code"] = str(ipw["country_code"]).upper()
                if data["country"] == "Unknown" and ipw.get("country"):
                    data["country"] = str(ipw["country"])
                if data["city"] == "-" and ipw.get("city"):
                    data["city"] = str(ipw["city"])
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
    def _decorate(raw: dict[str, Any]) -> dict[str, Any]:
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
        out["current_local_time"] = format_visitor_local_time(
            time.time(),
            tz_name,
            out.get("tz_offset_sec") if isinstance(out.get("tz_offset_sec"), int) else None,
        )
        return out


def query_live_data(
    domain: str,
    window_key: str,
    category_filter: str,
    log_dir: str,
    intel_svc: IpIntelService,
    auto_deep_check: bool = True,
    internal_ips: set[str] | None = None,
    now_bjt: dt.datetime | None = None,
) -> dict[str, Any]:
    """Build real-time visitor sessions and raw hit stream for a site."""
    if window_key == "today":
        window_key = "24h"
    if now_bjt is None:
        now_bjt = dt.datetime.now(rep.BJT)
    elif now_bjt.tzinfo is None:
        now_bjt = now_bjt.replace(tzinfo=rep.BJT)
    else:
        now_bjt = now_bjt.astimezone(rep.BJT)
    now_date = now_bjt.date()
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

    log_path = os.path.join(log_dir, f"{domain}.log")
    lines, truncated, bytes_read = rep.tail_log_files_since(log_path, since, max_bytes=MAX_TAIL_READ_BYTES)
    site_hosts = msd.build_site_hosts(domain)
    internal_ips_set = internal_ips if internal_ips is not None else set(rep.DEFAULT_INTERNAL_IPS)

    # First pass: parse entries within window into compact tuples and identify scanner/spoofed IPs
    parsed_items: list[tuple[str, float, dt.date, str, str, str, int, str, str, str, str, str, str, str]] = []
    scanner_ips_in_window: set[str] = set()
    crawler_families_by_ip: dict[str, set[str]] = defaultdict(set)

    for raw_line in lines:
        entry = rep.parse_log_line(raw_line)
        if entry is None or entry.ts_bjt < since:
            continue
        cat, detail_label = classify_live_entry(entry, internal_ips_set)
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
                entry.ua,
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
    events: deque[dict[str, Any]] = deque(maxlen=150)

    for (
        ip,
        ts_epoch,
        ts_date,
        ts_time_hms,
        method,
        clean_path,
        status,
        referer,
        ua,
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

        # Category filtering (high_intent filters human sessions post-scoring)
        if category_filter == "high_intent":
            if cat != "human":
                continue
        elif category_filter != "all":
            if cat != category_filter:
                continue

        device, os_name = rep.classify_device_and_os(ua)
        browser = detect_browser(ua)
        ref_info = rep.classify_referer(referer, site_hosts=site_hosts)
        source_label = ref_info[1] if ref_info is not None else "站内跳转"
        channel = ref_info[0] if ref_info is not None else "Internal"

        ts_str = ts_time_hms if ts_date == now_date else f"{ts_date.strftime('%m-%d')} {ts_time_hms}"
        ua_trunc = ua[:220]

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
        if rep.is_product_content_path(clean_path):
            sess["product_paths"].add(clean_path)
        if rep.is_high_intent_path(clean_path) or detail_label == "规格书下载":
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

    sorted_sessions = sorted(sessions.values(), key=lambda s: -s["last_ts"])[:150]
    recent_events = list(reversed(events))
    events.clear()

    # Batch-fetch intel for all distinct IPs in ONE SQLite/RAM lookup
    all_needed_ips = [s["ip"] for s in sorted_sessions] + [ev["ip"] for ev in recent_events]
    intel_map = intel_svc.get_fast_many(all_needed_ips)

    if auto_deep_check:
        human_ips = [s["ip"] for s in sorted_sessions if s["category"] == "human"][:10]
        intel_svc.schedule_background_check(human_ips, max_new=6)

    session_out: list[dict[str, Any]] = []
    high_intent_count = 0
    for s in sorted_sessions:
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
        local_time = format_visitor_local_time(
            s["last_ts"],
            str(intel.get("timezone") or ""),
            intel.get("tz_offset_sec") if isinstance(intel.get("tz_offset_sec"), int) else None,
        )

        disguised_reasons: list[str] = []
        if s["category"] == "human":
            if (
                intel.get("is_datacenter")
                or intel.get("is_vpn")
                or intel.get("is_proxy")
                or intel.get("is_tor")
                or (isinstance(intel.get("risk_score"), (int, float)) and intel["risk_score"] >= 60)
            ):
                disguised_reasons.append("机房/代理疑似伪装")
            if locale_check.get("suspicious"):
                disguised_reasons.append(locale_check["label"])
        disguised_warning = bool(disguised_reasons)

        high_intent, intent_score, intent_reasons = evaluate_high_intent(
            s,
            intel,
            disguised_warning,
            locale_check=locale_check,
            lang_info=lang_info,
            sec_fetch_mode=s["sec_fetch_mode"],
        )
        if high_intent:
            high_intent_count += 1
        if category_filter == "high_intent" and not high_intent:
            continue

        primary_source = s["sources"].most_common(1)[0][0] if s["sources"] else "Direct / No Referrer"
        latest_status = s["trail"][-1]["status"] if s["trail"] else 200
        session_out.append(
            {
                "ip": s["ip"],
                "category": s["category"],
                "category_detail": s["category_detail"],
                "disguised_warning": disguised_warning,
                "disguised_reasons": disguised_reasons,
                "high_intent": high_intent,
                "intent_score": intent_score,
                "intent_reasons": intent_reasons,
                "last_time": s["last_time"],
                "local_time": local_time,
                "hits": s["hits"],
                "latest_status": latest_status,
                "device": s["device"],
                "os": s["os"],
                "browser": s["browser"],
                "ua": s["ua"],
                "lang": lang_info,
                "locale_check": locale_check,
                "sec_fetch_site": s["sec_fetch_site"],
                "sec_fetch_mode": s["sec_fetch_mode"],
                "source": primary_source,
                "latest_path": s["trail"][-1]["path"] if s["trail"] else "/",
                "trail": list(reversed(s["trail"])),
                "intel": intel,
            }
        )
        if len(session_out) >= 120:
            break

    for ev in recent_events:
        ev_lang = rep.parse_accept_language(ev.pop("_accept_lang", ""))
        ev["lang_primary"] = ev_lang["primary"] if ev_lang["captured"] else ""
        ev["lang_label"] = ev_lang["label"] if ev_lang["captured"] else ""
        ev_intel = intel_map.get(ev["ip"]) or intel_svc.get_fast(ev["ip"])
        ev["intel"] = ev_intel
        ev["local_time"] = format_visitor_local_time(
            ev["ts"],
            str(ev_intel.get("timezone") or ""),
            ev_intel.get("tz_offset_sec") if isinstance(ev_intel.get("tz_offset_sec"), int) else None,
        )

    return {
        "domain": domain,
        "window": window_key,
        "window_label": window_label,
        "updated": now_bjt.strftime("%Y-%m-%d %H:%M:%S UTC+8"),
        "truncated": truncated,
        "scanned_mb": round(bytes_read / (1024 * 1024), 2),
        "max_tail_mb": int(MAX_TAIL_READ_BYTES // (1024 * 1024)),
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
        "sessions": session_out,
        "events": recent_events,
    }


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
    sites: list[dict[str, str]],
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
  .topbar {{ background:var(--ink); color:#FFF; border-bottom:3px solid var(--accent); padding:12px 20px; position:sticky; top:0; z-index:50; }}
  .topbar-inner {{ max-width:1380px; margin:0 auto; display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; }}
  .brand-row {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
  .back-btn {{ background:var(--accent); color:#FFF; text-decoration:none; font-weight:600; padding:6px 12px; border-radius:6px; font-size:13px; }}
  .back-btn:hover {{ background:#A50D26; }}
  .ga-btn {{ background:#1E293B; color:#E2E8F0; text-decoration:none; border:1px solid #334155; padding:5px 11px; border-radius:6px; font-size:13px; }}
  .ga-btn:hover {{ background:#334155; color:#FFF; }}
  select, input[type=text] {{ background:#1E293B; color:#FFF; border:1px solid #334155; border-radius:6px; padding:6px 10px; font-size:13px; height:32px; }}
  .ctrl-row {{ display:flex; align-items:center; gap:8px; flex-wrap:wrap; }}
  .pill-btn {{ background:#1E293B; color:#CBD5E1; border:1px solid #334155; border-radius:6px; padding:5px 10px; font-size:12.5px; cursor:pointer; }}
  .pill-btn.active, .pill-btn:hover {{ background:#FFF; color:var(--ink); border-color:#FFF; font-weight:600; }}
  .wrap {{ max-width:1380px; margin:18px auto 40px; padding:0 18px; }}
  .stats-grid {{ display:grid; grid-template-columns:repeat(4, minmax(0,1fr)); gap:12px; margin-bottom:14px; }}
  .stat-card {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 16px; cursor:pointer; transition:border-color .15s, box-shadow .15s; }}
  .stat-card:hover, .stat-card.active {{ border-color:var(--accent); box-shadow:0 4px 14px rgba(16,20,24,.07); }}
  .stat-lbl {{ font-size:12px; color:var(--muted); display:flex; align-items:center; justify-content:space-between; }}
  .stat-val {{ font-size:22px; font-weight:700; margin-top:4px; font-variant-numeric:tabular-nums; }}
  .stat-sub {{ font-size:12px; color:#475569; margin-top:2px; }}
  .toolbar {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px 14px; margin-bottom:14px; display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; }}
  .tabs {{ display:flex; gap:6px; flex-wrap:wrap; }}
  .tab {{ border:1px solid #CBD5E1; background:#FFF; color:var(--ink); border-radius:6px; padding:5px 12px; font-size:13px; cursor:pointer; font-weight:600; }}
  .tab.active {{ background:var(--ink); color:#FFF; border-color:var(--ink); }}
  .tab.gold {{ border-color:#F59E0B; color:#92400E; background:#FFFBEB; }}
  .tab.gold.active {{ background:#D97706; color:#FFF; border-color:#D97706; }}
  .lookup-box {{ display:flex; align-items:center; gap:6px; }}
  .lookup-box input {{ background:#F8FAFC; color:var(--ink); border:1px solid #CBD5E1; width:190px; }}
  .btn-sm {{ border:1px solid #CBD5E1; background:#FFF; color:var(--ink); border-radius:6px; padding:5px 9px; font-size:12px; cursor:pointer; font-weight:600; white-space:nowrap; }}
  .btn-sm:hover {{ background:#F1F5F9; }}
  .btn-sm.red {{ background:var(--accent); color:#FFF; border-color:var(--accent); }}
  .btn-sm.red:hover {{ background:#A50D26; }}
  .panel {{ background:var(--card); border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
  .table-wrap {{ overflow-x:auto; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th {{ background:#F8FAFC; color:#475569; font-weight:600; text-align:left; padding:9px 10px; border-bottom:1px solid #CBD5E1; white-space:nowrap; }}
  table.live-tbl th {{ white-space:normal; word-break:keep-all; line-height:1.35; }}
  table.live-tbl th.actions-col {{ white-space:nowrap; }}
  td {{ padding:9px 10px; border-bottom:1px solid #EEF2F6; vertical-align:top; }}
  tr:hover td {{ background:#FAFBFD; }}
  .path-cell {{ min-width:210px; max-width:340px; }}
  .path-url {{ overflow-wrap:break-word; word-break:break-word; }}
  .actions-col {{ position:sticky; right:0; background:var(--card); box-shadow:-6px 0 12px -8px rgba(15,23,42,.18); z-index:2; white-space:nowrap; }}
  th.actions-col {{ background:#F8FAFC; z-index:3; }}
  tr:hover td.actions-col {{ background:#FAFBFD; }}
  .action-btns {{ display:flex; flex-wrap:nowrap; gap:5px; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; }}
  .tag {{ display:inline-block; font-size:11.5px; font-weight:600; padding:2px 7px; border-radius:999px; margin:0 4px 4px 0; white-space:nowrap; }}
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
  .st {{ display:inline-block; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:11.5px; font-weight:700; padding:1px 6px; border-radius:4px; }}
  .st-2xx {{ background:#DCFCE7; color:#166534; }}
  .st-3xx {{ background:#F1F5F9; color:#475569; }}
  .st-4xx {{ background:#FEF3C7; color:#92400E; }}
  .st-5xx {{ background:#FEE2E2; color:#B91C1C; }}
  .muted {{ color:var(--muted); font-size:12px; }}
  .trail-box {{ margin:0; background:#F8FAFC; border:1px solid #E2E8F0; border-left:3px solid var(--accent); border-radius:6px; padding:10px 12px; font-size:12px; }}
  .trail-tr td {{ background:#FAFBFD; padding-top:4px; padding-bottom:12px; }}
  .trail-row {{ display:flex; gap:12px; align-items:center; padding:4px 0; border-bottom:1px dashed #E2E8F0; }}
  .trail-row:last-child {{ border-bottom:none; }}
  .trail-path {{ overflow-wrap:anywhere; word-break:break-word; flex:1; }}
  .manual-res {{ background:#FFF; border:1px solid #CBD5E1; border-left:4px solid var(--accent); border-radius:8px; padding:12px 16px; margin-bottom:14px; display:none; }}
  .trunc-warn {{ background:#FFFBEB; border:1px solid #FCD34D; color:#92400E; border-radius:8px; padding:8px 14px; margin-bottom:12px; font-size:12.5px; display:none; }}
  .cross-wrap {{ overflow-x:auto; margin-top:8px; }}
  .cross-tbl {{ width:100%; font-size:12px; border:1px solid #E2E8F0; border-radius:6px; overflow:hidden; }}
  .cross-tbl th, .cross-tbl td {{ padding:5px 8px; }}
  .live-dot {{ display:inline-block; width:8px; height:8px; border-radius:50%; background:#22C55E; margin-right:6px; }}
  .tab-sep {{ width:1px; background:#CBD5E1; margin:0 4px; }}
  @media (max-width: 1180px) {{
    .path-cell {{ min-width:170px; max-width:250px; }}
  }}
  @media (max-width: 960px) {{
    .stats-grid {{ grid-template-columns:repeat(2, minmax(0,1fr)); }}
    .path-cell {{ max-width:200px; }}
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
    .toolbar {{ padding:10px; gap:8px; margin-bottom:10px; }}
    .tabs {{ width:100%; gap:5px; }}
    .tab-sep {{ display:none; }}
    .tab {{ padding:6px 9px; font-size:12px; min-height:34px; }}
    .lookup-box {{ width:100%; }}
    .lookup-box input {{ flex:1; min-width:0; width:auto; height:36px; }}
    .lookup-box .btn-sm {{ min-height:36px; padding:6px 12px; }}
    .panel {{ background:transparent; border:none; overflow:visible; }}
    .table-wrap {{ overflow:visible; }}
    table.live-tbl, table.live-tbl tbody, table.live-tbl tr, table.live-tbl td {{ display:block; width:100%; }}
    table.live-tbl thead {{ display:none; }}
    table.live-tbl tr.visitor-row {{ background:var(--card); border:1px solid var(--line); border-radius:10px; margin-bottom:10px; padding:10px 12px; box-shadow:0 1px 3px rgba(15,23,42,.04); }}
    table.live-tbl tr.visitor-row.has-trail {{ border-bottom-left-radius:0; border-bottom-right-radius:0; margin-bottom:0; border-bottom:none; }}
    table.live-tbl tr.trail-tr {{ background:#F8FAFC; border:1px solid var(--line); border-top:none; border-radius:0 0 10px 10px; margin-bottom:10px; padding:0 10px 10px; }}
    table.live-tbl tr.trail-tr td {{ padding:0; border:none; background:transparent; }}
    table.live-tbl tr.visitor-row td {{ padding:5px 0; border-bottom:1px dashed #EEF2F6; max-width:none !important; min-width:0 !important; white-space:normal !important; }}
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
    </div>
    <div class="lookup-box">
      <input id="manual-ip" type="text" placeholder="输入任意 IP 体检 + 多站关联..." aria-label="手动体检 IP">
      <button id="manual-btn" class="btn-sm red">🔍 IP 体检 &amp; 跨站</button>
    </div>
  </div>

  <section class="panel">
    <div class="table-wrap" id="table-container">
      <div style="padding:36px;text-align:center;color:#64748B;">正在读取实时访问日志...</div>
    </div>
  </section>
</main>

<script>
(function() {{
  const $ = id => document.getElementById(id);
  const qa = s => document.querySelectorAll(s);
  const params = new URLSearchParams(location.search);
  const reqWin = params.get('win');
  let state = {{
    site: params.get('site') || '{html.escape(default_site)}',
    win: (reqWin === 'today' ? '24h' : reqWin) || '30m',
    cat: 'all',
    view: 'sessions',
    auto: true,
    expanded: new Set(),
    lastData: null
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
    qa('[data-win]').forEach(b => b.classList.toggle('active', b.dataset.win === state.win));
    qa('[data-cat-tab]').forEach(b => b.classList.toggle('active', b.dataset.catTab === state.cat));
    qa('.stat-card').forEach(c => c.classList.toggle('active', c.dataset.cat === state.cat));
    qa('[data-view]').forEach(b => b.classList.toggle('active', b.dataset.view === state.view));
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
      const dTxt = (disguisedReasons && disguisedReasons.length) ? disguisedReasons.join(' + ') : '机房/代理疑似伪装';
      out += '<span class="tag t-warn">⚠️ ' + esc(dTxt) + '</span>';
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

  function renderTable(data) {{
    const container = $('table-container');
    if (state.view === 'sessions') {{
      const rows = data.sessions || [];
      if (!rows.length) {{
        container.innerHTML = '<div style="padding:36px;text-align:center;color:#64748B;">当前窗口与筛选条件下暂无访客记录，可切换时间范围（如「最近 2 小时」或「过去 24 小时」）。</div>';
        return;
      }}
      let h = '<table class="live-tbl"><thead><tr><th>最近活跃</th><th>访客类型</th><th>IP / 归属地 / 当地时间</th><th>IP 体检（干净度 / 机房 / 广播）</th><th>设备 / 浏览器语言</th><th>来源 / 最近访问页</th><th class="actions-col">操作</th></tr></thead><tbody>';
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
          ? '<button class="btn-sm" data-copy-block="' + esc(s.ip) + '" title="复制只读封禁规则（CF表达式与Nginx deny）">复制封禁</button>'
          : '';

        h += '<tr class="visitor-row' + (isOpen ? ' has-trail' : '') + '">' +
          '<td class="mono" data-label="最近活跃" style="white-space:nowrap;"><strong>' + esc(s.last_time) + '</strong><div class="muted">' + s.hits + ' 次 · ' + statusBadge(s.latest_status || 200) + '</div></td>' +
          '<td data-label="访客类型">' + catBadge(s.category, s.category_detail, s.disguised_warning, s.high_intent, s.intent_reasons, s.disguised_reasons) + '</td>' +
          '<td data-label="IP / 归属地 / 当地时间"><div class="mono"><strong>' + esc(s.ip) + '</strong></div><div class="muted">' + esc(loc) + '</div>' + localTimeHtml(s.local_time) + '</td>' +
          '<td data-label="IP 体检">' + intelBadges(intel) + '</td>' +
          '<td data-label="设备 / 浏览器语言">' + deviceText(s.device, s.os, s.browser) + localeHtml(s.lang, s.locale_check, s.sec_fetch_mode) + '</td>' +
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

  async function fetchLive() {{
    try {{
      const url = API_BASE + 'live?site=' + encodeURIComponent(state.site) + '&window=' + encodeURIComponent(state.win) + '&category=' + encodeURIComponent(state.cat);
      const res = await fetch(url, {{ cache: 'no-store', credentials: 'same-origin' }});
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      state.lastData = data;
      $('updated-at').textContent = '更新：' + data.updated + ' · 扫尾 ' + data.scanned_mb + ' MB';
      const c = data.counts;
      $('c-human').textContent = c.human_ips + ' IP / ' + c.human_hits + ' PV';
      $('c-official').textContent = c.official_bot_ips + ' IP / ' + c.official_bot_hits + ' 次';
      $('c-bot').textContent = c.other_bot_ips + ' IP / ' + c.other_bot_hits + ' 次';
      $('c-scanner').textContent = c.scanner_ips + ' IP / ' + c.scanner_hits + ' 次';
      $('tab-high-intent').textContent = '🔥 高意向买家 (' + (c.high_intent_ips || 0) + ')';

      const tw = $('trunc-warn');
      if (data.truncated) {{
        tw.style.display = 'block';
        tw.textContent = '⚠️ 当前站点「' + data.window_label + '」日志超出 32 MB 尾读安全上限，仅展示最近 ' + data.scanned_mb + ' MB；完整汇总请看 GoAccess 报表。';
      }} else {{
        tw.style.display = 'none';
      }}
      renderTable(data);
    }} catch (err) {{
      $('updated-at').textContent = '刷新异常：' + err.message;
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
      await fetchLive();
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
    if (ev.target.closest('[data-close-manual]')) {{
      $('manual-res').style.display = 'none';
    }}
  }});

  siteSel.addEventListener('change', () => {{ state.site = siteSel.value; state.expanded.clear(); syncLinks(); fetchLive(); }});
  qa('[data-win]').forEach(b => b.addEventListener('click', () => {{ state.win = b.dataset.win; syncLinks(); fetchLive(); }}));
  qa('[data-cat-tab]').forEach(b => b.addEventListener('click', () => {{ state.cat = b.dataset.catTab; syncLinks(); fetchLive(); }}));
  qa('.stat-card').forEach(c => c.addEventListener('click', () => {{
    state.cat = (state.cat === c.dataset.cat) ? 'all' : c.dataset.cat;
    syncLinks(); fetchLive();
  }}));
  qa('[data-view]').forEach(b => b.addEventListener('click', () => {{ state.view = b.dataset.view; syncLinks(); if (state.lastData) renderTable(state.lastData); }}));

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
  fetchLive();
  setInterval(() => {{ if (state.auto) fetchLive(); }}, 5000);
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
    sites: list[dict[str, str]],
    portal_domain: str = "analytics.example.com",
    internal_ips: set[str] | None = None,
) -> type[BaseHTTPRequestHandler]:
    allowed_domains = {s["domain"] for s in sites}
    ui_html_bytes = render_live_ui_html(sites, portal_domain=portal_domain).encode("utf-8")
    ui_html_gzip = gzip.compress(ui_html_bytes, compresslevel=6)

    # Short-lived response micro-cache keyed by (domain, window, cat) -> (cached_at, sig, gz_json)
    live_cache_lock = threading.Lock()
    live_cache: dict[tuple[str, str, str], tuple[float, tuple[int, int, int], bytes]] = {}

    def _log_signature(domain: str) -> tuple[int, int, int]:
        p = os.path.join(log_dir, f"{domain}.log")
        try:
            st = os.stat(p)
            return (st.st_size, st.st_mtime_ns, intel_svc.version)
        except OSError:
            return (0, 0, intel_svc.version)

    class LiveHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return  # quiet stdout; systemd journal captures errors

        def _accepts_gzip(self) -> bool:
            ae = (self.headers.get("Accept-Encoding") or "").lower()
            return "gzip" in ae

        def _send(
            self,
            status: int,
            content_type: str,
            body: bytes,
            precompressed_gz: bytes | None = None,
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

            # Strip optional /live prefix when proxied
            if path.startswith("/live"):
                path = path[5:] or "/"

            if path in ("", "/", "/index.html"):
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", ui_html_bytes, precompressed_gz=ui_html_gzip)
                return

            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {"ok": True, "sites": len(sites), "cache_version": intel_svc.version})
                return

            if path == "/api/live":
                domain = (qs.get("site", [sites[0]["domain"]])[0]).strip()
                if domain not in allowed_domains:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Unknown site domain"})
                    return
                window_key = (qs.get("window", ["30m"])[0]).strip()
                if window_key == "today":
                    window_key = "24h"
                if window_key not in ("5m", "30m", "2h", "24h"):
                    window_key = "30m"
                cat = (qs.get("category", ["all"])[0]).strip()
                if cat not in ("all", "human", "high_intent", "official_bot", "other_bot", "scanner"):
                    cat = "all"

                ckey = (domain, window_key, cat)
                sig = _log_signature(domain)
                now = time.monotonic()
                with live_cache_lock:
                    cached = live_cache.get(ckey)
                    if cached is not None and cached[1] == sig and (now - cached[0]) <= LIVE_MICRO_CACHE_TTL:
                        self._send(HTTPStatus.OK, "application/json; charset=utf-8", b"", precompressed_gz=cached[2])
                        return

                with _LOG_SCAN_SEM:
                    payload = query_live_data(
                        domain=domain,
                        window_key=window_key,
                        category_filter=cat,
                        log_dir=log_dir,
                        intel_svc=intel_svc,
                        auto_deep_check=True,
                        internal_ips=internal_ips,
                    )
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                gz = gzip.compress(raw, compresslevel=5)
                with live_cache_lock:
                    live_cache[ckey] = (time.monotonic(), sig, gz)
                    if len(live_cache) > 24:
                        oldest = min(live_cache.items(), key=lambda kv: kv[1][0])[0]
                        live_cache.pop(oldest, None)
                self._send(HTTPStatus.OK, "application/json; charset=utf-8", raw, precompressed_gz=gz)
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
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = config_loader.load_config(args.config)
    paths = cfg["paths"]
    lm_cfg = cfg["live_monitor"]
    sites = cfg.get("sites") or msd.DEFAULT_SITES
    portal_domain = cfg.get("portal_domain", "analytics.example.com")
    internal_ips = set(cfg.get("internal_ips") or rep.DEFAULT_INTERNAL_IPS)

    host = args.host or lm_cfg.get("host", DEFAULT_HOST)
    port = args.port if args.port is not None else int(lm_cfg.get("port", DEFAULT_PORT))
    log_dir = args.log_dir or paths["log_dir"]
    city_db = args.city_db or paths["geoip_city_db"]
    asn_db = args.asn_db or paths["geoip_asn_db"]
    cache_db = args.cache_db or paths["cache_db"]

    intel_svc = IpIntelService(city_db, asn_db, cache_db)
    handler_cls = create_handler(
        log_dir,
        intel_svc,
        sites,
        portal_domain=portal_domain,
        internal_ips=internal_ips,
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
