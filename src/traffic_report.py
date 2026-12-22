#!/usr/bin/env python3
"""
Nginx Traffic Pulse — Read-Only Traffic & Crawler Analytics Report Generator
============================================================================
Reads Nginx combined access logs (plain .log and rotated .gz archives) in strict
read-only mode, splits real human visitors from official search/AI crawlers and
security scanner noise (including spoofed-UA crawler isolation), enriches visitor
IPs with offline DB-IP City & ASN MMDB databases, generates an interactive
GoAccess HTML attachment, and emails Daily / 24h / Weekly / Monthly reports via STARTTLS SMTP.

Zero CMS plugin footprint. Zero frontend JS. Zero Nginx/DB mutations.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import email.message
import glob
import gzip
import html
import json
import os
import re
import smtplib
import ssl
import subprocess
import sys
import tempfile
import time
import zlib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import unquote, urlparse

try:
    import maxminddb  # type: ignore
except ImportError:
    maxminddb = None

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import config_loader
else:
    from . import config_loader


BJT = dt.timezone(dt.timedelta(hours=8), name="UTC+8")


def configure_timezone(offset_hours: float | int = 8) -> dt.timezone:
    """Configure the active reporting timezone offset (default UTC+8) from config.json."""
    global BJT
    try:
        hrs = float(offset_hours)
    except (TypeError, ValueError):
        hrs = 8.0
    if not (-12.0 <= hrs <= 14.0):
        hrs = 8.0
    total_min = int(round(hrs * 60))
    sign = "+" if total_min >= 0 else "-"
    ah, am = divmod(abs(total_min), 60)
    tz_name = f"UTC{sign}{ah}:{am:02d}" if am else f"UTC{sign}{ah}"
    BJT = dt.timezone(dt.timedelta(minutes=total_min), name=tz_name)
    return BJT


DEFAULT_SITE_NAME = "Example Site"
DEFAULT_LOG_PATH = "/var/log/nginx/example.com.log"
DEFAULT_GEOIP_DB = "/opt/nginx-traffic-pulse/data/dbip-city-lite.mmdb"
DEFAULT_ASN_DB = "/opt/nginx-traffic-pulse/data/dbip-asn-lite.mmdb"
DEFAULT_IPINFO_LITE_DB = "/opt/nginx-traffic-pulse/data/ipinfo-lite.mmdb"
FALLBACK_GEOIP_DB = ""
DEFAULT_SMTP_FILE = "/etc/nginx-traffic-pulse/smtp.env"
DEFAULT_REPORT_DIR = "/var/log/nginx-traffic-pulse/reports"
DEFAULT_WP_PATH = ""
DEFAULT_WP_BIN = "/usr/local/bin/wp"
DEFAULT_RECIPIENT = "admin@example.com"
DEFAULT_RETENTION_DAYS = 90

SITE_HOSTS = {
    "example.com",
    "www.example.com",
}

DEFAULT_INTERNAL_IPS = {
    "127.0.0.1",
    "::1",
}

# Standard Nginx combined log regex + optional trailing ntp_extended fields:
#   "$http_accept_language" "$http_sec_fetch_site" "$http_sec_fetch_mode"
LOG_LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)\s+'
    r'"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)"'
    r'(?:\s+"(?P<accept_lang>[^"]*)")?'
    r'(?:\s+"(?P<sec_fetch_site>[^"]*)")?'
    r'(?:\s+"(?P<sec_fetch_mode>[^"]*)")?'
)

LANG_DISPLAY_ZH: dict[str, str] = {
    "zh-cn": "简体中文",
    "zh-sg": "简体中文",
    "zh-hans": "简体中文",
    "zh-tw": "繁体中文",
    "zh-hk": "繁体中文",
    "zh-mo": "繁体中文",
    "zh-hant": "繁体中文",
    "zh": "中文",
    "en": "英语",
    "ar": "阿拉伯语",
    "ru": "俄语",
    "es": "西班牙语",
    "fr": "法语",
    "de": "德语",
    "pt": "葡萄牙语",
    "tr": "土耳其语",
    "fa": "波斯语",
    "uz": "乌兹别克语",
    "kk": "哈萨克语",
    "ky": "吉尔吉斯语",
    "uk": "乌克兰语",
    "be": "白俄罗斯语",
    "ja": "日语",
    "ko": "韩语",
    "vi": "越南语",
    "th": "泰语",
    "id": "印尼语",
    "ms": "马来语",
    "hi": "印地语",
    "ur": "乌尔都语",
    "bn": "孟加拉语",
    "sw": "斯瓦希里语",
    "am": "阿姆哈拉语",
    "it": "意大利语",
    "nl": "荷兰语",
    "pl": "波兰语",
    "ro": "罗马尼亚语",
    "el": "希腊语",
    "az": "阿塞拜疆语",
    "ka": "格鲁吉亚语",
    "hy": "亚美尼亚语",
    "he": "希伯来语",
    "iw": "希伯来语",
    "sv": "瑞典语",
    "nb": "挪威语",
    "no": "挪威语",
    "da": "丹麦语",
    "fi": "芬兰语",
    "cs": "捷克语",
    "hu": "匈牙利语",
    "tl": "菲律宾语",
    "fil": "菲律宾语",
}

# 13 official search & generative AI crawlers
OFFICIAL_CRAWLERS = [
    ("Google-Extended", "google-extended"),
    ("Applebot-Extended", "applebot-extended"),
    ("OAI-SearchBot", "oai-searchbot"),
    ("ChatGPT-User", "chatgpt-user"),
    ("GPTBot", "gptbot"),
    ("Claude-SearchBot", "claude-searchbot"),
    ("Claude-User", "claude-user"),
    ("ClaudeBot", "claudebot"),
    ("Perplexity-User", "perplexity-user"),
    ("PerplexityBot", "perplexitybot"),
    ("Googlebot", "googlebot"),
    ("Bingbot", "bingbot"),
    ("YandexBot", "yandexbot"),
]

# Map each official crawler to its vendor family so same-vendor crawlers
# (e.g. GPTBot + OAI-SearchBot) from one IP are allowed, while cross-vendor
# UA rotation from a single IP (e.g. Googlebot + GPTBot + ClaudeBot) is flagged.
OFFICIAL_CRAWLER_FAMILIES: dict[str, str] = {
    "Google-Extended": "Google",
    "Googlebot": "Google",
    "Applebot-Extended": "Apple",
    "OAI-SearchBot": "OpenAI",
    "ChatGPT-User": "OpenAI",
    "GPTBot": "OpenAI",
    "Claude-SearchBot": "Anthropic",
    "Claude-User": "Anthropic",
    "ClaudeBot": "Anthropic",
    "Perplexity-User": "Perplexity",
    "PerplexityBot": "Perplexity",
    "Bingbot": "Microsoft",
    "YandexBot": "Yandex",
}

OFFICIAL_AI_CRAWLERS: set[str] = {
    "Google-Extended",
    "Applebot-Extended",
    "OAI-SearchBot",
    "ChatGPT-User",
    "GPTBot",
    "Claude-SearchBot",
    "Claude-User",
    "ClaudeBot",
    "Perplexity-User",
    "PerplexityBot",
}

HIGH_INTENT_PATH_KEYWORDS: tuple[str, ...] = (
    "/quote",
    "/contact",
    "/inquiry",
    "/inquiries",
    "/rfq",
    "/spec-sheet",
    "/price",
    "/pricing",
    "/whatsapp",
    "/checkout",
    "/cart",
)

PRODUCT_CONTENT_PREFIXES: tuple[str, ...] = (
    "/products/",
    "/product/",
    "/solutions/",
    "/cases/",
    "/catalog/",
    "/items/",
    "/item/",
    "/shop/",
    "/services/",
)

SCANNER_UA_PATTERNS = (
    "palo alto",
    "cortex-xpanse",
    "expanse",
    "zgrab",
    "masscan",
    "censys",
    "shodan",
    "nuclei",
    "nikto",
    "sqlmap",
    "wpscan",
    "acunetix",
    "nessus",
    "internetmeasurement",
    "l9scan",
    "l9explore",
    "nmap",
    "dirbuster",
    "gobuster",
    "ffuf",
    "httpx",
    "leakix",
)

GENERIC_BOT_UA_PATTERNS = (
    "bot",
    "spider",
    "crawl",
    "slurp",
    "scraper",
    "archiver",
    "facebookexternalhit",
    "facebot",
    "twitterbot",
    "linkedinbot",
    "whatsapp/",
    "telegrambot",
    "discordbot",
    "slackbot",
    "pinterest",
    "ahrefs",
    "semrush",
    "mj12bot",
    "dotbot",
    "petalbot",
    "bytespider",
    "dataforseo",
    "duckduckbot",
    "baiduspider",
    "sogou",
    "applebot",
    "yandex",
    "curl/",
    "wget/",
    "python-requests",
    "python-urllib",
    "aiohttp",
    "go-http-client",
    "axios/",
    "node-fetch",
    "okhttp",
    "libwww-perl",
    "java/",
    "php/",
    "wordpress/",
    "headlesschrome",
    "playwright",
    "puppeteer",
    "lighthouse",
    "chrome-lighthouse",
    "gtmetrix",
    "pingdom",
    "uptimerobot",
    "statuscake",
    "check_http",
    "feedfetcher",
    "mediapartners-google",
    "adsbot-google",
    "google-inspectiontool",
    "googleother",
    "amazonbot",
    "meta-externalagent",
)

SCANNER_PATH_PREFIXES = (
    "/wp-login.php",
    "/xmlrpc.php",
    "/.env",
    "/.git",
    "/.svn",
    "/.aws",
    "/.htpasswd",
    "/.htaccess",
    "/phpmyadmin",
    "/pma",
    "/adminer",
    "/cgi-bin/",
    "/vendor/",
    "/actuator/",
    "/wlwmanifest.xml",
    "/wp-includes/wlwmanifest.xml",
)

SCANNER_PATH_KEYWORDS = (
    "/.env",
    ".env.",
    "/.git/",
    "/.git-",
    "/.svn/",
    "/.aws/",
    "/.htpasswd",
    "/.circleci/",
    "/actuator/",
    "/cgi-bin/",
    "shell.php",
    "eval-stdin.php",
    "config.php",
    "configuration.php",
    "wp-config",
    "backup.sql",
    "db.sql",
    ".php7",
    "phpunit",
    "autodiscover.xml",
    "boaform",
    "elmah.axd",
    "trace.axd",
    "server-status",
    "/_debugbar",
    "/__debug__",
    "/_profiler",
    "credentials.json",
    "service-account.json",
    "service_account.json",
    "serviceaccountkey.json",
    "buildspec.yml",
)

SCANNER_PATH_EXTENSIONS = (
    ".env",
    ".bak",
    ".old",
    ".swp",
    ".swo",
    ".orig",
    ".sql",
    ".sql.gz",
    ".log",
    ".mdb",
)

SCANNER_QUERY_KEYWORDS = (
    "../",
    "..\\",
    ".env",
    "allow_url_include",
    "auto_prepend_file",
    "php://input",
    "php://filter",
)

ADMIN_SYSTEM_PREFIXES = (
    "/wp-admin",
    "/wp-cron.php",
    "/wp-includes/",
    "/wp-content/",
    "/wp-json/",
)

NON_PAGE_PATHS = {
    "/robots.txt",
    "/llms.txt",
    "/llms-full.txt",
    "/sitemap.xml",
    "/sitemap_index.xml",
    "/wp-sitemap.xml",
    "/favicon.ico",
    "/ads.txt",
}

STATIC_EXTENSIONS = (
    ".css",
    ".js",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".avif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".map",
    ".xml",
    ".txt",
    ".json",
    ".zip",
    ".tar",
    ".gz",
    ".rar",
    ".sql",
    ".bak",
    ".mp4",
    ".webm",
)

SEARCH_ENGINE_DOMAINS = (
    ("Google", ("google.",)),
    ("Bing", ("bing.com",)),
    ("Yandex", ("yandex.", "ya.ru")),
    ("DuckDuckGo", ("duckduckgo.com",)),
    ("Yahoo", ("yahoo.",)),
    ("Baidu", ("baidu.com",)),
    ("Brave Search", ("search.brave.com",)),
    ("Ecosia", ("ecosia.org",)),
    ("Naver", ("naver.com",)),
    ("Startpage", ("startpage.com",)),
    ("Sogou", ("sogou.com",)),
    ("360 Search", ("so.com",)),
)

AI_ASSISTANT_DOMAINS = (
    ("ChatGPT", ("chatgpt.com", "chat.openai.com")),
    ("Perplexity", ("perplexity.ai",)),
    ("Microsoft Copilot", ("copilot.microsoft.com",)),
    ("Google Gemini", ("gemini.google.com",)),
    ("Claude", ("claude.ai",)),
    ("DeepSeek", ("deepseek.com",)),
    ("Grok", ("grok.com", "x.ai")),
    ("Kimi", ("kimi.moonshot.cn",)),
)

SOCIAL_DOMAINS = (
    ("WhatsApp", ("whatsapp.com", "wa.me")),
    ("Facebook", ("facebook.com", "fb.com")),
    ("LinkedIn", ("linkedin.com", "lnkd.in")),
    ("YouTube", ("youtube.com", "youtu.be")),
    ("Instagram", ("instagram.com",)),
    ("X / Twitter", ("x.com", "twitter.com", "t.co")),
    ("TikTok", ("tiktok.com",)),
    ("Telegram", ("t.me", "telegram.org")),
    ("Reddit", ("reddit.com",)),
    ("VK", ("vk.com",)),
)

# Optional generic conversion endpoint pattern (e.g. downloadable spec sheets / brochures)
SPEC_SHEET_RE = re.compile(r"^/(?:api|wp-json)/[^/]+/[^/]+/(\d+)/(?:spec-sheet|brochure|datasheet)/?$")


@dataclasses.dataclass
class LogEntry:
    raw: str
    ip: str
    ts_bjt: dt.datetime
    method: str
    full_path: str
    clean_path: str
    status: int
    bytes_sent: int
    referer: str
    ua: str
    accept_lang: str = ""
    sec_fetch_site: str = ""
    sec_fetch_mode: str = ""


_BCP47_TAG_RE = re.compile(r"^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8})*$")


def _normalize_bcp47_tag(tag: str) -> str:
    parts = [p for p in tag.strip().replace("_", "-").split("-") if p]
    if not parts:
        return ""
    out: list[str] = [parts[0].lower()]
    for sub in parts[1:]:
        if len(sub) == 2 and sub.isalpha():
            out.append(sub.upper())
        elif len(sub) == 4 and sub.isalpha():
            out.append(sub.title())
        else:
            out.append(sub.lower())
    return "-".join(out)


def parse_accept_language(raw: str) -> dict[str, Any]:
    """
    Parse an HTTP Accept-Language header from extended Nginx logs.
    Distinguishes:
      - raw == "" : log format did not record Accept-Language (captured=False)
      - raw == "-" : log format recorded it, but client omitted header (captured=True, present=False)
      - valid header : ranked BCP-47 tags with primary tag, base language, optional region & zh label
    """
    if raw is None or raw == "":
        return {
            "captured": False,
            "present": False,
            "primary": "",
            "base": "",
            "region": "",
            "label": "",
            "tags": [],
            "raw": "",
        }
    cleaned = raw.strip()
    if not cleaned or cleaned in ("-", "*"):
        return {
            "captured": True,
            "present": False,
            "primary": "-",
            "base": "",
            "region": "",
            "label": "未发送语言头",
            "tags": [],
            "raw": cleaned or "-",
        }

    scored: list[tuple[float, int, str]] = []
    for idx, chunk in enumerate(cleaned.split(",")):
        item = chunk.strip()
        if not item:
            continue
        parts = [p.strip() for p in item.split(";")]
        raw_tag = parts[0]
        if not raw_tag or raw_tag == "*":
            continue
        norm_tag = _normalize_bcp47_tag(raw_tag)
        if not norm_tag or not _BCP47_TAG_RE.match(norm_tag):
            continue
        q = 1.0
        for param in parts[1:]:
            if param.lower().startswith("q="):
                try:
                    q = float(param[2:].strip())
                except ValueError:
                    q = 0.0
                break
        if q <= 0.0:
            continue
        scored.append((min(q, 1.0), idx, norm_tag))

    if not scored:
        return {
            "captured": True,
            "present": False,
            "primary": "-",
            "base": "",
            "region": "",
            "label": "无效语言头",
            "tags": [],
            "raw": cleaned[:160],
        }

    scored.sort(key=lambda t: (-t[0], t[1]))
    seen: set[str] = set()
    tags: list[str] = []
    for _q, _idx, tag in scored:
        if tag not in seen:
            seen.add(tag)
            tags.append(tag)
            if len(tags) >= 4:
                break

    primary = tags[0]
    subtags = primary.split("-")
    base = subtags[0].lower()
    region = ""
    for st in subtags[1:]:
        if len(st) == 2 and st.isalpha():
            region = st.upper()
            break

    primary_lc = primary.lower()
    zh_name = (
        LANG_DISPLAY_ZH.get(primary_lc)
        or (LANG_DISPLAY_ZH.get(f"{base}-{region.lower()}") if region else None)
        or LANG_DISPLAY_ZH.get(base)
        or ""
    )
    label = f"{primary} · {zh_name}" if zh_name else primary
    return {
        "captured": True,
        "present": True,
        "primary": primary,
        "base": base,
        "region": region,
        "label": label,
        "tags": tags,
        "raw": cleaned[:160],
    }


@dataclasses.dataclass
class PeriodWindow:
    period: str
    label_zh: str
    start_bjt: dt.datetime
    end_bjt: dt.datetime  # exclusive
    prev_start_bjt: dt.datetime
    prev_end_bjt: dt.datetime  # exclusive
    slug: str
    range_display: str


def compute_period_window(
    period: str,
    ref_date_bjt: dt.date | None = None,
    now_bjt: dt.datetime | None = None,
) -> PeriodWindow:
    """Compute target & previous reporting windows in Beijing Time (UTC+8)."""
    if period == "24h":
        if now_bjt is None:
            end = dt.datetime.now(BJT)
        elif now_bjt.tzinfo is None:
            end = now_bjt.replace(tzinfo=BJT)
        else:
            end = now_bjt.astimezone(BJT)
        end = end.replace(microsecond=0)
        start = end - dt.timedelta(hours=24)
        prev_end = start
        prev_start = start - dt.timedelta(hours=24)
        return PeriodWindow(
            period="24h",
            label_zh="24小时快报",
            start_bjt=start,
            end_bjt=end,
            prev_start_bjt=prev_start,
            prev_end_bjt=prev_end,
            slug=end.strftime("%Y-%m-%d_%H%M"),
            range_display=(
                f"{start.strftime('%Y-%m-%d %H:%M')} 至 "
                f"{end.strftime('%Y-%m-%d %H:%M')} (过去 24 小时 · UTC+8)"
            ),
        )

    if ref_date_bjt is not None:
        today = ref_date_bjt
    elif now_bjt is not None:
        today = (now_bjt.replace(tzinfo=BJT) if now_bjt.tzinfo is None else now_bjt.astimezone(BJT)).date()
    else:
        today = dt.datetime.now(BJT).date()

    if period == "daily":
        target_day = today - dt.timedelta(days=1)
        prev_day = target_day - dt.timedelta(days=1)
        start = dt.datetime(target_day.year, target_day.month, target_day.day, 0, 0, 0, tzinfo=BJT)
        end = start + dt.timedelta(days=1)
        prev_start = dt.datetime(prev_day.year, prev_day.month, prev_day.day, 0, 0, 0, tzinfo=BJT)
        prev_end = start
        return PeriodWindow(
            period="daily",
            label_zh="日报",
            start_bjt=start,
            end_bjt=end,
            prev_start_bjt=prev_start,
            prev_end_bjt=prev_end,
            slug=target_day.strftime("%Y-%m-%d"),
            range_display=f"{target_day.strftime('%Y-%m-%d')} (00:00-23:59 UTC+8)",
        )

    if period == "weekly":
        # Last full ISO week (Monday 00:00 -> next Monday 00:00)
        this_monday = today - dt.timedelta(days=today.weekday())
        last_monday = this_monday - dt.timedelta(days=7)
        last_sunday = this_monday - dt.timedelta(days=1)
        prev_monday = last_monday - dt.timedelta(days=7)
        start = dt.datetime(last_monday.year, last_monday.month, last_monday.day, 0, 0, 0, tzinfo=BJT)
        end = dt.datetime(this_monday.year, this_monday.month, this_monday.day, 0, 0, 0, tzinfo=BJT)
        prev_start = dt.datetime(prev_monday.year, prev_monday.month, prev_monday.day, 0, 0, 0, tzinfo=BJT)
        prev_end = start
        return PeriodWindow(
            period="weekly",
            label_zh="周报",
            start_bjt=start,
            end_bjt=end,
            prev_start_bjt=prev_start,
            prev_end_bjt=prev_end,
            slug=f"{last_monday.strftime('%Y-%m-%d')}_to_{last_sunday.strftime('%Y-%m-%d')}",
            range_display=f"{last_monday.strftime('%Y-%m-%d')} 至 {last_sunday.strftime('%Y-%m-%d')} (UTC+8)",
        )

    if period == "monthly":
        first_this_month = dt.date(today.year, today.month, 1)
        last_day_prev_month = first_this_month - dt.timedelta(days=1)
        first_last_month = dt.date(last_day_prev_month.year, last_day_prev_month.month, 1)
        last_day_prev2_month = first_last_month - dt.timedelta(days=1)
        first_prev2_month = dt.date(last_day_prev2_month.year, last_day_prev2_month.month, 1)

        start = dt.datetime(first_last_month.year, first_last_month.month, 1, 0, 0, 0, tzinfo=BJT)
        end = dt.datetime(first_this_month.year, first_this_month.month, 1, 0, 0, 0, tzinfo=BJT)
        prev_start = dt.datetime(first_prev2_month.year, first_prev2_month.month, 1, 0, 0, 0, tzinfo=BJT)
        prev_end = start
        return PeriodWindow(
            period="monthly",
            label_zh="月报",
            start_bjt=start,
            end_bjt=end,
            prev_start_bjt=prev_start,
            prev_end_bjt=prev_end,
            slug=first_last_month.strftime("%Y-%m"),
            range_display=(
                f"{first_last_month.strftime('%Y-%m-%d')} 至 "
                f"{last_day_prev_month.strftime('%Y-%m-%d')} (UTC+8)"
            ),
        )

    raise ValueError(f"Unsupported period: {period}")


_MONTH_MAP: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}
_TZ_OFFSET_CACHE: dict[str, dt.timezone] = {
    "+0000": dt.timezone.utc,
    "+0800": dt.timezone(dt.timedelta(hours=8)),
}


def parse_nginx_timestamp(ts_str: str) -> dt.datetime | None:
    """Fast-path Nginx timestamp parser ('02/Dec/2026:01:36:33 +0000') into active timezone."""
    if len(ts_str) == 26 and ts_str[2] == "/" and ts_str[6] == "/" and ts_str[11] == ":" and ts_str[20] == " ":
        mon = _MONTH_MAP.get(ts_str[3:6])
        if mon is not None:
            tz_key = ts_str[21:26]
            tz_obj = _TZ_OFFSET_CACHE.get(tz_key)
            if tz_obj is None and len(tz_key) == 5 and tz_key[0] in ("+", "-") and tz_key[1:].isdigit():
                sign = 1 if tz_key[0] == "+" else -1
                off_min = sign * (int(tz_key[1:3]) * 60 + int(tz_key[3:5]))
                if -720 <= off_min <= 840:
                    tz_obj = dt.timezone(dt.timedelta(minutes=off_min))
                    if len(_TZ_OFFSET_CACHE) < 64:
                        _TZ_OFFSET_CACHE[tz_key] = tz_obj
            if tz_obj is not None:
                try:
                    parsed = dt.datetime(
                        int(ts_str[7:11]),
                        mon,
                        int(ts_str[0:2]),
                        int(ts_str[12:14]),
                        int(ts_str[15:17]),
                        int(ts_str[18:20]),
                        tzinfo=tz_obj,
                    )
                    return parsed.astimezone(BJT)
                except ValueError:
                    return None
    try:
        parsed = dt.datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
        return parsed.astimezone(BJT)
    except ValueError:
        return None


_LEADING_LOG_TS_RE = re.compile(r"^(\S+\s+\S+\s+\S+\s+\[)([^\]]+)(\])")


def normalize_log_line_to_bjt(raw_line: str) -> str:
    """
    Rewrite ONLY the leading Nginx log timestamp '[DD/Mon/YYYY:HH:MM:SS +zzzz]'
    to '+0800' (BJT) for GoAccess compatibility across +0000/+0800 transition days.
    Anchored strictly at line start so bracketed dates inside URLs/UAs are untouched.
    """
    m = _LEADING_LOG_TS_RE.match(raw_line)
    if not m:
        return raw_line
    ts_raw = m.group(2)
    if ts_raw.endswith(" +0800"):
        return raw_line
    ts_bjt = parse_nginx_timestamp(ts_raw)
    if ts_bjt is None:
        return raw_line
    return f"{m.group(1)}{ts_bjt.strftime('%d/%b/%Y:%H:%M:%S +0800')}{m.group(3)}{raw_line[m.end():]}"


def parse_log_line(raw_line: str) -> LogEntry | None:
    line = raw_line.rstrip("\r\n")
    m = LOG_LINE_RE.match(line)
    if not m:
        return None
    ts_bjt = parse_nginx_timestamp(m.group("ts"))
    if ts_bjt is None:
        return None

    req_parts = m.group("request").split(" ")
    method = req_parts[0].upper() if len(req_parts) >= 1 and req_parts[0] else "-"
    full_path = req_parts[1] if len(req_parts) >= 2 else "/"
    clean_path = full_path.split("?", 1)[0] or "/"

    try:
        bytes_sent = int(m.group("bytes")) if m.group("bytes").isdigit() else 0
    except ValueError:
        bytes_sent = 0

    return LogEntry(
        raw=line,
        ip=m.group("ip"),
        ts_bjt=ts_bjt,
        method=method,
        full_path=full_path,
        clean_path=clean_path,
        status=int(m.group("status")),
        bytes_sent=bytes_sent,
        referer=m.group("referer"),
        ua=m.group("ua"),
        accept_lang=m.group("accept_lang") or "",
        sec_fetch_site=m.group("sec_fetch_site") or "",
        sec_fetch_mode=m.group("sec_fetch_mode") or "",
    )


def match_official_crawler(ua_lower: str) -> str | None:
    for name, needle in OFFICIAL_CRAWLERS:
        if needle in ua_lower:
            return name
    return None


def _normalize_decoded_url(raw_url: str) -> str:
    """Decode up to two URL-encoding layers and collapse duplicate slashes."""
    decoded = unquote(unquote(raw_url)).lower() if "%" in raw_url else raw_url.lower()
    return re.sub(r"/+", "/", decoded) if "//" in decoded else decoded


def is_scanner_request(entry: LogEntry, ua_lower: str) -> bool:
    if entry.status == 444:
        return True
    if any(p in ua_lower for p in SCANNER_UA_PATTERNS):
        return True

    raw_path_lc = entry.clean_path.lower()
    path_lc = re.sub(r"/+", "/", raw_path_lc) if "//" in raw_path_lc else raw_path_lc

    if "%" in entry.full_path:
        decoded_full = _normalize_decoded_url(entry.full_path)
        decoded_path, _sep, decoded_query = decoded_full.partition("?")
        decoded_path = decoded_path or "/"
        paths_to_check: tuple[str, ...] = (path_lc, decoded_path) if decoded_path != path_lc else (path_lc,)
    else:
        _p, _sep, raw_query = entry.full_path.partition("?")
        decoded_query = raw_query.lower() if raw_query else ""
        paths_to_check = (path_lc,)

    for p in paths_to_check:
        if any(p.startswith(pref) for pref in SCANNER_PATH_PREFIXES):
            return True
        if any(kw in p for kw in SCANNER_PATH_KEYWORDS):
            return True
        if p.endswith(SCANNER_PATH_EXTENSIONS):
            return True
        if "../" in p or "..\\" in p or p.endswith("/.."):
            return True

    if decoded_query and any(kw in decoded_query for kw in SCANNER_QUERY_KEYWORDS):
        return True

    if path_lc.endswith(".php") and path_lc not in ("/index.php", "/wp-admin/admin-ajax.php"):
        return True
    return False


def is_generic_bot(ua: str, ua_lower: str) -> bool:
    if not ua or ua == "-":
        return True
    return any(pat in ua_lower for pat in GENERIC_BOT_UA_PATTERNS)


def is_static_or_non_page(clean_path: str) -> bool:
    path_lc = clean_path.lower()
    if path_lc in NON_PAGE_PATHS:
        return True
    if path_lc.startswith("/wp-sitemap"):
        return True
    if path_lc.startswith("/.well-known/"):
        return True
    if path_lc.endswith("/feed/") or path_lc == "/feed":
        return True
    if path_lc.endswith(STATIC_EXTENSIONS):
        return True
    return False


def classify_device_and_os(ua: str) -> tuple[str, str]:
    """Return (device_type, os_name) from User-Agent."""
    u = ua.lower()
    if "ipad" in u or "tablet" in u or "kindle" in u or "silk/" in u:
        device = "Tablet"
    elif (
        "iphone" in u
        or "ipod" in u
        or "windows phone" in u
        or "iemobile" in u
        or "opera mini" in u
        or ("android" in u and "mobile" in u)
        or "mobile" in u
    ):
        device = "Mobile"
    elif "android" in u:
        device = "Tablet"
    elif any(tok in u for tok in ("windows", "macintosh", "mac os x", "x11", "cros", "linux")):
        device = "Desktop"
    else:
        device = "Other"

    if "iphone" in u or "ipad" in u or "ipod" in u or "cpu os" in u:
        os_name = "iOS"
    elif "android" in u:
        os_name = "Android"
    elif "windows" in u:
        os_name = "Windows"
    elif "macintosh" in u or "mac os x" in u:
        os_name = "macOS"
    elif "cros" in u:
        os_name = "ChromeOS"
    elif "linux" in u:
        os_name = "Linux"
    else:
        os_name = "Other"

    return device, os_name


def classify_referer(
    referer: str,
    site_hosts: set[str] | None = None,
) -> tuple[str, str, str] | None:
    """
    Classify referer into (channel, source_label, host).
    Returns None for internal self-referrals matching site_hosts.
    """
    if not referer or referer == "-":
        return ("Direct", "Direct / No Referrer", "-")

    try:
        parsed = urlparse(referer)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return ("Direct", "Direct / No Referrer", "-")

    if not host:
        return ("Direct", "Direct / No Referrer", "-")

    own_hosts = site_hosts if site_hosts is not None else SITE_HOSTS
    if host in own_hosts or any(host.endswith("." + h) for h in own_hosts):
        return None  # internal navigation

    for label, patterns in AI_ASSISTANT_DOMAINS:
        if any(host == p or host.endswith("." + p) for p in patterns):
            return ("AI Search & Assistants", label, host)

    for label, patterns in SEARCH_ENGINE_DOMAINS:
        for p in patterns:
            if p.endswith("."):
                # e.g. google., yandex., yahoo.
                base = p[:-1]
                if host == base or f".{base}." in f".{host}" or host.startswith(f"{base}."):
                    return ("Organic Search", label, host)
            elif host == p or host.endswith("." + p):
                return ("Organic Search", label, host)

    for label, patterns in SOCIAL_DOMAINS:
        if any(host == p or host.endswith("." + p) for p in patterns):
            return ("Social & Messaging", label, host)

    clean_host = host[4:] if host.startswith("www.") else host
    return ("External Referral", clean_host, clean_host)


COUNTRY_NAME_ZH: dict[str, str] = {
    "CN": "中国", "HK": "香港", "TW": "台湾", "MO": "澳门", "US": "美国", "CA": "加拿大",
    "GB": "英国", "DE": "德国", "FR": "法国", "IT": "意大利", "ES": "西班牙", "NL": "荷兰",
    "BE": "比利时", "CH": "瑞士", "AT": "奥地利", "SE": "瑞典", "NO": "挪威", "DK": "丹麦",
    "FI": "芬兰", "PL": "波兰", "CZ": "捷克", "HU": "匈牙利", "RO": "罗马尼亚", "GR": "希腊",
    "PT": "葡萄牙", "IE": "爱尔兰", "UA": "乌克兰", "BY": "白俄罗斯", "RU": "俄罗斯",
    "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦", "KG": "吉尔吉斯斯坦", "AZ": "阿塞拜疆",
    "GE": "格鲁吉亚", "AM": "亚美尼亚", "TR": "土耳其", "SA": "沙特阿拉伯", "AE": "阿联酋",
    "QA": "卡塔尔", "KW": "科威特", "OM": "阿曼", "BH": "巴林", "IQ": "伊拉克", "JO": "约旦",
    "LB": "黎巴嫩", "IL": "以色列", "IR": "伊朗", "EG": "埃及", "MA": "摩洛哥", "DZ": "阿尔及利亚",
    "TN": "突尼斯", "LY": "利比亚", "NG": "尼日利亚", "GH": "加纳", "KE": "肯尼亚", "TZ": "坦桑尼亚",
    "UG": "乌干达", "ET": "埃塞俄比亚", "ZA": "南非", "AO": "安哥拉", "SN": "塞内加尔",
    "CI": "科特迪瓦", "CM": "喀麦隆", "JP": "日本", "KR": "韩国", "SG": "新加坡", "MY": "马来西亚",
    "TH": "泰国", "VN": "越南", "ID": "印度尼西亚", "PH": "菲律宾", "IN": "印度", "PK": "巴基斯坦",
    "BD": "孟加拉国", "LK": "斯里兰卡", "MM": "缅甸", "KH": "柬埔寨", "AU": "澳大利亚",
    "NZ": "新西兰", "MX": "墨西哥", "BR": "巴西", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "PE": "秘鲁", "EC": "厄瓜多尔", "VE": "委内瑞拉", "PA": "巴拿马", "CR": "哥斯达黎加",
    "DO": "多米尼加", "UY": "乌拉圭", "PY": "巴拉圭", "BO": "玻利维亚", "GT": "危地马拉",
}


def extract_geo_from_record(rec: dict[str, Any] | None) -> tuple[str, str]:
    """Extract (country, city) supporting MaxMind/DB-IP, IPinfo Lite, and Baota custom MMDB schemas."""
    if not rec or not isinstance(rec, dict):
        return ("Unknown", "-")

    # 1. IPinfo Lite flat schema: country_code + country (string)
    if isinstance(rec.get("country_code"), str) and not isinstance(rec.get("country"), dict):
        cc = str(rec.get("country_code") or "").upper().strip()
        country = COUNTRY_NAME_ZH.get(cc) or str(rec.get("country") or cc or "Unknown").strip()
        city = str(rec.get("city") or "-").strip() or "-"
        return (country or "Unknown", city)

    country_obj = rec.get("country") or rec.get("registered_country") or {}
    if not isinstance(country_obj, dict):
        return ("Unknown", "-")

    # 2. Standard MaxMind / DB-IP schema: country.names.{zh-CN,en} & city.names.{zh-CN,en}
    names = country_obj.get("names")
    if isinstance(names, dict):
        iso = str(country_obj.get("iso_code") or "").upper().strip()
        country = names.get("zh-CN") or names.get("en") or COUNTRY_NAME_ZH.get(iso) or iso or "Unknown"
        city_obj = rec.get("city") or {}
        city_names = city_obj.get("names") if isinstance(city_obj, dict) else {}
        city = "-"
        if isinstance(city_names, dict):
            city = city_names.get("zh-CN") or city_names.get("en") or "-"
        return (str(country), str(city))

    # 3. Baota custom schema: country.country / country.province / country.city
    bt_country = str(country_obj.get("country") or country_obj.get("en_short_code") or "").strip()
    if bt_country:
        bt_city = str(country_obj.get("city") or country_obj.get("province") or "").strip() or "-"
        return (bt_country, bt_city)

    return ("Unknown", "-")


class GeoLookup:
    def __init__(
        self,
        db_path: str | None,
        fallback_db: str | None = None,
        ipinfo_lite_db: str | None = None,
    ) -> None:
        self._reader = None
        self._ipinfo_reader = None
        self._cache: dict[str, tuple[str, str]] = {}
        fb = fallback_db if fallback_db is not None else FALLBACK_GEOIP_DB
        resolved_path = db_path
        if (not resolved_path or not os.path.isfile(resolved_path)) and fb and os.path.isfile(fb):
            resolved_path = fb
        if resolved_path and maxminddb is not None and os.path.isfile(resolved_path):
            try:
                self._reader = maxminddb.open_database(resolved_path)
            except Exception:
                self._reader = None
        if ipinfo_lite_db and maxminddb is not None and os.path.isfile(ipinfo_lite_db):
            try:
                self._ipinfo_reader = maxminddb.open_database(ipinfo_lite_db)
            except Exception:
                self._ipinfo_reader = None

    def lookup(self, ip: str) -> tuple[str, str]:
        """Return (country_name, city_name), preferring daily IPinfo Lite country with City DB detail."""
        if ip in self._cache:
            return self._cache[ip]
        country = "Unknown"
        city = "-"
        if self._reader is not None:
            try:
                rec = self._reader.get(ip)
                country, city = extract_geo_from_record(rec)
            except Exception:
                pass
        if self._ipinfo_reader is not None:
            try:
                irec = self._ipinfo_reader.get(ip)
                icountry, icity = extract_geo_from_record(irec)
                if icountry and icountry != "Unknown":
                    country = icountry
                if city == "-" and icity and icity != "-":
                    city = icity
            except Exception:
                pass
        res = (country, city)
        self._cache[ip] = res
        return res

    def close(self) -> None:
        for r in (self._reader, self._ipinfo_reader):
            if r is not None:
                try:
                    r.close()
                except Exception:
                    pass
        self._reader = None
        self._ipinfo_reader = None


_DATEEXT_SUFFIX_RE = re.compile(r"^-(\d{8})(\.gz)?$")
_NUMEXT_SUFFIX_RE = re.compile(r"^\.(\d+)(\.gz)?$")


def _archive_sort_key(path: str, base_name: str) -> tuple[int, int, int]:
    """
    Return a homogeneous 3-int tuple sorting archives oldest -> newest:
      - -YYYYMMDD(.gz): (0, int(YYYYMMDD), 0 if .gz else 1)
      - .N(.gz)       : (1, -int(N), 0 if .gz else 1)
      - fallback      : (2, int(mtime), 0)
    """
    name = os.path.basename(path)
    suffix = name[len(base_name) :] if name.startswith(base_name) else name
    m_date = _DATEEXT_SUFFIX_RE.fullmatch(suffix)
    if m_date:
        return (0, int(m_date.group(1)), 0 if m_date.group(2) else 1)
    m_num = _NUMEXT_SUFFIX_RE.fullmatch(suffix)
    if m_num:
        return (1, -int(m_num.group(1)), 0 if m_num.group(2) else 1)
    try:
        mtime = int(os.path.getmtime(path))
    except OSError:
        mtime = 0
    return (2, mtime, 0)


def discover_log_files(primary_log: str) -> list[str]:
    """Return rotated archives ordered oldest -> newest, with primary_log always last."""
    parent = os.path.dirname(primary_log) or "."
    base = os.path.basename(primary_log)
    archived: list[str] = []
    for candidate in glob.glob(os.path.join(parent, f"{base}*")):
        if candidate == primary_log:
            continue
        if candidate.endswith(".error.log") or ".error.log" in candidate:
            continue
        if os.path.isfile(candidate):
            archived.append(candidate)

    archived.sort(key=lambda p: _archive_sort_key(p, base))
    if os.path.isfile(primary_log):
        archived.append(primary_log)
    return archived


_LOCALE_PATH_PREFIX_RE = re.compile(r"^/[a-z]{2}(?:-[a-z]{2})?(?=/)")


def strip_locale_prefix(clean_path: str) -> str:
    """Strip an optional leading 2-letter locale segment (e.g. /ru/product/ -> /product/)."""
    p = (clean_path or "/").lower()
    stripped = _LOCALE_PATH_PREFIX_RE.sub("", p, count=1)
    return stripped or "/"


def is_high_intent_path(
    clean_path: str,
    keywords: tuple[str, ...] | list[str] | None = None,
) -> bool:
    p = (clean_path or "/").lower()
    p_noloc = strip_locale_prefix(p)
    kws = keywords if keywords else HIGH_INTENT_PATH_KEYWORDS
    return any((kw in p) or (kw in p_noloc) for kw in kws)


def is_product_content_path(
    clean_path: str,
    prefixes: tuple[str, ...] | list[str] | None = None,
) -> bool:
    p = (clean_path or "/").lower()
    p_noloc = strip_locale_prefix(p)
    prefs = prefixes if prefixes else PRODUCT_CONTENT_PREFIXES
    for pref in prefs:
        pl = pref.lower()
        if (p.startswith(pl) and len(p) > len(pl)) or (p_noloc.startswith(pl) and len(p_noloc) > len(pl)):
            return True
    return False


def get_mmdb_version_label(path: str | None) -> str:
    """Return human-readable YYYY-MM-DD build/mtime label for an offline MMDB file."""
    if not path or not os.path.isfile(path):
        return "未安装"
    if maxminddb is not None:
        try:
            with maxminddb.open_database(path) as reader:
                epoch = getattr(reader.metadata(), "build_epoch", 0)
                if epoch:
                    return dt.datetime.fromtimestamp(int(epoch), tz=BJT).strftime("%Y-%m-%d")
        except Exception:
            pass
    try:
        return dt.datetime.fromtimestamp(os.path.getmtime(path), tz=BJT).strftime("%Y-%m-%d")
    except OSError:
        return "未知"


def tail_log_since(
    path: str,
    since_bjt: dt.datetime,
    max_bytes: int = 32 * 1024 * 1024,
    chunk_size: int = 256 * 1024,
) -> tuple[list[str], bool, int]:
    """
    Read an Nginx access log backwards in chunks from EOF until reaching entries
    older than `since_bjt` (or hitting `max_bytes`).

    Returns `(lines_in_chronological_order, truncated, bytes_read)` so callers
    never silently drop earlier traffic of the requested time window.
    """
    if not os.path.isfile(path):
        return ([], False, 0)

    file_size = os.path.getsize(path)
    if file_size == 0:
        return ([], False, 0)

    chunks: list[bytes] = []
    pos = file_size
    bytes_read = 0
    reached_before_since = False
    truncated = False

    with open(path, "rb") as fh:
        while pos > 0 and bytes_read < max_bytes:
            read_len = min(chunk_size, pos, max_bytes - bytes_read)
            pos -= read_len
            fh.seek(pos)
            data = fh.read(read_len)
            if not data:
                break
            chunks.append(data)
            bytes_read += len(data)

            # Inspect the first complete line inside this chunk to see if we've passed `since_bjt`
            probe_start = 0 if pos == 0 else (data.find(b"\n") + 1)
            if probe_start > 0 or pos == 0:
                nl = data.find(b"\n", probe_start)
                sample_bytes = data[probe_start : nl if nl != -1 else len(data)]
                sample_line = sample_bytes.decode("utf-8", errors="replace")
                m = LOG_LINE_RE.match(sample_line)
                if m:
                    ts = parse_nginx_timestamp(m.group("ts"))
                    if ts is not None and ts < since_bjt:
                        reached_before_since = True
                        break

    if pos > 0 and not reached_before_since:
        truncated = True

    chunks.reverse()
    raw = b"".join(chunks)
    chunks.clear()
    if pos > 0:
        # Drop partial leading line when we started mid-file
        first_nl = raw.find(b"\n")
        if first_nl != -1:
            raw = raw[first_nl + 1 :]
        else:
            raw = b""

    lines = raw.decode("utf-8", errors="replace").splitlines()
    del raw
    return (lines, truncated, bytes_read)


def tail_log_files_since(
    primary_log: str,
    since_bjt: dt.datetime,
    max_bytes: int = 32 * 1024 * 1024,
    chunk_size: int = 256 * 1024,
    line_prefix: bytes | None = None,
) -> tuple[list[str], bool, int]:
    """
    Reverse-tail `primary_log` and its rotated archives (.log-YYYYMMDD, .1, .gz)
    newest-first until crossing `since_bjt` or exhausting `max_bytes`.
    Supports raw-byte `line_prefix` pre-filtering prior to UTF-8 decoding.
    Returns `(lines_in_chronological_order, truncated, total_bytes_read)`.
    """
    candidates = discover_log_files(primary_log)
    if not candidates:
        return ([], False, 0)

    rev_candidates = list(reversed(candidates))
    remaining_bytes = max(0, int(max_bytes))
    total_bytes_read = 0
    reached_before_since = False
    truncated = False
    per_file_lines: list[list[str]] = []

    def _has_non_empty_remaining(start_idx: int) -> bool:
        for rem_path in rev_candidates[start_idx:]:
            try:
                if os.path.isfile(rem_path) and os.path.getsize(rem_path) > 0:
                    return True
            except OSError:
                continue
        return False

    for idx, path in enumerate(rev_candidates):
        if remaining_bytes <= 0:
            if not reached_before_since and _has_non_empty_remaining(idx):
                truncated = True
            break

        try:
            if not os.path.isfile(path):
                continue
            file_size = os.path.getsize(path)
        except OSError:
            continue
        if file_size == 0:
            continue

        if not path.endswith(".gz"):
            chunks: list[bytes] = []
            pos = file_size
            try:
                with open(path, "rb") as fh:
                    while pos > 0 and remaining_bytes > 0:
                        read_len = min(chunk_size, pos, remaining_bytes)
                        pos -= read_len
                        fh.seek(pos)
                        data = fh.read(read_len)
                        if not data:
                            break
                        chunks.append(data)
                        nbytes = len(data)
                        total_bytes_read += nbytes
                        remaining_bytes -= nbytes

                        probe_start = 0 if pos == 0 else (data.find(b"\n") + 1)
                        if probe_start > 0 or pos == 0:
                            nl = data.find(b"\n", probe_start)
                            sample_bytes = data[probe_start : nl if nl != -1 else len(data)]
                            sample_line = sample_bytes.decode("utf-8", errors="replace")
                            m = LOG_LINE_RE.match(sample_line)
                            if m:
                                ts = parse_nginx_timestamp(m.group("ts"))
                                if ts is not None and ts < since_bjt:
                                    reached_before_since = True
                                    break
            except OSError as exc:
                print(f"[WARN] Failed reading log {path}: {exc}", file=sys.stderr)
                chunks.clear()
                continue

            chunks.reverse()
            raw = b"".join(chunks)
            chunks.clear()
            if pos > 0:
                first_nl = raw.find(b"\n")
                if first_nl != -1:
                    raw = raw[first_nl + 1 :]
                else:
                    raw = b""

            if line_prefix is not None:
                file_lines = [
                    ln.decode("utf-8", errors="replace")
                    for ln in raw.splitlines()
                    if ln.startswith(line_prefix)
                ]
            else:
                file_lines = raw.decode("utf-8", errors="replace").splitlines()
            del raw
            per_file_lines.append(file_lines)

            if reached_before_since:
                break
            if pos > 0 and remaining_bytes <= 0:
                truncated = True
                break
        else:
            file_lines = []
            first_valid_ts: dt.datetime | None = None
            exhausted_mid_file = False
            try:
                with gzip.open(path, "rb") as gz_fh:
                    for raw_ln in gz_fh:
                        if remaining_bytes <= 0:
                            exhausted_mid_file = True
                            break
                        ln_len = len(raw_ln)
                        if ln_len > remaining_bytes:
                            total_bytes_read += remaining_bytes
                            remaining_bytes = 0
                            exhausted_mid_file = True
                            break
                        total_bytes_read += ln_len
                        remaining_bytes -= ln_len

                        if first_valid_ts is not None and line_prefix is not None and not raw_ln.startswith(line_prefix):
                            continue

                        line_str = raw_ln.decode("utf-8", errors="replace").rstrip("\r\n")
                        m = LOG_LINE_RE.match(line_str)
                        ts = parse_nginx_timestamp(m.group("ts")) if m else None
                        if first_valid_ts is None and ts is not None:
                            first_valid_ts = ts
                            if line_prefix is not None and not raw_ln.startswith(line_prefix):
                                continue

                        if ts is not None and ts < since_bjt:
                            continue
                        if line_prefix is not None and not raw_ln.startswith(line_prefix):
                            continue
                        file_lines.append(line_str)
            except (OSError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
                print(f"[WARN] Skipping partial/corrupt gzip archive {path}: {exc}", file=sys.stderr)

            per_file_lines.append(file_lines)
            if exhausted_mid_file:
                truncated = True
                break
            if first_valid_ts is not None and first_valid_ts < since_bjt:
                reached_before_since = True
                break

    per_file_lines.reverse()
    all_lines: list[str] = []
    for fl in per_file_lines:
        all_lines.extend(fl)
    per_file_lines.clear()
    return (all_lines, truncated, total_bytes_read)


def iter_log_lines(log_files: Iterable[str]) -> Iterable[str]:
    for path in log_files:
        try:
            if path.endswith(".gz"):
                with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                    yield from fh
            else:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    yield from fh
        except (FileNotFoundError, OSError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
            print(f"[WARN] Skipping unreadable/rotating log {path}: {exc}", file=sys.stderr)


def create_empty_stats() -> dict[str, Any]:
    return {
        "total_lines": 0,
        "human_pv": 0,
        "human_ips": set(),
        "human_404": Counter(),
        "time_buckets_pv": Counter(),
        "time_buckets_ips": defaultdict(set),
        "devices_pv": Counter(),
        "devices_ips": defaultdict(set),
        "os_ips": defaultdict(set),
        "lang_ips": defaultdict(set),
        "ip_lang": {},
        "channels_hits": Counter(),
        "sources_hits": Counter(),
        "external_domains": Counter(),
        "pages_pv": Counter(),
        "pages_ips": defaultdict(set),
        "product_pages_pv": Counter(),
        "solution_pages_pv": Counter(),
        "conversion_pages_pv": Counter(),
        "ip_pv": Counter(),
        "ip_pages": defaultdict(Counter),
        "ip_sources": defaultdict(Counter),
        "ip_device_os": {},
        "spec_sheet_downloads": 0,
        "spec_sheet_items": Counter(),
        "conversion_api_submits": 0,
        "official_crawlers": defaultdict(lambda: Counter()),
        "official_crawler_alert_samples": defaultdict(list),
        "spoofed_crawler_hits": 0,
        "spoofed_crawler_ips": set(),
        "_pending_crawler_events": [],
        "_crawler_ip_families": defaultdict(set),
        "other_bots_hits": 0,
        "scanner_hits": 0,
        "scanner_wp_login": 0,
        "scanner_ips": Counter(),
        "scanner_paths": Counter(),
        "internal_skipped": 0,
        "cleaned_human_lines": [],
    }


def finalize_official_crawlers(bucket_stats: dict[str, Any]) -> None:
    """
    Resolve deferred official crawler events after the single log pass.
    Any IP that triggered scanner probes or rotated across >=2 distinct crawler
    vendor families within the same period is treated as a spoofed-UA scanner
    and isolated into security noise instead of polluting official crawler stats.
    """
    spoofed_ips: set[str] = set(bucket_stats["spoofed_crawler_ips"])
    spoofed_ips.update(bucket_stats["scanner_ips"].keys())
    for ip, families in bucket_stats["_crawler_ip_families"].items():
        if len(families) >= 2:
            spoofed_ips.add(ip)

    for ip, crawler, status, full_path in bucket_stats["_pending_crawler_events"]:
        if ip in spoofed_ips:
            bucket_stats["spoofed_crawler_hits"] += 1
            bucket_stats["spoofed_crawler_ips"].add(ip)
            bucket_stats["scanner_hits"] += 1
            bucket_stats["scanner_ips"][ip] += 1
            continue

        c = bucket_stats["official_crawlers"][crawler]
        c["total"] += 1
        if status == 200:
            c["200"] += 1
        elif status in (301, 302):
            c["301"] += 1
        elif status == 403:
            c["403"] += 1
        elif status == 404:
            c["404"] += 1
        elif status == 410:
            c["410"] += 1
        elif status == 429:
            c["429"] += 1
        elif 500 <= status <= 599:
            c["5xx"] += 1
        else:
            c["other"] += 1

        if status in (403, 429) or 500 <= status <= 599:
            samples = bucket_stats["official_crawler_alert_samples"][crawler]
            sample = (status, full_path, ip)
            if len(samples) < 3 and sample not in samples:
                samples.append(sample)

    bucket_stats["_pending_crawler_events"].clear()
    bucket_stats["_crawler_ip_families"].clear()


def analyze_logs(
    log_files: list[str],
    window: PeriodWindow,
    internal_ips: set[str],
    collect_cleaned_lines: bool = True,
    site_hosts: set[str] | None = None,
    product_prefixes: tuple[str, ...] | list[str] | None = None,
    conversion_keywords: tuple[str, ...] | list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Single-pass read-only aggregation for target window and previous comparison window."""
    cur = create_empty_stats()
    prev = create_empty_stats()

    for raw_line in iter_log_lines(log_files):
        entry = parse_log_line(raw_line)
        if entry is None:
            continue

        if window.start_bjt <= entry.ts_bjt < window.end_bjt:
            bucket_stats = cur
            is_current = True
        elif window.prev_start_bjt <= entry.ts_bjt < window.prev_end_bjt:
            bucket_stats = prev
            is_current = False
        else:
            continue

        bucket_stats["total_lines"] += 1

        if entry.ip in internal_ips:
            bucket_stats["internal_skipped"] += 1
            continue

        ua_lower = entry.ua.lower()

        # 1. Security probes & scanners (MUST run before official crawler UA matching
        # so exploit scanners spoofing GPTBot/Googlebot/ClaudeBot UAs are caught here)
        if is_scanner_request(entry, ua_lower):
            bucket_stats["scanner_hits"] += 1
            if entry.clean_path.lower().startswith("/wp-login.php"):
                bucket_stats["scanner_wp_login"] += 1
            bucket_stats["scanner_ips"][entry.ip] += 1
            bucket_stats["scanner_paths"][entry.clean_path] += 1
            if match_official_crawler(ua_lower) is not None:
                bucket_stats["spoofed_crawler_hits"] += 1
                bucket_stats["spoofed_crawler_ips"].add(entry.ip)
            continue

        # 2. Official search & generative AI crawlers (deferred until end of pass
        # so cross-vendor UA-rotating or scanner-tainted IPs can be isolated cleanly)
        crawler = match_official_crawler(ua_lower)
        if crawler is not None:
            bucket_stats["_pending_crawler_events"].append(
                (entry.ip, crawler, entry.status, entry.full_path)
            )
            fam = OFFICIAL_CRAWLER_FAMILIES.get(crawler, crawler)
            bucket_stats["_crawler_ip_families"][entry.ip].add(fam)
            continue

        # 3. Generic bots / scrapers / empty UA
        if is_generic_bot(entry.ua, ua_lower):
            bucket_stats["other_bots_hits"] += 1
            continue

        # 4. Generic business conversion endpoints (non-bot, non-internal)
        spec_match = SPEC_SHEET_RE.match(entry.clean_path)
        if spec_match and entry.method == "GET" and entry.status == 200:
            bucket_stats["spec_sheet_downloads"] += 1
            bucket_stats["spec_sheet_items"][spec_match.group(1)] += 1
            continue

        if (
            entry.method == "POST"
            and entry.status in (200, 201)
            and any(k in entry.clean_path.lower() for k in ("/inquiries", "/inquiry", "/quote", "/contact", "/lead"))
        ):
            bucket_stats["conversion_api_submits"] += 1
            continue

        # 5. Skip CMS admin / REST / system / static assets
        path_lc = entry.clean_path.lower()
        if any(path_lc.startswith(pref) for pref in ADMIN_SYSTEM_PREFIXES):
            continue
        if is_static_or_non_page(entry.clean_path):
            continue

        # 6. Human 404 tracking
        if entry.method == "GET" and entry.status == 404:
            bucket_stats["human_404"][entry.clean_path] += 1
            continue

        # 7. Real human pageview (GET 200/304)
        if entry.method != "GET" or entry.status not in (200, 304):
            continue

        bucket_stats["human_pv"] += 1
        bucket_stats["human_ips"].add(entry.ip)

        if is_current and collect_cleaned_lines:
            bucket_stats["cleaned_human_lines"].append(entry.raw)

        # Time bucket: hour for 24h/daily, date for weekly/monthly
        if window.period == "24h":
            tkey = entry.ts_bjt.strftime("%m-%d %H:00")
        elif window.period == "daily":
            tkey = entry.ts_bjt.strftime("%H:00")
        else:
            tkey = entry.ts_bjt.strftime("%Y-%m-%d")
        bucket_stats["time_buckets_pv"][tkey] += 1
        bucket_stats["time_buckets_ips"][tkey].add(entry.ip)

        device, os_name = classify_device_and_os(entry.ua)
        bucket_stats["devices_pv"][device] += 1
        bucket_stats["devices_ips"][device].add(entry.ip)
        bucket_stats["os_ips"][os_name].add(entry.ip)
        bucket_stats["ip_device_os"].setdefault(entry.ip, (device, os_name))

        if entry.accept_lang:
            lang_info = parse_accept_language(entry.accept_lang)
            if lang_info["captured"]:
                lang_key = lang_info["label"] if lang_info["present"] else "缺失语言头 (-)"
                bucket_stats["lang_ips"][lang_key].add(entry.ip)
                if entry.ip not in bucket_stats["ip_lang"] or (
                    bucket_stats["ip_lang"][entry.ip] == "-" and lang_info["present"]
                ):
                    bucket_stats["ip_lang"][entry.ip] = lang_info["primary"]

        ref_info = classify_referer(entry.referer, site_hosts=site_hosts)
        if ref_info is not None:
            channel, source_label, host = ref_info
            bucket_stats["channels_hits"][channel] += 1
            bucket_stats["sources_hits"][f"{channel} · {source_label}"] += 1
            if host != "-":
                bucket_stats["external_domains"][host] += 1
                bucket_stats["ip_sources"][entry.ip][source_label] += 1

        bucket_stats["pages_pv"][entry.clean_path] += 1
        bucket_stats["pages_ips"][entry.clean_path].add(entry.ip)
        bucket_stats["ip_pv"][entry.ip] += 1
        bucket_stats["ip_pages"][entry.ip][entry.clean_path] += 1

        if is_high_intent_path(entry.clean_path, keywords=conversion_keywords):
            bucket_stats["conversion_pages_pv"][entry.clean_path] += 1
        elif is_product_content_path(entry.clean_path, prefixes=product_prefixes):
            bucket_stats["product_pages_pv"][entry.clean_path] += 1
        elif entry.clean_path.startswith(("/blog/", "/docs/", "/guides/", "/news/")) and len(entry.clean_path) > 7:
            bucket_stats["solution_pages_pv"][entry.clean_path] += 1

    finalize_official_crawlers(cur)
    finalize_official_crawlers(prev)
    return cur, prev


def query_wp_inquiries_count(
    window: PeriodWindow,
    wp_bin: str = DEFAULT_WP_BIN,
    wp_path: str = DEFAULT_WP_PATH,
    post_type: str = "inquiry",
) -> int | None:
    """Optional read-only WP-CLI count of inquiry posts created during the period."""
    if not wp_path or not os.path.isfile(wp_bin) or not os.path.isdir(wp_path):
        return None
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", post_type):
        return None
    start_utc = window.start_bjt.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    end_utc = window.end_bjt.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    php_code = (
        "global $wpdb;"
        "$c = (int) $wpdb->get_var($wpdb->prepare("
        "\"SELECT COUNT(*) FROM {$wpdb->posts} "
        "WHERE post_type = %s AND post_status NOT IN ('trash','auto-draft') "
        "AND post_date_gmt >= %s AND post_date_gmt < %s\", "
        f"'{post_type}', '{start_utc}', '{end_utc}'));"
        "echo $c;"
    )
    cmd = [
        "php",
        "-d",
        "error_reporting=24575",
        wp_bin,
        "--allow-root",
        f"--path={wp_path}",
        "eval",
        php_code,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
        if proc.returncode == 0:
            val = proc.stdout.strip().splitlines()[-1].strip() if proc.stdout.strip() else ""
            if val.isdigit():
                return int(val)
    except Exception:
        return None
    return None


def build_goaccess_env(locale: str = "zh_CN.UTF-8") -> dict[str, str]:
    """Return subprocess environment forcing GoAccess Chinese localization."""
    env = os.environ.copy()
    env["LANG"] = locale
    env["LC_ALL"] = locale
    env["LANGUAGE"] = "zh_CN:zh" if locale.startswith("zh") else locale
    return env


def generate_goaccess_html(
    cleaned_lines: list[str],
    output_html: str,
    title: str,
    geoip_db: str | None,
    locale: str = "zh_CN.UTF-8",
    asn_db: str | None = DEFAULT_ASN_DB,
) -> bool:
    """Generate a standalone interactive GoAccess v1.12 HTML report (Chinese UI + City & ASN)."""
    if not cleaned_lines:
        return False
    goaccess_bin = shutil_which("goaccess")
    if not goaccess_bin:
        return False

    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".log", delete=False) as tf:
        temp_log = tf.name
        for line in cleaned_lines:
            tf.write(normalize_log_line_to_bjt(line) + "\n")

    base_no_ext, ext = os.path.splitext(output_html)
    tmp_html = f"{base_no_ext}.tmp.{os.getpid()}{ext or '.html'}"
    try:
        cmd = [
            goaccess_bin,
            temp_log,
            "--log-format=COMBINED",
            "--date-format=%d/%b/%Y",
            "--time-format=%H:%M:%S",
            "--ignore-crawlers",
            "--real-os",
            f"--html-report-title={title}",
            "-o",
            tmp_html,
        ]
        if geoip_db and os.path.isfile(geoip_db):
            cmd.append(f"--geoip-database={geoip_db}")
        if asn_db and os.path.isfile(asn_db):
            cmd.append(f"--geoip-database={asn_db}")

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            env=build_goaccess_env(locale),
        )
        if proc.returncode == 0 and os.path.isfile(tmp_html) and os.path.getsize(tmp_html) > 1000:
            os.replace(tmp_html, output_html)
            return True
        return False
    finally:
        for p in (temp_log, tmp_html):
            try:
                if os.path.exists(p):
                    os.unlink(p)
            except OSError:
                pass


def shutil_which(cmd: str) -> str | None:
    import shutil

    return shutil.which(cmd)


def format_delta(current: int, previous: int) -> str:
    if previous == 0:
        return "新增" if current > 0 else "持平 (0%)"
    diff = current - previous
    pct = (diff / previous) * 100.0
    sign = "+" if diff > 0 else ""
    return f"{sign}{diff} ({sign}{pct:.1f}%)"


def build_time_series_rows(window: PeriodWindow, cur: dict[str, Any]) -> list[tuple[str, int, int]]:
    rows: list[tuple[str, int, int]] = []
    if window.period == "24h":
        cursor = window.start_bjt.replace(minute=0, second=0, microsecond=0)
        while cursor < window.end_bjt:
            key = cursor.strftime("%m-%d %H:00")
            rows.append((key, cur["time_buckets_pv"].get(key, 0), len(cur["time_buckets_ips"].get(key, set()))))
            cursor += dt.timedelta(hours=1)
    elif window.period == "daily":
        for h in range(24):
            key = f"{h:02d}:00"
            rows.append((key, cur["time_buckets_pv"].get(key, 0), len(cur["time_buckets_ips"].get(key, set()))))
    else:
        cursor = window.start_bjt.date()
        end_date = window.end_bjt.date()
        while cursor < end_date:
            key = cursor.strftime("%Y-%m-%d")
            rows.append((key, cur["time_buckets_pv"].get(key, 0), len(cur["time_buckets_ips"].get(key, set()))))
            cursor += dt.timedelta(days=1)
    return rows


def render_email_html(
    window: PeriodWindow,
    cur: dict[str, Any],
    prev: dict[str, Any],
    geo: GeoLookup,
    wp_inquiries: int | None,
    has_goaccess_attachment: bool,
    is_test: bool = False,
    site_name: str = DEFAULT_SITE_NAME,
) -> tuple[str, str]:
    """Build (subject, html_body) for the traffic report email."""
    uv_cur = len(cur["human_ips"])
    uv_prev = len(prev["human_ips"])
    pv_cur = cur["human_pv"]
    pv_prev = prev["human_pv"]

    # Device split by Unique IP
    dev_total = sum(len(s) for s in cur["devices_ips"].values()) or 1
    mobile_uv = len(cur["devices_ips"].get("Mobile", set()))
    tablet_uv = len(cur["devices_ips"].get("Tablet", set()))
    desktop_uv = len(cur["devices_ips"].get("Desktop", set()))
    other_dev_uv = len(cur["devices_ips"].get("Other", set()))
    mobile_pct = (mobile_uv / dev_total) * 100.0 if uv_cur > 0 else 0.0
    desktop_pct = (desktop_uv / dev_total) * 100.0 if uv_cur > 0 else 0.0

    # Country aggregation by Unique IP & PV
    country_ips: dict[str, set[str]] = defaultdict(set)
    country_pv: Counter = Counter()
    for ip, pv in cur["ip_pv"].items():
        country, _city = geo.lookup(ip)
        country_ips[country].add(ip)
        country_pv[country] += pv
    top_countries = sorted(
        [(c, len(ips), country_pv[c]) for c, ips in country_ips.items()],
        key=lambda x: (-x[1], -x[2], x[0]),
    )[:15]

    # Top 20 Real Visitor IPs
    top_ips = cur["ip_pv"].most_common(20)

    # Check crawler health alerts
    crawler_alerts: list[str] = []
    crawler_alert_samples: list[str] = []
    crawler_rows_html: list[str] = []
    for name, _needle in OFFICIAL_CRAWLERS:
        c = cur["official_crawlers"].get(name)
        if not c or c["total"] == 0:
            continue
        c403 = c["403"]
        c429 = c["429"]
        c5xx = c["5xx"]
        if c403 > 0 or c429 > 0 or c5xx > 0:
            crawler_alerts.append(f"{name} (403:{c403}, 429:{c429}, 5xx:{c5xx})")
            for st_code, sample_path, sample_ip in cur.get("official_crawler_alert_samples", {}).get(name, []):
                if len(crawler_alert_samples) < 3:
                    crawler_alert_samples.append(f"{name} [{st_code}] {sample_path} ({sample_ip})")
        alert_style = ' style="color:#C8102E;font-weight:700;"' if (c403 or c429 or c5xx) else ""
        crawler_rows_html.append(
            f"<tr>"
            f"<td>{html.escape(name)}</td>"
            f"<td class='num'>{c['total']}</td>"
            f"<td class='num'>{c['200']}</td>"
            f"<td class='num'>{c['301']}</td>"
            f"<td class='num'>{c['404']}</td>"
            f"<td class='num'{alert_style}>{c403}/{c429}/{c5xx}</td>"
            f"</tr>"
        )

    prefix = "[TEST] " if is_test else ""
    subject = (
        f"{prefix}[{site_name}] 网站访问{window.label_zh} {window.slug} "
        f"| 访客 {uv_cur} IP · {pv_cur} PV"
    )

    alert_banner = ""
    if crawler_alerts:
        sample_html = ""
        if crawler_alert_samples:
            sample_html = (
                "<div style='margin-top:6px;font-size:12px;color:#991B1B;font-family:monospace;word-break:break-all;'>"
                "示例：" + html.escape(" | ".join(crawler_alert_samples)) + "</div>"
            )
        alert_banner = (
            "<div style='background:#FEF2F2;border:1px solid #FCA5A5;border-left:4px solid #C8102E;"
            "padding:12px 14px;border-radius:6px;margin:0 0 18px;color:#7F1D1D;font-size:13px;'>"
            "<strong>⚠️ 爬虫状态码异常告警：</strong>"
            + html.escape("；".join(crawler_alerts))
            + "（请核查 Cloudflare WAF 或服务器限流规则）"
            + sample_html
            + "</div>"
        )

    # Trend rows
    ts_rows = build_time_series_rows(window, cur)
    if window.period == "24h":
        active_hours = [r for r in ts_rows if r[1] > 0]
        trend_title = "过去 24 小时逐时分布（北京时间 UTC+8，仅列活跃时段）"
        trend_data = active_hours if active_hours else [("过去 24 小时无人类页面访问", 0, 0)]
    elif window.period == "daily":
        # Show only non-zero hours or compact 24h table if active
        active_hours = [r for r in ts_rows if r[1] > 0]
        trend_title = f"昨日全天 24 小时访问分布（{window.slug} UTC+8，仅列活跃时段）"
        trend_data = active_hours if active_hours else [("全天无人类页面访问", 0, 0)]
    else:
        trend_title = f"逐日访问趋势（{window.range_display}）"
        trend_data = ts_rows

    max_trend_pv = max((r[1] for r in trend_data), default=1) or 1
    trend_html_rows = []
    for label, pv, uv in trend_data:
        bar_w = int((pv / max_trend_pv) * 100) if pv > 0 else 0
        trend_html_rows.append(
            f"<tr>"
            f"<td style='white-space:nowrap;'>{html.escape(label)}</td>"
            f"<td class='num'>{uv}</td>"
            f"<td class='num'>{pv}</td>"
            f"<td style='width:38%;'><div style='background:#EEF2F6;border-radius:3px;height:10px;overflow:hidden;'>"
            f"<div style='background:#C8102E;height:10px;width:{bar_w}%;'></div></div></td>"
            f"</tr>"
        )

    # Channel & Sources
    total_entry_hits = sum(cur["channels_hits"].values()) or 1
    channel_rows = []
    for ch in ("Organic Search", "AI Search & Assistants", "Social & Messaging", "External Referral", "Direct"):
        cnt = cur["channels_hits"].get(ch, 0)
        pct = (cnt / total_entry_hits) * 100.0 if cur["channels_hits"] else 0.0
        zh_map = {
            "Organic Search": "自然搜索 (Organic Search)",
            "AI Search & Assistants": "AI 助手引荐 (AI Search)",
            "Social & Messaging": "社媒与通讯 (Social)",
            "External Referral": "外部链接引荐 (Referral)",
            "Direct": "直接访问 / 无 Referer (Direct)",
        }
        channel_rows.append(
            f"<tr><td>{zh_map[ch]}</td><td class='num'>{cnt}</td><td class='num'>{pct:.1f}%</td></tr>"
        )

    source_detail_rows = [
        f"<tr><td>{html.escape(src)}</td><td class='num'>{cnt}</td></tr>"
        for src, cnt in cur["sources_hits"].most_common(15)
    ] or ["<tr><td colspan='2' class='muted'>本周期暂无记录</td></tr>"]

    # Device & OS
    os_rows = [
        f"<tr><td>{html.escape(os_name)}</td><td class='num'>{len(ips)}</td>"
        f"<td class='num'>{(len(ips) / dev_total) * 100.0:.1f}%</td></tr>"
        for os_name, ips in sorted(cur["os_ips"].items(), key=lambda kv: -len(kv[1]))
    ] or ["<tr><td colspan='3' class='muted'>本周期暂无记录</td></tr>"]

    # Optional Browser Language table (only shown when extended Nginx logs are present)
    lang_section_html = ""
    lang_ips_map = cur.get("lang_ips") or {}
    if lang_ips_map:
        lang_total = sum(len(s) for s in lang_ips_map.values()) or 1
        lang_rows = [
            f"<tr><td>{html.escape(lbl)}</td><td class='num'>{len(ips)}</td>"
            f"<td class='num'>{(len(ips) / lang_total) * 100.0:.1f}%</td></tr>"
            for lbl, ips in sorted(lang_ips_map.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:10]
        ]
        lang_section_html = (
            "<table class='data' style='margin-top:10px;'>"
            "<thead><tr><th>访客浏览器主语言（Top 10）</th><th class='num'>独立 IP</th><th class='num'>占比</th></tr></thead>"
            f"<tbody>{''.join(lang_rows)}</tbody></table>"
        )

    # Country rows
    country_rows = [
        f"<tr><td>{html.escape(c)}</td><td class='num'>{uv}</td><td class='num'>{pv}</td></tr>"
        for c, uv, pv in top_countries
    ] or ["<tr><td colspan='3' class='muted'>本周期暂无记录</td></tr>"]

    # Top IP rows
    ip_rows = []
    ip_lang_map = cur.get("ip_lang") or {}
    for ip, pv in top_ips:
        country, city = geo.lookup(ip)
        loc = f"{country}" if city == "-" else f"{country} / {city}"
        dev, os_name = cur["ip_device_os"].get(ip, ("-", "-"))
        lang_tag = ip_lang_map.get(ip, "")
        dev_os_txt = f"{dev} / {os_name}" + (f" ({lang_tag})" if lang_tag else "")
        top_src = cur["ip_sources"][ip].most_common(1)[0][0] if cur["ip_sources"].get(ip) else "Direct"
        top_pgs = ", ".join(p for p, _ in cur["ip_pages"][ip].most_common(2))
        ip_rows.append(
            f"<tr>"
            f"<td style='font-family:monospace;white-space:nowrap;'>{html.escape(ip)}</td>"
            f"<td>{html.escape(loc)}</td>"
            f"<td class='num'>{pv}</td>"
            f"<td>{html.escape(dev_os_txt)}</td>"
            f"<td>{html.escape(top_src)}</td>"
            f"<td style='word-break:break-all;font-size:12px;'>{html.escape(top_pgs)}</td>"
            f"</tr>"
        )
    if not ip_rows:
        ip_rows = ["<tr><td colspan='6' class='muted'>本周期暂无真实人类访客记录</td></tr>"]

    # Top Pages
    page_rows = [
        f"<tr><td style='word-break:break-all;'>{html.escape(p)}</td>"
        f"<td class='num'>{len(cur['pages_ips'][p])}</td>"
        f"<td class='num'>{pv}</td></tr>"
        for p, pv in cur["pages_pv"].most_common(15)
    ] or ["<tr><td colspan='3' class='muted'>本周期暂无记录</td></tr>"]

    # Business Highlights (Product / Content / Conversion Pages)
    biz_items = []
    for p, pv in cur["product_pages_pv"].most_common(8):
        biz_items.append(f"<tr><td>产品/详情页</td><td>{html.escape(p)}</td><td class='num'>{pv}</td></tr>")
    for p, pv in cur["conversion_pages_pv"].most_common(6):
        biz_items.append(f"<tr><td>高意向转化页</td><td>{html.escape(p)}</td><td class='num'>{pv}</td></tr>")
    for p, pv in cur["solution_pages_pv"].most_common(4):
        biz_items.append(f"<tr><td>内容/文档页</td><td>{html.escape(p)}</td><td class='num'>{pv}</td></tr>")
    if not biz_items:
        biz_items = ["<tr><td colspan='3' class='muted'>本周期暂无重点业务页访问</td></tr>"]

    # Scanner top IPs
    scanner_top = ", ".join(f"{ip} ({cnt})" for ip, cnt in cur["scanner_ips"].most_common(5)) or "无"
    human_404_text = (
        ", ".join(f"{p} ({cnt})" for p, cnt in cur["human_404"].most_common(5))
        if cur["human_404"]
        else "无"
    )
    conv_submits = cur.get("conversion_api_submits", 0)
    conv_pages_total = sum(cur["conversion_pages_pv"].values())
    rfq_display = (
        f"{wp_inquiries} 单（数据库实查） / 接口提交 {conv_submits} 次"
        if wp_inquiries is not None
        else f"高意向页 {conv_pages_total} PV / 提交 {conv_submits} 次"
    )
    attachment_note = (
        "📎 本邮件已附带 GoAccess 交互式 HTML 完整报表文件，下载后使用浏览器双击即可离线查看全部图表。"
        if has_goaccess_attachment
        else "ℹ️ 本周期有效真实人类页面访问为 0（或未生成附件），因此未附带 GoAccess HTML 文件。"
    )

    body_html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<style>
  body {{ margin:0; padding:18px; background:#F4F6F8; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif; color:#101418; line-height:1.5; }}
  .wrap {{ max-width:860px; margin:0 auto; background:#FFFFFF; border:1px solid #E2E8F0; border-radius:10px; overflow:hidden; }}
  .hdr {{ background:#101418; color:#FFFFFF; padding:22px 26px; border-bottom:4px solid #C8102E; }}
  .hdr h1 {{ margin:0 0 6px; font-size:20px; font-weight:700; letter-spacing:0.2px; }}
  .hdr p {{ margin:0; font-size:13px; color:#CBD5E1; }}
  .body {{ padding:22px 26px; }}
  .kpi-grid {{ width:100%; border-collapse:separate; border-spacing:10px 0; margin:0 -10px 18px; }}
  .kpi {{ background:#F8FAFC; border:1px solid #E2E8F0; border-radius:8px; padding:14px; width:25%; vertical-align:top; }}
  .kpi-label {{ font-size:12px; color:#64748B; margin-bottom:4px; }}
  .kpi-val {{ font-size:24px; font-weight:700; color:#101418; }}
  .kpi-sub {{ font-size:12px; color:#475569; margin-top:4px; }}
  h2 {{ font-size:15px; color:#101418; margin:22px 0 10px; padding-bottom:6px; border-bottom:1px solid #E2E8F0; }}
  table.data {{ width:100%; border-collapse:collapse; font-size:13px; margin-bottom:10px; }}
  table.data th {{ background:#F8FAFC; color:#475569; text-align:left; font-weight:600; padding:8px 10px; border-bottom:1px solid #CBD5E1; }}
  table.data td {{ padding:7px 10px; border-bottom:1px solid #EEF2F6; vertical-align:top; }}
  table.data th.num, table.data td.num {{ text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap; }}
  .muted {{ color:#94A3B8; text-align:center; padding:12px; }}
  .box {{ background:#F8FAFC; border:1px solid #E2E8F0; border-radius:8px; padding:12px 14px; font-size:13px; margin-top:10px; }}
  .ftr {{ background:#F8FAFC; padding:14px 26px; font-size:12px; color:#64748B; border-top:1px solid #E2E8F0; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <h1>{html.escape(site_name)} 网站访问{html.escape(window.label_zh)}（{html.escape(window.slug)}）</h1>
    <p>统计周期：{html.escape(window.range_display)} &nbsp;|&nbsp; 数据源：源站 Nginx 只读日志（已去重本机与爬虫噪音）</p>
  </div>
  <div class="body">
    {alert_banner}

    <table class="kpi-grid">
      <tr>
        <td class="kpi">
          <div class="kpi-label">真实独立访客 (UV / IP)</div>
          <div class="kpi-val">{uv_cur}</div>
          <div class="kpi-sub">较上期：{html.escape(format_delta(uv_cur, uv_prev))}</div>
        </td>
        <td class="kpi">
          <div class="kpi-label">真实页面浏览量 (PV)</div>
          <div class="kpi-val">{pv_cur}</div>
          <div class="kpi-sub">较上期：{html.escape(format_delta(pv_cur, pv_prev))}</div>
        </td>
        <td class="kpi">
          <div class="kpi-label">手机端 vs 电脑端</div>
          <div class="kpi-val">{mobile_pct:.0f}% / {desktop_pct:.0f}%</div>
          <div class="kpi-sub">手机 {mobile_uv} · 平板 {tablet_uv} · 桌面 {desktop_uv}</div>
        </td>
        <td class="kpi">
          <div class="kpi-label">业务转化信号</div>
          <div class="kpi-val">{conv_pages_total} PV</div>
          <div class="kpi-sub">{html.escape(rfq_display)}<br>文档/资料下载：{cur['spec_sheet_downloads']} 次</div>
        </td>
      </tr>
    </table>

    <div class="box">{html.escape(attachment_note)}</div>

    <h2>1. {html.escape(trend_title)}</h2>
    <table class="data">
      <thead><tr><th>时间</th><th class="num">独立 IP</th><th class="num">页面 PV</th><th>趋势</th></tr></thead>
      <tbody>{"".join(trend_html_rows)}</tbody>
    </table>

    <h2>2. 访客来源渠道（已剔除站内互跳）</h2>
    <table class="data">
      <thead><tr><th>来源渠道</th><th class="num">进入次数</th><th class="num">占比</th></tr></thead>
      <tbody>{"".join(channel_rows)}</tbody>
    </table>
    <table class="data">
      <thead><tr><th>细分子来源（Top 15）</th><th class="num">进入次数</th></tr></thead>
      <tbody>{"".join(source_detail_rows)}</tbody>
    </table>

    <h2>3. 访客设备、操作系统与浏览器语言（按独立 IP）</h2>
    <table class="data">
      <thead><tr><th>操作系统</th><th class="num">独立 IP</th><th class="num">占比</th></tr></thead>
      <tbody>{"".join(os_rows)}</tbody>
    </table>
    <p style="font-size:12px;color:#64748B;margin:4px 0 0;">设备大类：Mobile {mobile_uv} IP · Desktop {desktop_uv} IP · Tablet {tablet_uv} IP · Other {other_dev_uv} IP</p>
    {lang_section_html}

    <h2>4. 访客国家/地区分布（Top 15）</h2>
    <table class="data">
      <thead><tr><th>国家 / 地区</th><th class="num">独立 IP</th><th class="num">页面 PV</th></tr></thead>
      <tbody>{"".join(country_rows)}</tbody>
    </table>

    <h2>5. 高频真实访客 IP 明细（Top 20）</h2>
    <table class="data">
      <thead><tr><th>访客 IP</th><th>国家 / 城市</th><th class="num">PV</th><th>设备 / 系统</th><th>主要来源</th><th>代表访问页</th></tr></thead>
      <tbody>{"".join(ip_rows)}</tbody>
    </table>

    <h2>6. 热门访问页面（Top 15）与重点业务页</h2>
    <table class="data">
      <thead><tr><th>页面路径</th><th class="num">独立 IP</th><th class="num">PV</th></tr></thead>
      <tbody>{"".join(page_rows)}</tbody>
    </table>
    <table class="data">
      <thead><tr><th>栏目</th><th>重点业务路径</th><th class="num">PV</th></tr></thead>
      <tbody>{"".join(biz_items)}</tbody>
    </table>

    <h2>7. 搜索与 AI 爬虫健康度 &amp; 安全噪音摘要</h2>
    <table class="data">
      <thead><tr><th>官方爬虫</th><th class="num">总抓取</th><th class="num">200</th><th class="num">301/302</th><th class="num">404</th><th class="num">403/429/5xx</th></tr></thead>
      <tbody>{"".join(crawler_rows_html) if crawler_rows_html else "<tr><td colspan='6' class='muted'>本周期无官方爬虫抓取记录</td></tr>"}</tbody>
    </table>
    <div class="box">
      <strong>数据清洗与安全概况：</strong>
      本期日志总行数 <strong>{cur['total_lines']}</strong>；
      已自动剔除恶意扫描 <strong>{cur['scanner_hits']}</strong> 次（含 <code>/wp-login.php</code> 探测 {cur['scanner_wp_login']} 次；伪造官方爬虫 UA 扫描 <strong>{cur.get('spoofed_crawler_hits', 0)}</strong> 次 / {len(cur.get('spoofed_crawler_ips', set()))} IP）、
      其他非官方爬虫 <strong>{cur['other_bots_hits']}</strong> 次、本机回环请求 <strong>{cur['internal_skipped']}</strong> 次。<br>
      <strong>高频扫描 IP Top 5：</strong><code>{html.escape(scanner_top)}</code><br>
      <strong>人类访客 404 路径 Top 5：</strong><code>{html.escape(human_404_text)}</code>
    </div>
  </div>
  <div class="ftr">
    Nginx Traffic Pulse 只读日志统计引擎（前台 0 B JS） · 生成时间：{dt.datetime.now(BJT).strftime("%Y-%m-%d %H:%M:%S UTC+8")}
  </div>
</div>
</body>
</html>
"""
    return subject, body_html


def load_smtp_config(path: str) -> dict[str, str]:
    """Parse KEY=VALUE or KEY: VALUE pairs from root-only SMTP credential file."""
    cfg: dict[str, str] = {}
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                k, v = line.split("=", 1)
            elif ":" in line:
                k, v = line.split(":", 1)
            else:
                continue
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            cfg[k] = v
    return cfg


def send_report_email(
    smtp_cfg: dict[str, str],
    recipient: str,
    subject: str,
    body_html: str,
    attachment_path: str | None = None,
    retries: int = 3,
    retry_delays: tuple[float, ...] = (5.0, 15.0),
) -> None:
    host = smtp_cfg.get("SMTP_HOST", "smtp.example.com")
    port = int(smtp_cfg.get("SMTP_PORT_STARTTLS", "587"))
    user = smtp_cfg["SMTP_USER"]
    password = smtp_cfg["SMTP_PASS"]
    from_email = smtp_cfg.get("FROM_EMAIL", user)
    from_name = smtp_cfg.get("FROM_NAME", "Traffic Pulse")

    msg = email.message.EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"{from_name} <{from_email}>"
    msg["To"] = recipient
    msg.set_content("请使用支持 HTML 的邮件客户端查看网站访问统计报告。")
    msg.add_alternative(body_html, subtype="html")

    if attachment_path and os.path.isfile(attachment_path):
        with open(attachment_path, "rb") as fh:
            data = fh.read()
        msg.add_attachment(
            data,
            maintype="text",
            subtype="html",
            filename=os.path.basename(attachment_path),
        )

    attempts = max(1, int(retries))
    last_err: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            context = ssl.create_default_context()
            with smtplib.SMTP(host, port, timeout=30) as server:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()
                server.login(user, password)
                server.send_message(msg)
            return
        except (OSError, smtplib.SMTPException) as exc:
            last_err = exc
            print(
                f"[WARN] SMTP send attempt {attempt}/{attempts} failed ({host}:{port}): {exc}",
                file=sys.stderr,
                flush=True,
            )
            if attempt < attempts:
                delay = retry_delays[min(attempt - 1, len(retry_delays) - 1)] if retry_delays else 0.0
                if delay > 0:
                    time.sleep(delay)

    assert last_err is not None
    raise last_err


def cleanup_old_reports(report_dir: str, retention_days: int) -> int:
    if not os.path.isdir(report_dir) or retention_days <= 0:
        return 0
    cutoff = dt.datetime.now(dt.timezone.utc).timestamp() - (retention_days * 86400)
    removed = 0
    for entry in os.scandir(report_dir):
        if not entry.is_file():
            continue
        if not entry.name.startswith("ntp-traffic-"):
            continue
        if entry.stat().st_mtime < cutoff:
            try:
                os.unlink(entry.path)
                removed += 1
            except OSError:
                pass
    return removed


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Nginx Traffic Pulse read-only traffic report & mailer.")
    p.add_argument("--config", help="Path to config.json (defaults to NTP_CONFIG or ./config.json).")
    p.add_argument("--period", choices=("daily", "24h", "weekly", "monthly"), required=True)
    p.add_argument("--ref-date", help="Reference date (YYYY-MM-DD in UTC+8) representing 'today'.")
    p.add_argument("--as-of", help="Reference timestamp (ISO datetime in UTC+8 or with offset) for --period 24h.")
    p.add_argument("--site-name", help="Display name of the site override.")
    p.add_argument("--log", help="Primary Nginx access log path override.")
    p.add_argument("--geoip-db", help="Offline DB-IP/GeoLite2 City MMDB path override.")
    p.add_argument("--asn-db", help="Offline DB-IP ASN MMDB path override.")
    p.add_argument("--smtp-file", help="Root-only SMTP credentials file override.")
    p.add_argument("--to", help="Recipient email address override.")
    p.add_argument("--report-dir", help="Directory to archive generated reports override.")
    p.add_argument("--retention-days", type=int)
    p.add_argument("--exclude-ip", action="append", default=[], help="Extra internal IP to exclude.")
    p.add_argument("--no-wp", action="store_true", help="Skip optional read-only WP-CLI inquiry count.")
    p.add_argument("--no-email", action="store_true", help="Generate reports without sending email.")
    p.add_argument("--test", action="store_true", help="Prefix email subject with [TEST].")
    p.add_argument("--json-summary", action="store_true", help="Print JSON summary to stdout.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = config_loader.load_config(args.config)
    configure_timezone(cfg.get("timezone_offset_hours", 8))
    paths = cfg["paths"]

    site_name = args.site_name or cfg.get("site_name", DEFAULT_SITE_NAME)
    primary_domain = str(cfg.get("primary_domain") or "").lower().strip()
    site_hosts = set(cfg.get("site_hosts") or SITE_HOSTS)
    log_path = args.log or paths["primary_log"]
    geoip_db = args.geoip_db if args.geoip_db is not None else paths["geoip_city_db"]
    asn_db = args.asn_db if args.asn_db is not None else paths["geoip_asn_db"]
    ipinfo_lite_db = paths.get("geoip_ipinfo_lite_db", DEFAULT_IPINFO_LITE_DB)
    fallback_geoip_db = paths.get("geoip_fallback_db", FALLBACK_GEOIP_DB)
    smtp_file = args.smtp_file or paths["smtp_file"]
    recipient = args.to or cfg["email"]["recipient"]
    report_dir = args.report_dir or paths["report_dir"]
    retention_days = args.retention_days if args.retention_days is not None else int(cfg["email"]["retention_days"])

    product_prefixes: tuple[str, ...] | None = None
    conversion_keywords: tuple[str, ...] | None = None
    for s in cfg.get("sites") or []:
        if str(s.get("domain", "")).lower().strip() == primary_domain:
            if s.get("product_prefixes"):
                product_prefixes = tuple(s["product_prefixes"])
            if s.get("conversion_keywords"):
                conversion_keywords = tuple(s["conversion_keywords"])
            break

    now_bjt = None
    if args.as_of:
        parsed_as_of = dt.datetime.fromisoformat(args.as_of)
        now_bjt = parsed_as_of.replace(tzinfo=BJT) if parsed_as_of.tzinfo is None else parsed_as_of.astimezone(BJT)
    ref_date = dt.date.fromisoformat(args.ref_date) if args.ref_date else None
    window = compute_period_window(args.period, ref_date, now_bjt=now_bjt)

    log_files = discover_log_files(log_path)
    if not log_files:
        print(f"Error: no log files found for {log_path}", file=sys.stderr)
        return 1

    internal_ips = set(cfg.get("internal_ips") or DEFAULT_INTERNAL_IPS) | set(args.exclude_ip)
    cur, prev = analyze_logs(
        log_files,
        window,
        internal_ips,
        collect_cleaned_lines=True,
        site_hosts=site_hosts,
        product_prefixes=product_prefixes,
        conversion_keywords=conversion_keywords,
    )

    os.makedirs(report_dir, exist_ok=True)
    goaccess_html_path = os.path.join(report_dir, f"ntp-traffic-{window.period}-{window.slug}.html")
    email_html_path = os.path.join(report_dir, f"ntp-traffic-{window.period}-{window.slug}-email.html")

    ga_title = f"{site_name} Traffic Report ({window.period.title()} {window.slug})"
    has_ga = generate_goaccess_html(
        cur["cleaned_human_lines"],
        goaccess_html_path,
        ga_title,
        geoip_db,
        asn_db=asn_db,
    )

    wp_cfg = cfg.get("optional_wp") or {}
    wp_inquiries = None
    if not args.no_wp and wp_cfg.get("enabled") and wp_cfg.get("wp_path"):
        wp_inquiries = query_wp_inquiries_count(
            window,
            wp_bin=wp_cfg.get("wp_bin", DEFAULT_WP_BIN),
            wp_path=wp_cfg.get("wp_path", ""),
            post_type=wp_cfg.get("inquiry_post_type", "inquiry"),
        )

    geo = GeoLookup(geoip_db, fallback_db=fallback_geoip_db, ipinfo_lite_db=ipinfo_lite_db)
    try:
        subject, body_html = render_email_html(
            window=window,
            cur=cur,
            prev=prev,
            geo=geo,
            wp_inquiries=wp_inquiries,
            has_goaccess_attachment=has_ga,
            is_test=args.test,
            site_name=site_name,
        )
    finally:
        geo.close()

    with open(email_html_path, "w", encoding="utf-8") as fh:
        fh.write(body_html)

    email_sent = False
    if not args.no_email:
        smtp_cfg = load_smtp_config(smtp_file)
        send_report_email(
            smtp_cfg=smtp_cfg,
            recipient=recipient,
            subject=subject,
            body_html=body_html,
            attachment_path=goaccess_html_path if has_ga else None,
        )
        email_sent = True

    removed = cleanup_old_reports(report_dir, retention_days)

    summary = {
        "site_name": site_name,
        "period": window.period,
        "slug": window.slug,
        "range": window.range_display,
        "log_files": log_files,
        "total_lines": cur["total_lines"],
        "human_uv": len(cur["human_ips"]),
        "human_pv": cur["human_pv"],
        "prev_human_uv": len(prev["human_ips"]),
        "prev_human_pv": prev["human_pv"],
        "mobile_uv": len(cur["devices_ips"].get("Mobile", set())),
        "desktop_uv": len(cur["devices_ips"].get("Desktop", set())),
        "spec_sheet_downloads": cur["spec_sheet_downloads"],
        "conversion_pages_pv": sum(cur["conversion_pages_pv"].values()),
        "conversion_api_submits": cur.get("conversion_api_submits", 0),
        "wp_inquiries": wp_inquiries,
        "scanner_hits": cur["scanner_hits"],
        "spoofed_crawler_hits": cur.get("spoofed_crawler_hits", 0),
        "spoofed_crawler_ips": len(cur.get("spoofed_crawler_ips", set())),
        "crawler_alerts": [
            f"{name} (403:{cur['official_crawlers'][name]['403']}, "
            f"429:{cur['official_crawlers'][name]['429']}, "
            f"5xx:{cur['official_crawlers'][name]['5xx']})"
            for name, _needle in OFFICIAL_CRAWLERS
            if cur["official_crawlers"].get(name)
            and (
                cur["official_crawlers"][name]["403"] > 0
                or cur["official_crawlers"][name]["429"] > 0
                or cur["official_crawlers"][name]["5xx"] > 0
            )
        ],
        "other_bots_hits": cur["other_bots_hits"],
        "goaccess_html": goaccess_html_path if has_ga else None,
        "email_html": email_html_path,
        "email_sent": email_sent,
        "recipient": recipient if email_sent else None,
        "subject": subject,
        "cleaned_old_files": removed,
    }

    if args.json_summary:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(
            f"[OK] {subject} | UV={summary['human_uv']} PV={summary['human_pv']} "
            f"GA={'YES' if has_ga else 'NO'} MAIL={'SENT' if email_sent else 'SKIPPED'}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
