#!/usr/bin/env python3
"""
Multi-Site Chinese GoAccess Analytics Portal Builder (Nginx Traffic Pulse)
==========================================================================
Strictly read-only against <log_dir>/<domain>.log. Never touches any monitored
site files, databases, caches, or Nginx configs.

Builds a password-protected static portal at <portal_output_dir>:
  - /index.html                   : Chinese multi-site overview, health & AI/GEO dashboard
  - /robots.txt                   : Disallow all crawlers
  - /sites/<domain>/24h.html      : Chinese GoAccess report (Last 24 hours UTC+8)
  - /sites/<domain>/today.html    : Static meta-refresh redirect -> ./24h.html
  - /sites/<domain>/7d.html       : Chinese GoAccess report (Last 7 days UTC+8)
  - /sites/<domain>/30d.html      : Chinese GoAccess report (Last 30 days UTC+8)
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import pathlib
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from typing import Any

try:
    import fcntl
except ImportError:  # Windows local unit tests
    fcntl = None  # type: ignore

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import config_loader
    import traffic_report as rep
else:
    from . import config_loader
    from . import traffic_report as rep


DEFAULT_OUTPUT_DIR = "/var/www/analytics.example.com"
DEFAULT_LOG_DIR = "/var/log/nginx"
DEFAULT_LOCK_FILE = "/tmp/ntp-multisite-dashboard.lock"
DEFAULT_TRENDS_DB = "/var/lib/nginx-traffic-pulse/daily_trends.db"

DEFAULT_SITES: list[dict[str, Any]] = [
    {
        "domain": "example.com",
        "label": "主站官网",
        "category": "官网",
        "lead_alerts": True,
        "product_prefixes": ("/product/", "/products/", "/solutions/", "/cases/"),
        "conversion_keywords": ("/contact", "/quote", "/inquiry", "/rfq", "/whatsapp", "/price"),
    },
    {
        "domain": "shop.example.com",
        "label": "在线商城",
        "category": "电商",
        "lead_alerts": True,
        "product_prefixes": ("/product/", "/catalog/", "/item/", "/shop/"),
        "conversion_keywords": ("/checkout", "/cart", "/quote", "/contact", "/inquiry"),
    },
    {
        "domain": "blog.example.com",
        "label": "技术博客",
        "category": "内容",
        "lead_alerts": False,
        "product_prefixes": ("/posts/", "/articles/", "/guides/"),
        "conversion_keywords": ("/contact", "/about"),
    },
]

DEFAULT_LEAD_ALERT_SITES: tuple[str, ...] = tuple(
    s["domain"] for s in DEFAULT_SITES if s.get("lead_alerts")
)


def get_site_rules(
    domain: str,
    sites: list[dict[str, Any]] | None = None,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return (product_prefixes, conversion_keywords) for a site, falling back to global defaults."""
    dom_lc = (domain or "").lower().strip()
    for s in (sites if sites is not None else DEFAULT_SITES):
        if str(s.get("domain", "")).lower().strip() == dom_lc:
            pp = s.get("product_prefixes")
            ck = s.get("conversion_keywords")
            return (
                tuple(pp) if pp else rep.PRODUCT_CONTENT_PREFIXES,
                tuple(ck) if ck else rep.HIGH_INTENT_PATH_KEYWORDS,
            )
    return (rep.PRODUCT_CONTENT_PREFIXES, rep.HIGH_INTENT_PATH_KEYWORDS)


def init_trends_db(db_path: str) -> None:
    """Create daily_site_stats SQLite archive using DELETE journal mode for safe cross-user RO reads."""
    if not db_path:
        return
    os.makedirs(os.path.dirname(db_path) or "/tmp", exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10)
    try:
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS daily_site_stats (
                stat_date TEXT NOT NULL,
                domain TEXT NOT NULL,
                human_uv INTEGER NOT NULL DEFAULT 0,
                human_pv INTEGER NOT NULL DEFAULT 0,
                high_intent_ips INTEGER NOT NULL DEFAULT 0,
                official_bots INTEGER NOT NULL DEFAULT 0,
                ai_crawlers INTEGER NOT NULL DEFAULT 0,
                ai_referrals INTEGER NOT NULL DEFAULT 0,
                scanners INTEGER NOT NULL DEFAULT 0,
                real_5xx INTEGER NOT NULL DEFAULT 0,
                top_countries_json TEXT NOT NULL DEFAULT '[]',
                top_langs_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (stat_date, domain)
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_daily_stats_domain_date ON daily_site_stats(domain, stat_date)")
        conn.commit()
    finally:
        conn.close()
    try:
        os.chmod(db_path, 0o644)
    except OSError:
        pass


def upsert_daily_site_stats(db_path: str, records: list[dict[str, Any]]) -> int:
    """Idempotently persist daily per-site summary rows into the long-term trends SQLite archive."""
    if not db_path or not records:
        return 0
    init_trends_db(db_path)
    now_str = dt.datetime.now(rep.BJT).strftime("%Y-%m-%d %H:%M:%S UTC+8")
    conn = sqlite3.connect(db_path, timeout=10)
    try:
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute("PRAGMA synchronous=NORMAL")
        rows = [
            (
                str(r["stat_date"]),
                str(r["domain"]),
                int(r.get("human_uv", 0)),
                int(r.get("human_pv", 0)),
                int(r.get("high_intent_ips", 0)),
                int(r.get("official_bots", 0)),
                int(r.get("ai_crawlers", 0)),
                int(r.get("ai_referrals", 0)),
                int(r.get("scanners", 0)),
                int(r.get("real_5xx", 0)),
                json.dumps(r.get("top_countries") or [], ensure_ascii=False),
                json.dumps(r.get("top_langs") or [], ensure_ascii=False),
                now_str,
            )
            for r in records
        ]
        conn.executemany(
            """
            INSERT INTO daily_site_stats (
                stat_date, domain, human_uv, human_pv, high_intent_ips,
                official_bots, ai_crawlers, ai_referrals, scanners, real_5xx,
                top_countries_json, top_langs_json, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(stat_date, domain) DO UPDATE SET
                human_uv=excluded.human_uv,
                human_pv=excluded.human_pv,
                high_intent_ips=excluded.high_intent_ips,
                official_bots=excluded.official_bots,
                ai_crawlers=excluded.ai_crawlers,
                ai_referrals=excluded.ai_referrals,
                scanners=excluded.scanners,
                real_5xx=excluded.real_5xx,
                top_countries_json=excluded.top_countries_json,
                top_langs_json=excluded.top_langs_json,
                updated_at=excluded.updated_at
            """,
            rows,
        )
        conn.commit()
        return len(rows)
    finally:
        conn.close()


def query_daily_site_stats(
    db_path: str,
    domain: str = "all",
    days: int = 90,
    ref_date_bjt: dt.date | None = None,
) -> list[dict[str, Any]]:
    """Read daily trend rows in strict read-only URI mode (safe for non-root live_monitor)."""
    if not db_path or not os.path.isfile(db_path):
        return []
    days_clamped = max(1, min(int(days or 90), 730))
    end_d = ref_date_bjt or dt.datetime.now(rep.BJT).date()
    start_d = (end_d - dt.timedelta(days=days_clamped - 1)).strftime("%Y-%m-%d")

    uri = pathlib.Path(os.path.abspath(db_path)).as_uri() + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=5)
    except sqlite3.Error:
        return []
    try:
        if domain == "all":
            cur = conn.execute(
                """
                SELECT stat_date,
                       SUM(human_uv), SUM(human_pv), SUM(high_intent_ips),
                       SUM(official_bots), SUM(ai_crawlers), SUM(ai_referrals),
                       SUM(scanners), SUM(real_5xx)
                FROM daily_site_stats
                WHERE stat_date >= ?
                GROUP BY stat_date
                ORDER BY stat_date ASC
                """,
                (start_d,),
            )
            return [
                {
                    "date": r[0],
                    "human_uv": int(r[1] or 0),
                    "human_pv": int(r[2] or 0),
                    "high_intent_ips": int(r[3] or 0),
                    "official_bots": int(r[4] or 0),
                    "ai_crawlers": int(r[5] or 0),
                    "ai_referrals": int(r[6] or 0),
                    "scanners": int(r[7] or 0),
                    "real_5xx": int(r[8] or 0),
                    "top_countries": [],
                    "top_langs": [],
                }
                for r in cur.fetchall()
            ]
        cur = conn.execute(
            """
            SELECT stat_date, human_uv, human_pv, high_intent_ips,
                   official_bots, ai_crawlers, ai_referrals, scanners, real_5xx,
                   top_countries_json, top_langs_json
            FROM daily_site_stats
            WHERE domain = ? AND stat_date >= ?
            ORDER BY stat_date ASC
            """,
            (domain, start_d),
        )
        out: list[dict[str, Any]] = []
        for r in cur.fetchall():
            try:
                tc = json.loads(r[9]) if r[9] else []
            except json.JSONDecodeError:
                tc = []
            try:
                tl = json.loads(r[10]) if r[10] else []
            except json.JSONDecodeError:
                tl = []
            out.append(
                {
                    "date": r[0],
                    "human_uv": int(r[1] or 0),
                    "human_pv": int(r[2] or 0),
                    "high_intent_ips": int(r[3] or 0),
                    "official_bots": int(r[4] or 0),
                    "ai_crawlers": int(r[5] or 0),
                    "ai_referrals": int(r[6] or 0),
                    "scanners": int(r[7] or 0),
                    "real_5xx": int(r[8] or 0),
                    "top_countries": tc,
                    "top_langs": tl,
                }
            )
        return out
    except sqlite3.Error:
        return []
    finally:
        conn.close()

RANGE_DEFS = [
    ("24h", "近 24 小时"),
    ("7d", "近 7 天"),
    ("30d", "近 30 天"),
]


def build_site_hosts(domain: str) -> set[str]:
    d = domain.lower().strip()
    hosts = {d}
    if d.startswith("www."):
        hosts.add(d[4:])
    else:
        hosts.add("www." + d)
    return hosts


def format_size(num_bytes: int) -> str:
    val = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num_bytes} B"


def create_range_bucket() -> dict[str, Any]:
    return {
        "pv": 0,
        "ips": set(),
        "mobile_ips": set(),
        "desktop_ips": set(),
        "tablet_ips": set(),
        "sources": Counter(),
        "ip_pv": Counter(),
        "scanner_hits": 0,
        "scanner_ips": set(),
        "bot_hits": 0,
        "ai_crawler_hits": 0,
        "ai_referral_hits": 0,
        "real_5xx": 0,
        "_pending_crawlers": [],
        "_crawler_ip_families": defaultdict(set),
        "cleaned_lines": [],
    }


def _finalize_bucket_crawlers(bucket: dict[str, Any]) -> None:
    spoofed_ips: set[str] = set(bucket["scanner_ips"])
    for ip, fams in bucket["_crawler_ip_families"].items():
        if len(fams) >= 2:
            spoofed_ips.add(ip)

    for ip, crawler in bucket["_pending_crawlers"]:
        if ip in spoofed_ips:
            bucket["scanner_hits"] += 1
        else:
            bucket["bot_hits"] += 1
            if crawler in rep.OFFICIAL_AI_CRAWLERS:
                bucket["ai_crawler_hits"] += 1

    bucket["_pending_crawlers"].clear()
    bucket["_crawler_ip_families"].clear()


def evaluate_site_health(
    log_mtime_epoch: float | None,
    now_epoch: float,
    h24_real_5xx: int,
    h24_scanners: int,
) -> tuple[str, str]:
    """Return (level, zh_label): 'ok' | 'warn' | 'stale'."""
    if log_mtime_epoch is None or (now_epoch - log_mtime_epoch) > 6 * 3600:
        return ("stale", "🔴 日志超6h停更")
    if h24_real_5xx >= 5:
        return ("warn", f"🟡 24h有{h24_real_5xx}次5xx")
    if h24_scanners >= 3000:
        return ("warn", f"🟡 24h高扫描({h24_scanners})")
    return ("ok", "🟢 运行正常")


def analyze_site_single_pass(
    domain: str,
    log_path: str,
    now_bjt: dt.datetime,
    internal_ips: set[str],
    geo: rep.GeoLookup,
    sites: list[dict[str, Any]] | None = None,
    datacenter_checker: Any = None,
) -> dict[str, Any]:
    """Single-pass read-only scan extracting 24h / 7d / 30d + daily trend archive + 24h health."""
    today_start = dt.datetime(now_bjt.year, now_bjt.month, now_bjt.day, 0, 0, 0, tzinfo=rep.BJT)
    d7_start = today_start - dt.timedelta(days=6)
    d30_start = today_start - dt.timedelta(days=29)
    h24_start = now_bjt - dt.timedelta(hours=24)

    product_prefixes, conversion_keywords = get_site_rules(domain, sites)

    buckets = {
        "24h": create_range_bucket(),
        "7d": create_range_bucket(),
        "30d": create_range_bucket(),
    }
    daily_raw: dict[str, dict[str, Any]] = {}

    def _get_day_rec(day_str: str) -> dict[str, Any]:
        rec = daily_raw.get(day_str)
        if rec is None:
            rec = {
                "ips": set(),
                "pv": 0,
                "ip_conv": set(),
                "ip_products": defaultdict(set),
                "ip_paths": defaultdict(set),
                "ip_search_ai": set(),
                "langs": defaultdict(set),
                "scanners": 0,
                "scanner_ips": set(),
                "real_5xx": 0,
                "ai_referrals": 0,
                "_pending_crawlers": [],
                "_crawler_ip_families": defaultdict(set),
            }
            daily_raw[day_str] = rec
        return rec

    h24_real_5xx = 0
    h24_scanners = 0

    log_files = rep.discover_log_files(log_path)
    total_size = sum(os.path.getsize(f) for f in log_files if os.path.isfile(f))
    h24_cutoff_epoch = h24_start.timestamp()
    h24_approx_bytes = 0
    for f in log_files:
        if not os.path.isfile(f):
            continue
        if f == log_path:
            h24_approx_bytes += os.path.getsize(f)
        elif not f.endswith(".gz"):
            try:
                if os.path.getmtime(f) >= h24_cutoff_epoch:
                    h24_approx_bytes += os.path.getsize(f)
            except OSError:
                pass
    large_log_warning = (total_size >= 100 * 1024 * 1024) or (h24_approx_bytes >= 24 * 1024 * 1024)
    log_mtime = os.path.getmtime(log_path) if os.path.isfile(log_path) else None
    site_hosts = build_site_hosts(domain)

    for raw_line in rep.iter_log_lines(log_files):
        entry = rep.parse_log_line(raw_line)
        if entry is None:
            continue
        if entry.ts_bjt < d30_start or entry.ts_bjt > now_bjt + dt.timedelta(minutes=5):
            continue
        if entry.ip in internal_ips:
            continue

        day_key = entry.ts_bjt.strftime("%Y-%m-%d")
        drec = _get_day_rec(day_key)

        in_24h = entry.ts_bjt >= h24_start
        target_keys = ["30d"]
        if entry.ts_bjt >= d7_start:
            target_keys.append("7d")
        if in_24h:
            target_keys.append("24h")

        ua_lower = entry.ua.lower()

        if rep.is_scanner_request(entry, ua_lower):
            for k in target_keys:
                buckets[k]["scanner_hits"] += 1
                buckets[k]["scanner_ips"].add(entry.ip)
            drec["scanners"] += 1
            drec["scanner_ips"].add(entry.ip)
            if in_24h:
                h24_scanners += 1
            continue

        if 500 <= entry.status <= 599:
            drec["real_5xx"] += 1
            if in_24h:
                h24_real_5xx += 1
                for k in target_keys:
                    buckets[k]["real_5xx"] += 1

        crawler = rep.match_official_crawler(ua_lower)
        if crawler is not None:
            fam = rep.OFFICIAL_CRAWLER_FAMILIES.get(crawler, crawler)
            for k in target_keys:
                buckets[k]["_pending_crawlers"].append((entry.ip, crawler))
                buckets[k]["_crawler_ip_families"][entry.ip].add(fam)
            drec["_pending_crawlers"].append((entry.ip, crawler))
            drec["_crawler_ip_families"][entry.ip].add(fam)
            continue

        if rep.is_generic_bot(entry.ua, ua_lower):
            for k in target_keys:
                buckets[k]["bot_hits"] += 1
            continue

        is_spec_dl = bool(rep.SPEC_SHEET_RE.match(entry.clean_path) and entry.method == "GET" and entry.status == 200)
        if is_spec_dl:
            drec["ip_conv"].add(entry.ip)

        path_lc = entry.clean_path.lower()
        if any(path_lc.startswith(pref) for pref in rep.ADMIN_SYSTEM_PREFIXES):
            continue
        if rep.is_static_or_non_page(entry.clean_path):
            continue
        if entry.method != "GET" or entry.status not in (200, 304):
            continue

        device, _os_name = rep.classify_device_and_os(entry.ua)
        ref_info = rep.classify_referer(entry.referer, site_hosts=site_hosts)

        drec["pv"] += 1
        drec["ips"].add(entry.ip)
        drec["ip_paths"][entry.ip].add(entry.clean_path)
        if rep.is_product_content_path(entry.clean_path, prefixes=product_prefixes):
            drec["ip_products"][entry.ip].add(entry.clean_path)
        if rep.is_high_intent_path(entry.clean_path, keywords=conversion_keywords):
            drec["ip_conv"].add(entry.ip)
        if entry.accept_lang:
            linfo = rep.parse_accept_language(entry.accept_lang)
            if linfo["present"] and linfo["primary"]:
                drec["langs"][linfo["primary"]].add(entry.ip)

        for k in target_keys:
            b = buckets[k]
            b["pv"] += 1
            b["ips"].add(entry.ip)
            b["ip_pv"][entry.ip] += 1
            b["cleaned_lines"].append(entry.raw)
            if device == "Mobile":
                b["mobile_ips"].add(entry.ip)
            elif device == "Tablet":
                b["tablet_ips"].add(entry.ip)
            elif device == "Desktop":
                b["desktop_ips"].add(entry.ip)
            if ref_info is not None:
                ch, src_label, _host = ref_info
                if ch != "Direct":
                    b["sources"][src_label] += 1
                if ch == "AI Search & Assistants":
                    b["ai_referral_hits"] += 1

        if ref_info is not None:
            ch = ref_info[0]
            if ch == "AI Search & Assistants":
                drec["ai_referrals"] += 1
            if ch in ("Organic Search", "AI Search & Assistants"):
                drec["ip_search_ai"].add(entry.ip)

    for b in buckets.values():
        _finalize_bucket_crawlers(b)
    buckets["today"] = buckets["24h"]

    daily_records: list[dict[str, Any]] = []
    for day_str in sorted(daily_raw.keys()):
        drec = daily_raw[day_str]
        spoofed = set(drec["scanner_ips"])
        for ip, fams in drec["_crawler_ip_families"].items():
            if len(fams) >= 2:
                spoofed.add(ip)
        official_bots = 0
        ai_crawlers = 0
        scanners = drec["scanners"]
        for ip, crawler in drec["_pending_crawlers"]:
            if ip in spoofed:
                scanners += 1
            else:
                official_bots += 1
                if crawler in rep.OFFICIAL_AI_CRAWLERS:
                    ai_crawlers += 1

        hi_ips = 0
        day_country_ips: dict[str, set[str]] = defaultdict(set)
        for ip in drec["ips"]:
            country, _city = geo.lookup(ip)
            day_country_ips[country].add(ip)
            if datacenter_checker is not None:
                try:
                    if datacenter_checker(ip):
                        continue
                except Exception:
                    pass
            score = 0
            if ip in drec["ip_conv"]:
                score += 3
            nprod = len(drec["ip_products"].get(ip, set()))
            if nprod >= 2:
                score += 2
            elif nprod == 1:
                score += 1
            if len(drec["ip_paths"].get(ip, set())) >= 3:
                score += 1
            if ip in drec["ip_search_ai"]:
                score += 1
            if score >= 3:
                hi_ips += 1

        day_top_c = sorted(
            [[c, len(ips)] for c, ips in day_country_ips.items()],
            key=lambda x: (-x[1], x[0]),
        )[:5]
        day_top_l = sorted(
            [[lg, len(ips)] for lg, ips in drec["langs"].items()],
            key=lambda x: (-x[1], x[0]),
        )[:5]
        daily_records.append(
            {
                "stat_date": day_str,
                "domain": domain,
                "human_uv": len(drec["ips"]),
                "human_pv": drec["pv"],
                "high_intent_ips": hi_ips,
                "official_bots": official_bots,
                "ai_crawlers": ai_crawlers,
                "ai_referrals": drec["ai_referrals"],
                "scanners": scanners,
                "real_5xx": drec["real_5xx"],
                "top_countries": day_top_c,
                "top_langs": day_top_l,
            }
        )

    health_level, health_label = evaluate_site_health(
        log_mtime, now_bjt.timestamp(), h24_real_5xx, h24_scanners
    )

    # Resolve top countries for 7d (or 30d fallback if 7d empty)
    ref_bucket = buckets["7d"] if buckets["7d"]["ips"] else buckets["30d"]
    country_ips: dict[str, set[str]] = defaultdict(set)
    for ip in ref_bucket["ips"]:
        country, _city = geo.lookup(ip)
        country_ips[country].add(ip)
    top_countries = sorted(
        [(c, len(ips)) for c, ips in country_ips.items()],
        key=lambda x: (-x[1], x[0]),
    )[:3]

    top_sources = ref_bucket["sources"].most_common(3)

    return {
        "domain": domain,
        "log_size_bytes": total_size,
        "log_size_human": format_size(total_size),
        "large_log_warning": large_log_warning,
        "buckets": buckets,
        "daily_records": daily_records,
        "top_countries": top_countries,
        "top_sources": top_sources,
        "health_level": health_level,
        "health_label": health_label,
        "h24_real_5xx": h24_real_5xx,
        "h24_scanners": h24_scanners,
    }


def inject_nav_bar(
    html_path: str,
    domain: str,
    active_range: str,
    all_sites: list[dict[str, str]],
    updated_str: str,
) -> None:
    """Inject a compact top navigation & site/range switcher bar into a GoAccess HTML page."""
    with open(html_path, "r", encoding="utf-8", errors="replace") as fh:
        content = fh.read()

    site_options = "".join(
        f'<option value="../../sites/{html.escape(s["domain"])}/{active_range}.html"'
        f'{" selected" if s["domain"] == domain else ""}>'
        f'{html.escape(s["domain"])}（{html.escape(s["label"])}）</option>'
        for s in all_sites
    )
    range_links = "".join(
        f'<a href="./{rk}.html" class="ntp-rbtn{" active" if rk == active_range else ""}">{rl}</a>'
        for rk, rl in RANGE_DEFS
    )

    nav_snippet = f"""
<style id="ntp-portal-nav-css">
  body {{ padding-top: 48px !important; }}
  nav.hidden-xs, .nav-bars {{ top: 48px !important; }}
  #ntp-portal-nav {{
    position: fixed; top: 0; left: 0; right: 0; height: 48px; z-index: 99999;
    background: #101418; color: #F8FAFC; border-bottom: 2px solid #C8102E;
    display: flex; align-items: center; justify-content: space-between;
    padding: 0 16px; gap: 12px; box-sizing: border-box;
    font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif;
    font-size: 13px;
  }}
  #ntp-portal-nav .ntp-left {{ display: flex; align-items: center; gap: 10px; min-width: 0; }}
  #ntp-portal-nav a.ntp-back {{
    color: #FFFFFF; background: #C8102E; text-decoration: none; font-weight: 600;
    padding: 5px 11px; border-radius: 5px; white-space: nowrap;
  }}
  #ntp-portal-nav a.ntp-back:hover {{ background: #A50D26; }}
  #ntp-portal-nav select {{
    background: #1E293B; color: #F8FAFC; border: 1px solid #334155;
    border-radius: 5px; padding: 4px 8px; font-size: 13px; max-width: 260px;
    height: 30px; line-height: 20px; white-space: nowrap;
  }}
  #ntp-portal-nav .ntp-ranges {{ display: flex; align-items: center; gap: 6px; }}
  #ntp-portal-nav a.ntp-rbtn {{
    color: #CBD5E1; text-decoration: none; padding: 4px 10px; border-radius: 5px;
    border: 1px solid #334155; white-space: nowrap;
  }}
  #ntp-portal-nav a.ntp-rbtn.active, #ntp-portal-nav a.ntp-rbtn:hover {{
    background: #FFFFFF; color: #101418; border-color: #FFFFFF; font-weight: 600;
  }}
  #ntp-portal-nav .ntp-meta {{ color: #94A3B8; font-size: 12px; white-space: nowrap; }}
  @media (max-width: 760px) {{ #ntp-portal-nav .ntp-meta {{ display: none; }} }}
</style>
<div id="ntp-portal-nav">
  <div class="ntp-left">
    <a class="ntp-back" href="../../index.html">← 多站总览</a>
    <select aria-label="切换站点" onchange="if(this.value)location.href=this.value;">{site_options}</select>
  </div>
  <div class="ntp-ranges">
    {range_links}
    <a class="ntp-rbtn" style="border-color:#22C55E;color:#86EFAC;" href="../../live/?site={html.escape(domain)}">⚡ 实时访客 &amp; IP体检</a>
  </div>
  <div class="ntp-meta">更新：{html.escape(updated_str)}</div>
</div>
"""

    matches = list(re.finditer(r"</body>", content, re.IGNORECASE))
    if matches:
        idx = matches[-1].start()
        updated = content[:idx] + nav_snippet + content[idx:]
    else:
        updated = content + nav_snippet

    tmp_path = f"{html_path}.nav.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        fh.write(updated)
    os.replace(tmp_path, html_path)


def write_empty_range_html(
    html_path: str,
    domain: str,
    label: str,
    active_range: str,
    range_zh: str,
    all_sites: list[dict[str, str]],
    updated_str: str,
) -> None:
    """Write a clean Chinese placeholder page when a period has 0 human hits."""
    page = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>{html.escape(domain)} - {html.escape(range_zh)}访问报表</title>
<style>
  body {{ margin:0; background:#F1F5F9; font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif; color:#1E293B; }}
  .card {{ max-width:560px; margin:90px auto; background:#FFF; border:1px solid #E2E8F0; border-radius:12px; padding:32px; text-align:center; box-shadow:0 4px 16px rgba(15,23,42,.06); }}
  h1 {{ font-size:20px; margin:0 0 10px; }}
  p {{ color:#64748B; font-size:14px; line-height:1.6; }}
</style>
</head>
<body>
  <div class="card">
    <h1>{html.escape(domain)}（{html.escape(label)}）</h1>
    <p>「{html.escape(range_zh)}」区间内暂未记录到清洗后的真实人类页面访问（已剔除爬虫与扫描噪音）。</p>
    <p>可通过顶部导航切换至「近 7 天」或「近 30 天」查看完整中文 GoAccess 报表。</p>
  </div>
</body>
</html>
"""
    tmp_path = f"{html_path}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        fh.write(page)
    os.replace(tmp_path, html_path)
    inject_nav_bar(html_path, domain, active_range, all_sites, updated_str)


def render_portal_index(
    site_summaries: list[dict[str, Any]],
    updated_str: str,
    mmdb_info: str = "",
    portal_domain: str = "analytics.example.com",
    portal_title: str = "多站点中文流量统计中心",
) -> str:
    """Render the responsive Chinese multi-site overview page (/index.html)."""
    total_h24_uv = sum(s.get("h24_uv", s.get("today_uv", 0)) for s in site_summaries)
    total_h24_pv = sum(s.get("h24_pv", s.get("today_pv", 0)) for s in site_summaries)
    total_7d_uv = sum(s["d7_uv"] for s in site_summaries)
    total_7d_pv = sum(s["d7_pv"] for s in site_summaries)
    total_30d_uv = sum(s["d30_uv"] for s in site_summaries)
    total_30d_pv = sum(s["d30_pv"] for s in site_summaries)
    healthy_count = sum(1 for s in site_summaries if s.get("health_level", "ok") == "ok")
    total_7d_ai_crawlers = sum(s.get("d7_ai_crawlers", 0) for s in site_summaries)
    total_7d_ai_referrals = sum(s.get("d7_ai_referrals", 0) for s in site_summaries)

    cards_html: list[str] = []
    for s in site_summaries:
        domain = s["domain"]
        countries_str = (
            " · ".join(f"{c} ({n})" for c, n in s["top_countries"])
            if s["top_countries"]
            else "暂无数据"
        )
        sources_str = (
            " · ".join(f"{src} ({n})" for src, n in s["top_sources"])
            if s["top_sources"]
            else "直接访问为主"
        )
        h_level = s.get("health_level", "ok")
        h_label = s.get("health_label", "🟢 运行正常")
        h_cls = "h-ok" if h_level == "ok" else ("h-warn" if h_level == "warn" else "h-stale")
        h24_uv = s.get("h24_uv", s.get("today_uv", 0))
        h24_pv = s.get("h24_pv", s.get("today_pv", 0))
        large_note = (
            f'<div class="site-sub" style="color:#92400E;">大日志站点（总 {html.escape(s["log_size"])}）· /live/ 尾读上限 32 MB</div>'
            if s.get("large_log_warning")
            else ""
        )
        cards_html.append(
            f"""
      <article class="site-card" data-domain="{html.escape(domain.lower())} {html.escape(s['label'].lower())}">
        <div class="site-head">
          <div>
            <div class="site-domain">{html.escape(domain)}</div>
            <div class="site-sub">{html.escape(s['label'])} · 日志 {html.escape(s['log_size'])}</div>
            {large_note}
          </div>
          <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;justify-content:flex-end;">
            <span class="badge {h_cls}">{html.escape(h_label)}</span>
            <span class="badge">{html.escape(s['category'])}</span>
          </div>
        </div>
        <div class="metrics-row">
          <div class="m-box">
            <div class="m-lbl">过去 24 小时访客 / PV</div>
            <div class="m-val">{h24_uv} <span class="m-sep">/</span> {h24_pv}</div>
          </div>
          <div class="m-box">
            <div class="m-lbl">近 7 天访客 / PV</div>
            <div class="m-val">{s['d7_uv']} <span class="m-sep">/</span> {s['d7_pv']}</div>
          </div>
          <div class="m-box">
            <div class="m-lbl">近 30 天访客 / PV</div>
            <div class="m-val">{s['d30_uv']} <span class="m-sep">/</span> {s['d30_pv']}</div>
          </div>
        </div>
        <div class="meta-lines">
          <div><strong>手机占比（7天）：</strong>{s['mobile_pct']:.0f}% &nbsp;|&nbsp; <strong>噪音过滤（7天）：</strong>扫描 {s['d7_scanners']} · 爬虫 {s['d7_bots']}</div>
          <div><strong>AI / GEO（7天）：</strong>AI 官方爬虫 <strong>{s.get('d7_ai_crawlers', 0)}</strong> 次 &nbsp;|&nbsp; AI 助手引荐 <strong>{s.get('d7_ai_referrals', 0)}</strong> PV &nbsp;|&nbsp; 24h 5xx: <strong>{s.get('h24_real_5xx', 0)}</strong></div>
          <div><strong>主要国家/地区：</strong>{html.escape(countries_str)}</div>
          <div><strong>主要外部来源：</strong>{html.escape(sources_str)}</div>
        </div>
        <div class="actions">
          <a class="btn primary" href="sites/{html.escape(domain)}/7d.html">近 7 天中文报表</a>
          <a class="btn" style="border-color:#0F766E;color:#0F766E;" href="live/?site={html.escape(domain)}">⚡ 实时与IP体检</a>
          <a class="btn" href="sites/{html.escape(domain)}/24h.html">24 小时报表</a>
          <a class="btn" href="sites/{html.escape(domain)}/30d.html">近 30 天报表</a>
        </div>
      </article>"""
        )

    mmdb_footer = f" · 离线库版本：{html.escape(mmdb_info)}" if mmdb_info else ""

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow, noarchive">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%23C8102E'/%3E%3Cpath d='M7 22V14h4v8H7zm7 0V10h4v12h-4zm7 0V6h4v16h-4z' fill='%23fff'/%3E%3C/svg%3E">
<title>{html.escape(portal_title)} · {html.escape(portal_domain)}</title>
<style>
  :root {{
    --ink: #101418;
    --muted: #64748B;
    --bg: #F4F6F8;
    --card: #FFFFFF;
    --line: #E2E8F0;
    --accent: #C8102E;
    --accent-dark: #A50D26;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; background: var(--bg); color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", "Segoe UI", sans-serif;
    line-height: 1.5;
  }}
  .topbar {{
    background: var(--ink); color: #FFFFFF; border-bottom: 4px solid var(--accent);
    padding: 20px 24px;
  }}
  .topbar-inner {{
    max-width: 1240px; margin: 0 auto;
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
  }}
  .topbar h1 {{ margin: 0 0 4px; font-size: 22px; font-weight: 700; }}
  .topbar p {{ margin: 0; font-size: 13px; color: #CBD5E1; }}
  .search-box {{
    background: #1E293B; color: #FFF; border: 1px solid #334155; border-radius: 7px;
    padding: 8px 12px; font-size: 13px; width: 240px;
  }}
  .search-box::placeholder {{ color: #94A3B8; }}
  .container {{ max-width: 1240px; margin: 22px auto 40px; padding: 0 20px; }}
  .summary-grid {{
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin-bottom: 22px;
  }}
  .sum-card {{
    background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 16px 18px;
  }}
  .sum-lbl {{ font-size: 12px; color: var(--muted); margin-bottom: 6px; }}
  .sum-val {{ font-size: 24px; font-weight: 700; font-variant-numeric: tabular-nums; }}
  .sum-sub {{ font-size: 12px; color: #475569; margin-top: 4px; }}
  .sites-grid {{
    display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px;
  }}
  .site-card {{
    background: var(--card); border: 1px solid var(--line); border-radius: 10px;
    padding: 18px 20px; display: flex; flex-direction: column; gap: 14px;
    transition: border-color .15s, box-shadow .15s;
  }}
  .site-card:hover {{ border-color: #CBD5E1; box-shadow: 0 6px 20px rgba(16,20,24,.06); }}
  .site-head {{ display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }}
  .site-domain {{ font-size: 17px; font-weight: 700; color: var(--ink); word-break: break-all; }}
  .site-sub {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .badge {{
    font-size: 11px; font-weight: 600; color: #334155; background: #F1F5F9;
    border: 1px solid #E2E8F0; padding: 3px 8px; border-radius: 999px; white-space: nowrap;
  }}
  .badge.h-ok {{ background: #DCFCE7; color: #166534; border-color: #BBF7D0; }}
  .badge.h-warn {{ background: #FEF3C7; color: #92400E; border-color: #FDE68A; }}
  .badge.h-stale {{ background: #FEE2E2; color: #B91C1C; border-color: #FECACA; }}
  .metrics-row {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }}
  .m-box {{ background: #F8FAFC; border: 1px solid #EEF2F6; border-radius: 7px; padding: 10px 12px; }}
  .m-lbl {{ font-size: 11px; color: var(--muted); margin-bottom: 3px; }}
  .m-val {{ font-size: 16px; font-weight: 700; font-variant-numeric: tabular-nums; }}
  .m-sep {{ color: #94A3B8; font-weight: 400; }}
  .meta-lines {{ font-size: 12.5px; color: #475569; display: flex; flex-direction: column; gap: 4px; }}
  .actions {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: auto; padding-top: 4px; }}
  .btn {{
    text-decoration: none; font-size: 13px; font-weight: 600; padding: 7px 13px; border-radius: 6px;
    border: 1px solid #CBD5E1; color: var(--ink); background: #FFFFFF;
  }}
  .btn:hover {{ background: #F8FAFC; }}
  .btn.primary {{ background: var(--accent); border-color: var(--accent); color: #FFFFFF; }}
  .btn.primary:hover {{ background: var(--accent-dark); border-color: var(--accent-dark); }}
  .footer {{ text-align: center; color: var(--muted); font-size: 12px; margin-top: 28px; }}
  @media (max-width: 960px) {{
    .summary-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    .sites-grid {{ grid-template-columns: 1fr; }}
  }}
  @media (max-width: 560px) {{
    .metrics-row {{ grid-template-columns: 1fr; }}
    .search-box {{ width: 100%; }}
  }}
</style>
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div>
        <h1>{html.escape(portal_title)}</h1>
        <p>覆盖 {len(site_summaries)} 个热门站点 · GoAccess 简体中文交互报表 · 纯服务端只读日志（前台 0 B JS）· 最后更新：{html.escape(updated_str)}</p>
      </div>
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
        <a href="live/" style="background:#0F766E;color:#FFF;text-decoration:none;font-weight:600;padding:8px 14px;border-radius:7px;font-size:13px;white-space:nowrap;">⚡ 进入实时访客 &amp; IP 体检</a>
        <input id="site-filter" class="search-box" type="search" placeholder="筛选域名或站点名称..." aria-label="筛选站点">
      </div>
    </div>
  </header>

  <main class="container">
    <section class="summary-grid" aria-label="全站汇总指标">
      <div class="sum-card">
        <div class="sum-lbl">全站健康度 / AI 曝光（7天）</div>
        <div class="sum-val">{healthy_count} / {len(site_summaries)} 正常</div>
        <div class="sum-sub">AI 爬虫 {total_7d_ai_crawlers} 次 · AI 引荐 {total_7d_ai_referrals} PV</div>
      </div>
      <div class="sum-card">
        <div class="sum-lbl">过去 24 小时合计（真实 IP / PV）</div>
        <div class="sum-val">{total_h24_uv} / {total_h24_pv}</div>
        <div class="sum-sub">过去 24 小时滚动窗口（已去爬虫）</div>
      </div>
      <div class="sum-card">
        <div class="sum-lbl">近 7 天合计（真实 IP / PV）</div>
        <div class="sum-val">{total_7d_uv} / {total_7d_pv}</div>
        <div class="sum-sub">跨站汇总访问量</div>
      </div>
      <div class="sum-card">
        <div class="sum-lbl">近 30 天合计（真实 IP / PV）</div>
        <div class="sum-val">{total_30d_uv} / {total_30d_pv}</div>
        <div class="sum-sub">离线 DB-IP 全球城市归属库</div>
      </div>
    </section>

    <section class="sites-grid" id="sites-grid">
      {"".join(cards_html)}
    </section>

    <footer class="footer">
      {html.escape(portal_domain)} 私有统计看板（Nginx Traffic Pulse · 已开启密码保护与防收录） · 数据源：源站 Nginx 访问日志{mmdb_footer}
    </footer>
  </main>

  <script>
    (function() {{
      var input = document.getElementById('site-filter');
      if (!input) return;
      input.addEventListener('input', function() {{
        var q = this.value.trim().toLowerCase();
        var cards = document.querySelectorAll('#sites-grid .site-card');
        for (var i = 0; i < cards.length; i++) {{
          var hay = cards[i].getAttribute('data-domain') || '';
          cards[i].style.display = (!q || hay.indexOf(q) !== -1) ? '' : 'none';
        }}
      }});
    }})();
  </script>
</body>
</html>
"""


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Build Chinese multi-site GoAccess analytics portal.")
    p.add_argument("--config", help="Path to config.json (defaults to NTP_CONFIG or ./config.json).")
    p.add_argument("--output-dir", help="Portal static output directory override.")
    p.add_argument("--log-dir", help="Nginx access log directory override.")
    p.add_argument("--geoip-db", help="Offline DB-IP City MMDB path override.")
    p.add_argument("--asn-db", help="Offline DB-IP ASN MMDB path override.")
    p.add_argument("--trends-db", help="SQLite long-term daily trends DB path override (pass empty string to disable).")
    p.add_argument("--lock-file", default=DEFAULT_LOCK_FILE)
    p.add_argument("--sites", help="Comma-separated domains override.")
    p.add_argument("--json-summary", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = config_loader.load_config(args.config)
    rep.configure_timezone(cfg.get("timezone_offset_hours", 8))
    paths = cfg["paths"]

    output_dir = args.output_dir or paths["portal_output_dir"]
    log_dir = args.log_dir or paths["log_dir"]
    geoip_db = args.geoip_db if args.geoip_db is not None else paths["geoip_city_db"]
    asn_db = args.asn_db if args.asn_db is not None else paths["geoip_asn_db"]
    ipinfo_lite_db = paths.get("geoip_ipinfo_lite_db", rep.DEFAULT_IPINFO_LITE_DB)
    fallback_geoip_db = paths.get("geoip_fallback_db", rep.FALLBACK_GEOIP_DB)
    trends_db = args.trends_db if args.trends_db is not None else paths.get("trends_db", DEFAULT_TRENDS_DB)
    portal_domain = cfg.get("portal_domain", "analytics.example.com")
    portal_title = cfg.get("portal_title", "多站点中文流量统计中心")
    configured_sites = cfg.get("sites") or DEFAULT_SITES

    os.makedirs(os.path.dirname(args.lock_file) or "/tmp", exist_ok=True)
    lock_fh = open(args.lock_file, "w", encoding="utf-8")
    if fcntl is not None:
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Another multi_site_dashboard build is already running; exiting cleanly.")
            lock_fh.close()
            return 0

    try:
        sites_cfg = list(configured_sites)
        if args.sites:
            selected = {s.strip() for s in args.sites.split(",") if s.strip()}
            sites_cfg = [s for s in configured_sites if s["domain"] in selected]
            for d in sorted(selected - {s["domain"] for s in sites_cfg}):
                sites_cfg.append({"domain": d, "label": d, "category": "站点"})

        now_bjt = dt.datetime.now(rep.BJT)
        updated_str = now_bjt.strftime("%Y-%m-%d %H:%M UTC+8")
        internal_ips = set(cfg.get("internal_ips") or rep.DEFAULT_INTERNAL_IPS)

        os.makedirs(output_dir, exist_ok=True)
        robots_path = os.path.join(output_dir, "robots.txt")
        with open(robots_path, "w", encoding="utf-8") as fh:
            fh.write("User-agent: *\nDisallow: /\n")

        geo = rep.GeoLookup(geoip_db, fallback_db=fallback_geoip_db, ipinfo_lite_db=ipinfo_lite_db)
        dc_checker = None
        dc_asn_obj = None
        try:
            if __package__ in (None, ""):
                import live_monitor as _lm
            else:
                from . import live_monitor as _lm
            if (asn_db and os.path.isfile(asn_db)) or (ipinfo_lite_db and os.path.isfile(ipinfo_lite_db)):
                dc_asn_obj = _lm.OfflineGeoAsn(
                    city_db="",
                    asn_db=asn_db,
                    ipinfo_lite_db=ipinfo_lite_db,
                )
                _dc_cache: dict[str, bool] = {}

                def _check_dc(ip_addr: str) -> bool:
                    hit = _dc_cache.get(ip_addr)
                    if hit is None:
                        hit = bool(dc_asn_obj.lookup(ip_addr).get("is_datacenter"))
                        _dc_cache[ip_addr] = hit
                    return hit

                dc_checker = _check_dc
        except Exception:
            dc_checker = None
        summaries: list[dict[str, Any]] = []
        all_daily_records: list[dict[str, Any]] = []

        try:
            for site in sites_cfg:
                domain = site["domain"]
                label = site["label"]
                log_path = os.path.join(log_dir, f"{domain}.log")
                site_dir = os.path.join(output_dir, "sites", domain)
                os.makedirs(site_dir, exist_ok=True)

                if not os.path.isfile(log_path):
                    continue

                res = analyze_site_single_pass(
                    domain,
                    log_path,
                    now_bjt,
                    internal_ips,
                    geo,
                    sites=sites_cfg,
                    datacenter_checker=dc_checker,
                )
                all_daily_records.extend(res.get("daily_records") or [])
                buckets = res["buckets"]

                for rk, rlabel in RANGE_DEFS:
                    out_html = os.path.join(site_dir, f"{rk}.html")
                    lines = buckets[rk]["cleaned_lines"]
                    title = f"{domain}（{label}）· {rlabel}访问统计"
                    ok = rep.generate_goaccess_html(
                        cleaned_lines=lines,
                        output_html=out_html,
                        title=title,
                        geoip_db=geoip_db,
                        locale="zh_CN.UTF-8",
                        asn_db=asn_db,
                    )
                    lines.clear()
                    if ok:
                        inject_nav_bar(out_html, domain, rk, sites_cfg, updated_str)
                    else:
                        write_empty_range_html(out_html, domain, label, rk, rlabel, sites_cfg, updated_str)

                today_redirect_path = os.path.join(site_dir, "today.html")
                redirect_html = (
                    '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
                    '<meta http-equiv="refresh" content="0;url=./24h.html">'
                    '<title>Redirecting to 24h report...</title></head>'
                    '<body><p>正在跳转至 <a href="./24h.html">过去 24 小时报表</a>...</p></body></html>\n'
                )
                tmp_redir = f"{today_redirect_path}.tmp.{os.getpid()}"
                with open(tmp_redir, "w", encoding="utf-8") as fh:
                    fh.write(redirect_html)
                os.replace(tmp_redir, today_redirect_path)

                d7 = buckets["7d"]
                d7_uv = len(d7["ips"])
                mobile_pct = (len(d7["mobile_ips"]) / d7_uv * 100.0) if d7_uv > 0 else 0.0
                h24_uv = len(buckets["24h"]["ips"])
                h24_pv = buckets["24h"]["pv"]

                summaries.append(
                    {
                        "domain": domain,
                        "label": label,
                        "category": site["category"],
                        "log_size": res["log_size_human"],
                        "large_log_warning": res["large_log_warning"],
                        "h24_uv": h24_uv,
                        "h24_pv": h24_pv,
                        "today_uv": h24_uv,
                        "today_pv": h24_pv,
                        "d7_uv": d7_uv,
                        "d7_pv": d7["pv"],
                        "d30_uv": len(buckets["30d"]["ips"]),
                        "d30_pv": buckets["30d"]["pv"],
                        "mobile_pct": mobile_pct,
                        "d7_scanners": d7["scanner_hits"],
                        "d7_bots": d7["bot_hits"],
                        "d7_ai_crawlers": d7["ai_crawler_hits"],
                        "d7_ai_referrals": d7["ai_referral_hits"],
                        "health_level": res["health_level"],
                        "health_label": res["health_label"],
                        "h24_real_5xx": res["h24_real_5xx"],
                        "h24_scanners": res["h24_scanners"],
                        "top_countries": res["top_countries"],
                        "top_sources": res["top_sources"],
                    }
                )
        finally:
            geo.close()
            if dc_asn_obj is not None:
                dc_asn_obj.close()

        trends_rows_saved = 0
        if trends_db and all_daily_records:
            try:
                trends_rows_saved = upsert_daily_site_stats(trends_db, all_daily_records)
            except Exception as exc:
                print(f"[WARN] Failed updating trends DB {trends_db}: {exc}", file=sys.stderr)

        # Sort overview cards by 7-day UV descending
        summaries.sort(key=lambda s: (-s["d7_uv"], -s["d30_uv"], s["domain"]))

        city_ver = rep.get_mmdb_version_label(geoip_db)
        asn_ver = rep.get_mmdb_version_label(asn_db)
        mmdb_parts = [f"City {city_ver}", f"ASN {asn_ver}"]
        if ipinfo_lite_db and os.path.isfile(ipinfo_lite_db):
            mmdb_parts.insert(0, f"IPinfo {rep.get_mmdb_version_label(ipinfo_lite_db)}")
        mmdb_info = " / ".join(mmdb_parts)
        index_html = render_portal_index(
            summaries,
            updated_str,
            mmdb_info=mmdb_info,
            portal_domain=portal_domain,
            portal_title=portal_title,
        )
        index_path = os.path.join(output_dir, "index.html")
        tmp_index = f"{index_path}.tmp.{os.getpid()}"
        with open(tmp_index, "w", encoding="utf-8") as fh:
            fh.write(index_html)
        os.replace(tmp_index, index_path)

        output_meta = {
            "updated": updated_str,
            "sites_built": len(summaries),
            "trends_rows_saved": trends_rows_saved,
            "mmdb_info": mmdb_info,
            "output_dir": output_dir,
            "sites": [
                {
                    "domain": s["domain"],
                    "health": s["health_level"],
                    "h24_real_5xx": s["h24_real_5xx"],
                    "large_log_warning": s.get("large_log_warning", False),
                    "h24_uv": s["h24_uv"],
                    "h24_pv": s["h24_pv"],
                    "today_uv": s["today_uv"],
                    "today_pv": s["today_pv"],
                    "d7_uv": s["d7_uv"],
                    "d7_pv": s["d7_pv"],
                    "d30_uv": s["d30_uv"],
                    "d30_pv": s["d30_pv"],
                    "d7_ai_crawlers": s["d7_ai_crawlers"],
                    "d7_ai_referrals": s["d7_ai_referrals"],
                }
                for s in summaries
            ],
        }
        if args.json_summary:
            print(json.dumps(output_meta, ensure_ascii=False, indent=2))
        else:
            print(f"[OK] Built multi-site Chinese GoAccess portal ({len(summaries)} sites) at {output_dir}")
        return 0
    finally:
        if fcntl is not None:
            try:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        lock_fh.close()


if __name__ == "__main__":
    raise SystemExit(main())
