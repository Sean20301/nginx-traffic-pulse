#!/usr/bin/env python3
"""
Multi-Site Lightweight Read-Only Health & Lead Sentinel (health_sentinel.py)
============================================================================
Invoked every 15 minutes via cron. Performs fast reverse-chunk tailing across
all configured site Nginx access logs (<0.3s total) and alerts ONLY when:
  1. Real non-scanner HTTP 5xx >= threshold (default: 5 in last 15 minutes)
  2. Active site log staleness > threshold (default: 6 hours without writes)
  3. High-confidence overseas B2B buyer hits conversion path or >=3 product pages
     on enabled sites (clean non-DC/proxy IP, real browser headers,
     non-CN / non-zh-CN, 24h per-(site, IP) dedupe cooldown).

Zero CMS / Nginx / DB / Redis mutations. Strictly read-only SQLite access.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import pathlib
import sqlite3
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import config_loader
    import live_monitor as lm
    import multi_site_dashboard as msd
    import traffic_report as rep
    NTP_VERSION = "1.3.1"
else:
    from . import __version__ as NTP_VERSION
    from . import config_loader
    from . import live_monitor as lm
    from . import multi_site_dashboard as msd
    from . import traffic_report as rep


DEFAULT_STATE_FILE = "/var/log/nginx-traffic-pulse/sentinel_state.json"
DEFAULT_WINDOW_MINUTES = 15
DEFAULT_LEAD_WINDOW_MINUTES = 30
DEFAULT_5XX_THRESHOLD = 5
DEFAULT_STALE_HOURS = 6.0
DEFAULT_COOLDOWN_SECONDS = 2 * 3600
DEFAULT_LEAD_COOLDOWN_SECONDS = 24 * 3600
WEBHOOK_TIMEOUT = 8


def load_state(path: str) -> dict[str, float]:
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return {str(k): float(v) for k, v in data.items()} if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_state(path: str, state: dict[str, float]) -> None:
    os.makedirs(os.path.dirname(path) or "/tmp", exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def _load_cached_intel_readonly(cache_db: str, ips: list[str]) -> dict[str, dict[str, Any]]:
    """Read cached IP intelligence strictly read-only so root cron never creates root-owned WAL/SHM files."""
    if not cache_db or not os.path.isfile(cache_db) or not ips:
        return {}
    uniq = sorted({ip for ip in ips if ip})
    out: dict[str, dict[str, Any]] = {}
    conn: sqlite3.Connection | None = None
    try:
        uri = pathlib.Path(os.path.abspath(cache_db)).as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
        for idx in range(0, len(uniq), 400):
            chunk = uniq[idx : idx + 400]
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"SELECT ip, data_json FROM ip_intel WHERE ip IN ({placeholders})",
                chunk,
            ).fetchall()
            for r in rows:
                try:
                    parsed = json.loads(r[1])
                    if isinstance(parsed, dict):
                        out[str(r[0])] = parsed
                except json.JSONDecodeError:
                    continue
    except sqlite3.Error:
        return {}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return out


def _evaluate_overseas_leads(
    domain: str,
    label: str,
    human_sessions: dict[str, dict[str, Any]],
    geo_asn: lm.OfflineGeoAsn | None,
    cache_db: str,
) -> list[dict[str, Any]]:
    """Filter human sessions down to strictly high-confidence overseas B2B buyers."""
    candidates = [
        s
        for s in human_sessions.values()
        if s["hit_conversion_path"] or len(s["product_paths"]) >= 3
    ]
    if not candidates:
        return []

    cached_map = _load_cached_intel_readonly(cache_db, [c["ip"] for c in candidates])
    leads: list[dict[str, Any]] = []

    for s in candidates:
        ip = s["ip"]
        offline = geo_asn.lookup(ip) if geo_asn is not None else {}
        cached = cached_map.get(ip) or {}

        country_code = str(cached.get("country_code") or offline.get("country_code") or "").upper().strip()
        country = str(cached.get("country") or cached.get("country_zh") or offline.get("country") or "Unknown")
        city = str(cached.get("city") or offline.get("city") or "-")
        asn = str(cached.get("asn") or offline.get("asn") or "")
        org = str(cached.get("org") or cached.get("isp") or offline.get("org") or "")
        timezone = str(cached.get("timezone") or lm.SINGLE_TZ_BY_COUNTRY.get(country_code, "") or "")
        tz_offset = cached.get("tz_offset_sec") if isinstance(cached.get("tz_offset_sec"), int) else None

        is_dc = bool(cached.get("is_datacenter")) or lm.is_datacenter_org_name(org)
        is_vpn = bool(cached.get("is_vpn"))
        is_proxy = bool(cached.get("is_proxy"))
        is_tor = bool(cached.get("is_tor"))
        risk_score = cached.get("risk_score")
        high_risk = isinstance(risk_score, (int, float)) and risk_score >= 60

        if is_dc or is_vpn or is_proxy or is_tor or high_risk:
            continue

        lang_info = rep.parse_accept_language(s["accept_lang"])
        locale_check = lm.evaluate_locale_consistency(
            country_code=country_code,
            lang_info=lang_info,
            sec_fetch_mode=s["sec_fetch_mode"],
            sec_fetch_site=s["sec_fetch_site"],
            browser=s["browser"],
            category="human",
        )
        if locale_check.get("suspicious"):
            continue

        lang_base = str(lang_info.get("base") or "").lower()
        if country_code == "CN" or lang_base == "zh":
            continue

        reasons: list[str] = []
        if s["hit_conversion_path"]:
            reasons.append("触达询价/联系/规格书")
        if len(s["product_paths"]) >= 3:
            reasons.append(f"深度浏览 {len(s['product_paths'])} 个产品页")
        if "Organic Search" in s["channels"] or "AI Search & Assistants" in s["channels"]:
            reasons.append("搜索/AI 主动引荐")

        local_time = lm.format_visitor_local_time(s["last_ts"], timezone, tz_offset)
        primary_source = s["sources"].most_common(1)[0][0] if s["sources"] else "Direct / No Referrer"
        key_paths = sorted(s["conversion_paths"])[:3] + sorted(s["product_paths"] - s["conversion_paths"])[:4]

        leads.append(
            {
                "key": f"lead:{domain}:{ip}",
                "domain": domain,
                "label": label,
                "ip": ip,
                "country": country,
                "country_code": country_code,
                "city": city,
                "asn": asn,
                "org": org,
                "last_time": s["last_time"],
                "local_time": local_time,
                "hits": s["hits"],
                "product_count": len(s["product_paths"]),
                "hit_conversion_path": s["hit_conversion_path"],
                "lang_label": lang_info.get("label") or lang_info.get("primary") or "-",
                "locale_label": locale_check.get("label") or "-",
                "device": s["device"],
                "os": s["os"],
                "browser": s["browser"],
                "source": primary_source,
                "reasons": reasons,
                "paths": key_paths[:5],
            }
        )

    leads.sort(key=lambda x: (-int(x["hit_conversion_path"]), -x["product_count"], -x["hits"]))
    return leads


def scan_sites_health_and_leads(
    log_dir: str,
    sites: list[dict[str, Any]],
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    threshold_5xx: int = DEFAULT_5XX_THRESHOLD,
    stale_hours: float = DEFAULT_STALE_HOURS,
    now_bjt: dt.datetime | None = None,
    internal_ips: set[str] | None = None,
    *,
    collect_leads: bool = False,
    lead_sites: set[str] | None = None,
    lead_window_minutes: int = DEFAULT_LEAD_WINDOW_MINUTES,
    city_db: str = rep.DEFAULT_GEOIP_DB,
    asn_db: str = lm.DEFAULT_ASN_DB,
    cache_db: str = lm.DEFAULT_CACHE_DB,
    ipinfo_lite_db: str = rep.DEFAULT_IPINFO_LITE_DB,
    fallback_city_db: str = "",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Single-pass read-only tail scan returning (health_findings, high_intent_overseas_leads)."""
    now = now_bjt or dt.datetime.now(rep.BJT)
    if now.tzinfo is None:
        now = now.replace(tzinfo=rep.BJT)
    else:
        now = now.astimezone(rep.BJT)
    since_health = now - dt.timedelta(minutes=window_minutes)
    since_lead = now - dt.timedelta(minutes=max(window_minutes, lead_window_minutes))
    now_epoch = now.timestamp()
    now_date = now.date()
    skip_ips = internal_ips if internal_ips is not None else set(rep.DEFAULT_INTERNAL_IPS)
    findings: list[dict[str, Any]] = []
    all_leads: list[dict[str, Any]] = []

    enabled_lead_sites = (
        lead_sites
        if lead_sites is not None
        else {s["domain"] for s in sites if s.get("lead_alerts")}
    )
    geo_asn = (
        lm.OfflineGeoAsn(
            city_db,
            asn_db,
            ipinfo_lite_db=ipinfo_lite_db,
            fallback_city_db=fallback_city_db,
        )
        if (collect_leads and enabled_lead_sites)
        else None
    )

    try:
        for site in sites:
            domain = site["domain"]
            label = site["label"]
            log_path = os.path.join(log_dir, f"{domain}.log")
            if not os.path.isfile(log_path):
                findings.append(
                    {
                        "key": f"{domain}:missing",
                        "domain": domain,
                        "label": label,
                        "kind": "missing_log",
                        "summary": "访问日志文件不存在",
                        "samples": [],
                    }
                )
                continue

            mtime = os.path.getmtime(log_path)
            stale_sec = now_epoch - mtime
            if stale_sec > stale_hours * 3600:
                hours_ago = stale_sec / 3600.0
                findings.append(
                    {
                        "key": f"{domain}:stale",
                        "domain": domain,
                        "label": label,
                        "kind": "stale_log",
                        "summary": f"日志已 {hours_ago:.1f} 小时无新写入（超过 {stale_hours:.0f}h 阈值）",
                        "samples": [],
                    }
                )
                continue

            scan_leads_here = collect_leads and (domain in enabled_lead_sites)
            tail_since = since_lead if scan_leads_here else since_health
            lines, _trunc, _br = rep.tail_log_files_since(log_path, tail_since, max_bytes=8 * 1024 * 1024)

            count_5xx = 0
            samples: list[str] = []
            human_sessions: dict[str, dict[str, Any]] = {}
            scanner_ips: set[str] = set()
            site_hosts = msd.build_site_hosts(domain) if scan_leads_here else set()
            if scan_leads_here:
                prod_prefixes, conv_keywords = msd.get_site_rules(domain, sites=sites)
            else:
                prod_prefixes, conv_keywords = None, None

            for raw in lines:
                entry = rep.parse_log_line(raw)
                if entry is None or entry.ts_bjt < tail_since:
                    continue
                if entry.ip in skip_ips:
                    continue

                ua_lower = entry.ua.lower()
                is_scan = rep.is_scanner_request(entry, ua_lower)
                if is_scan:
                    scanner_ips.add(entry.ip)

                if entry.ts_bjt >= since_health and 500 <= entry.status <= 599:
                    if not is_scan:
                        count_5xx += 1
                        if len(samples) < 3:
                            samples.append(f"[{entry.status}] {entry.clean_path} ({entry.ip})")

                if not scan_leads_here or entry.ts_bjt < since_lead:
                    continue

                cat, detail_label = lm.classify_live_entry(entry, skip_ips)
                if cat != "human":
                    continue

                ts_epoch = entry.ts_bjt.timestamp()
                ts_str = (
                    entry.ts_bjt.strftime("%H:%M:%S")
                    if entry.ts_bjt.date() == now_date
                    else entry.ts_bjt.strftime("%m-%d %H:%M:%S")
                )
                device, os_name = rep.classify_device_and_os(entry.ua)
                browser = lm.detect_browser(entry.ua)
                ref_info = rep.classify_referer(entry.referer, site_hosts=site_hosts)

                sess = human_sessions.get(entry.ip)
                if sess is None:
                    sess = {
                        "ip": entry.ip,
                        "last_ts": ts_epoch,
                        "last_time": ts_str,
                        "hits": 0,
                        "device": device,
                        "os": os_name,
                        "browser": browser,
                        "accept_lang": entry.accept_lang,
                        "sec_fetch_site": entry.sec_fetch_site,
                        "sec_fetch_mode": entry.sec_fetch_mode,
                        "sources": Counter(),
                        "channels": set(),
                        "product_paths": set(),
                        "conversion_paths": set(),
                        "hit_conversion_path": False,
                    }
                    human_sessions[entry.ip] = sess

                sess["hits"] += 1
                if rep.is_product_content_path(entry.clean_path, prefixes=prod_prefixes):
                    sess["product_paths"].add(entry.clean_path)
                if rep.is_high_intent_path(entry.clean_path, keywords=conv_keywords) or detail_label == "规格书下载":
                    sess["hit_conversion_path"] = True
                    sess["conversion_paths"].add(entry.clean_path)
                if entry.accept_lang and (not sess["accept_lang"] or sess["accept_lang"] == "-" or ts_epoch >= sess["last_ts"]):
                    sess["accept_lang"] = entry.accept_lang
                if entry.sec_fetch_site and (not sess["sec_fetch_site"] or sess["sec_fetch_site"] == "-"):
                    sess["sec_fetch_site"] = entry.sec_fetch_site
                if entry.sec_fetch_mode and (not sess["sec_fetch_mode"] or sess["sec_fetch_mode"] == "-" or entry.sec_fetch_mode == "navigate"):
                    sess["sec_fetch_mode"] = entry.sec_fetch_mode
                if ts_epoch >= sess["last_ts"]:
                    sess["last_ts"] = ts_epoch
                    sess["last_time"] = ts_str
                    sess["device"] = device
                    sess["os"] = os_name
                    sess["browser"] = browser
                if ref_info is not None:
                    sess["channels"].add(ref_info[0])
                    sess["sources"][ref_info[1]] += 1

            if count_5xx >= threshold_5xx:
                findings.append(
                    {
                        "key": f"{domain}:5xx",
                        "domain": domain,
                        "label": label,
                        "kind": "5xx_spike",
                        "summary": f"近 {window_minutes} 分钟出现 {count_5xx} 次非扫描 5xx 错误（阈值 {threshold_5xx}）",
                        "samples": samples,
                    }
                )

            if scan_leads_here and human_sessions:
                for sip in scanner_ips:
                    human_sessions.pop(sip, None)
                all_leads.extend(
                    _evaluate_overseas_leads(domain, label, human_sessions, geo_asn, cache_db)
                )
    finally:
        if geo_asn is not None:
            geo_asn.close()

    return findings, all_leads


def check_sites_health(
    log_dir: str,
    sites: list[dict[str, str]],
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    threshold_5xx: int = DEFAULT_5XX_THRESHOLD,
    stale_hours: float = DEFAULT_STALE_HOURS,
    now_bjt: dt.datetime | None = None,
    internal_ips: set[str] | None = None,
) -> list[dict[str, Any]]:
    findings, _leads = scan_sites_health_and_leads(
        log_dir=log_dir,
        sites=sites,
        window_minutes=window_minutes,
        threshold_5xx=threshold_5xx,
        stale_hours=stale_hours,
        now_bjt=now_bjt,
        internal_ips=internal_ips,
        collect_leads=False,
    )
    return findings


def render_alert_email(
    findings: list[dict[str, Any]],
    now_bjt: dt.datetime,
    portal_domain: str = "analytics.example.com",
) -> tuple[str, str]:
    domains = ", ".join(sorted({f["domain"] for f in findings}))
    subject = f"[健康哨兵告警] {len(findings)} 项站点异常：{domains}"
    rows = []
    for f in findings:
        sample_html = (
            "<div style='font-family:monospace;font-size:12px;color:#64748B;margin-top:4px;'>"
            + html.escape(" | ".join(f["samples"]))
            + "</div>"
            if f["samples"]
            else ""
        )
        rows.append(
            f"<tr>"
            f"<td><strong>{html.escape(f['domain'])}</strong><div style='font-size:12px;color:#64748B;'>{html.escape(f['label'])}</div></td>"
            f"<td>{html.escape(f['summary'])}{sample_html}</td>"
            f"</tr>"
        )

    live_url = f"https://{portal_domain}/live/"
    body = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"></head>
<body style="font-family:-apple-system,BlinkMacSystemFont,'PingFang SC','Microsoft YaHei',sans-serif;background:#F4F6F8;padding:18px;color:#101418;">
  <div style="max-width:720px;margin:0 auto;background:#FFF;border:1px solid #E2E8F0;border-radius:10px;overflow:hidden;">
    <div style="background:#101418;color:#FFF;padding:18px 22px;border-bottom:4px solid #C8102E;">
      <h1 style="margin:0;font-size:18px;">⚠️ 多站健康哨兵异常告警</h1>
      <p style="margin:4px 0 0;font-size:12.5px;color:#CBD5E1;">检测时间：{now_bjt.strftime('%Y-%m-%d %H:%M:%S UTC+8')} · 冷却窗口 2 小时</p>
    </div>
    <div style="padding:18px 22px;">
      <table style="width:100%;border-collapse:collapse;font-size:13.5px;">
        <thead><tr style="background:#F8FAFC;"><th style="text-align:left;padding:8px;border-bottom:1px solid #CBD5E1;">站点</th><th style="text-align:left;padding:8px;border-bottom:1px solid #CBD5E1;">异常详情</th></tr></thead>
        <tbody>{"".join(rows)}</tbody>
      </table>
      <p style="margin:14px 0 0;font-size:12.5px;color:#475569;">可登录 <a href="{html.escape(live_url)}">{html.escape(portal_domain)}/live/</a> 查看秒级原始流水定位具体错误。</p>
    </div>
  </div>
</body></html>"""
    return subject, body


def render_lead_alert_email(
    leads: list[dict[str, Any]],
    now_bjt: dt.datetime,
    portal_domain: str = "analytics.example.com",
) -> tuple[str, str]:
    domains = ", ".join(sorted({l["domain"] for l in leads}))
    subject = f"[高意向海外买家提醒] 发现 {len(leads)} 位潜在客户：{domains}"
    rows = []
    for l in leads:
        loc = f"{l['country']} · {l['city']}" if l.get("city") and l["city"] != "-" else l.get("country", "Unknown")
        lt = l.get("local_time") or {}
        lt_str = (
            f"{lt.get('period_label', '')} {lt.get('local_time', '')} ({lt.get('utc_offset', '')})".strip()
            if lt.get("local_time")
            else "-"
        )
        paths_html = "<br>".join(f"<code style='font-size:11.5px;'>{html.escape(p)}</code>" for p in (l.get("paths") or []))
        live_url = f"https://{portal_domain}/live/?site={urllib.parse.quote(l['domain'])}&win=24h"
        rows.append(
            f"<tr>"
            f"<td style='padding:9px 8px;border-bottom:1px solid #E2E8F0;vertical-align:top;'>"
            f"<strong>{html.escape(l['domain'])}</strong><div style='font-size:12px;color:#64748B;'>{html.escape(l['label'])}</div>"
            f"<div style='margin-top:4px;'><a href='{html.escape(live_url)}' style='color:#C8102E;font-size:12px;'>查看实时轨迹 →</a></div></td>"
            f"<td style='padding:9px 8px;border-bottom:1px solid #E2E8F0;vertical-align:top;'>"
            f"<code style='font-weight:700;'>{html.escape(l['ip'])}</code>"
            f"<div style='font-size:12px;color:#334155;'>{html.escape(loc)}</div>"
            f"<div style='font-size:11.5px;color:#64748B;'>当地：{html.escape(lt_str)}</div>"
            f"<div style='font-size:11.5px;color:#64748B;'>语言：{html.escape(str(l.get('lang_label') or '-'))} · {html.escape(str(l.get('device') or '-'))}/{html.escape(str(l.get('browser') or '-'))}</div></td>"
            f"<td style='padding:9px 8px;border-bottom:1px solid #E2E8F0;vertical-align:top;'>"
            f"<div style='font-weight:600;color:#92400E;'>{html.escape(' · '.join(l.get('reasons') or []))}</div>"
            f"<div style='font-size:12px;color:#475569;margin:3px 0;'>来源：{html.escape(str(l.get('source') or '-'))} · {l.get('hits', 0)} PV</div>"
            f"<div>{paths_html}</div></td>"
            f"</tr>"
        )

    body = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"></head>
<body style="font-family:-apple-system,BlinkMacSystemFont,'PingFang SC','Microsoft YaHei',sans-serif;background:#F4F6F8;padding:18px;color:#101418;">
  <div style="max-width:780px;margin:0 auto;background:#FFF;border:1px solid #E2E8F0;border-radius:10px;overflow:hidden;">
    <div style="background:#0F766E;color:#FFF;padding:18px 22px;border-bottom:4px solid #F59E0B;">
      <h1 style="margin:0;font-size:18px;">🔥 高意向海外买家实时提醒</h1>
      <p style="margin:4px 0 0;font-size:12.5px;color:#CCFBF1;">检测时间：{now_bjt.strftime('%Y-%m-%d %H:%M:%S UTC+8')} · 已排除机房/代理/伪装脚本及中文浏览器 · 同 IP 24h 去重</p>
    </div>
    <div style="padding:18px 22px;">
      <table style="width:100%;border-collapse:collapse;font-size:13px;">
        <thead><tr style="background:#F8FAFC;"><th style="text-align:left;padding:8px;border-bottom:1px solid #CBD5E1;">站点</th><th style="text-align:left;padding:8px;border-bottom:1px solid #CBD5E1;">买家画像</th><th style="text-align:left;padding:8px;border-bottom:1px solid #CBD5E1;">高意向行为与页面</th></tr></thead>
        <tbody>{"".join(rows)}</tbody>
      </table>
    </div>
  </div>
</body></html>"""
    return subject, body


def send_lead_webhook(
    webhook_url: str,
    leads: list[dict[str, Any]],
    now_bjt: dt.datetime,
    retries: int = 2,
    retry_delay: float = 2.0,
) -> None:
    """Send high-intent overseas leads JSON payload to an SSRF-validated HTTPS webhook."""
    lm.validate_public_https_url(webhook_url)
    payload = json.dumps(
        {
            "event": "high_intent_overseas_leads",
            "checked_at": now_bjt.strftime("%Y-%m-%d %H:%M:%S UTC+8"),
            "count": len(leads),
            "leads": leads,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    attempts = max(1, int(retries))
    last_err: Exception | None = None
    for attempt in range(1, attempts + 1):
        req = urllib.request.Request(
            webhook_url,
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "User-Agent": f"Nginx-Traffic-Pulse-Sentinel/{NTP_VERSION}",
            },
        )
        setattr(req, "_safe_hops", 0)
        try:
            with lm._SAFE_HTTPS_OPENER.open(req, timeout=WEBHOOK_TIMEOUT) as resp:
                status = getattr(resp, "status", 200)
                resp.read(1024)
                if 200 <= int(status) < 300:
                    return
                raise OSError(f"Webhook returned HTTP {status}")
        except Exception as exc:
            last_err = exc
            if attempt < attempts and retry_delay > 0:
                time.sleep(retry_delay)
    if last_err is not None:
        raise last_err


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Multi-site lightweight read-only health & lead sentinel.")
    p.add_argument("--config", help="Path to config.json (defaults to NTP_CONFIG or ./config.json).")
    p.add_argument("--log-dir", help="Nginx access log directory override.")
    p.add_argument("--state-file", help="Alert cooldown state JSON path override.")
    p.add_argument("--smtp-file", help="SMTP credentials file override.")
    p.add_argument("--to", help="Alert recipient email override.")
    p.add_argument("--window-minutes", type=int)
    p.add_argument("--threshold-5xx", type=int)
    p.add_argument("--stale-hours", type=float)
    p.add_argument("--cooldown-seconds", type=int)
    p.add_argument("--lead-alerts", action="store_true", default=None, help="Force enable high-intent overseas lead alerts.")
    p.add_argument("--no-lead-alerts", action="store_true", help="Disable high-intent overseas lead alerts.")
    p.add_argument("--lead-sites", default="", help="Comma-separated domains for lead alerts.")
    p.add_argument("--lead-window-minutes", type=int)
    p.add_argument("--lead-cooldown-seconds", type=int)
    p.add_argument("--lead-webhook", help="Optional HTTPS webhook URL for JSON lead push.")
    p.add_argument("--city-db", help="Offline DB-IP City MMDB path override.")
    p.add_argument("--asn-db", help="Offline DB-IP ASN MMDB path override.")
    p.add_argument("--cache-db", help="SQLite IP intel cache path override (opened strictly read-only).")
    p.add_argument("--no-email", action="store_true")
    p.add_argument("--json-summary", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = config_loader.load_config(args.config)
    rep.configure_timezone(cfg.get("timezone_offset_hours", 8))
    paths = cfg["paths"]
    sent_cfg = cfg["sentinel"]
    sites = cfg.get("sites") or msd.DEFAULT_SITES
    internal_ips = set(cfg.get("internal_ips") or rep.DEFAULT_INTERNAL_IPS)

    log_dir = args.log_dir or paths["log_dir"]
    state_file = args.state_file or paths.get("sentinel_state_file", DEFAULT_STATE_FILE)
    smtp_file = args.smtp_file or paths["smtp_file"]
    recipient = args.to or cfg["email"]["recipient"]
    window_minutes = args.window_minutes if args.window_minutes is not None else int(sent_cfg["window_minutes"])
    threshold_5xx = args.threshold_5xx if args.threshold_5xx is not None else int(sent_cfg["threshold_5xx"])
    stale_hours = args.stale_hours if args.stale_hours is not None else float(sent_cfg["stale_hours"])
    cooldown_seconds = args.cooldown_seconds if args.cooldown_seconds is not None else int(sent_cfg["cooldown_seconds"])
    portal_domain = cfg.get("portal_domain", "analytics.example.com")

    if args.no_lead_alerts:
        collect_leads = False
    elif args.lead_alerts is True:
        collect_leads = True
    else:
        collect_leads = bool(sent_cfg.get("lead_alerts", True))

    lead_window_minutes = (
        args.lead_window_minutes
        if args.lead_window_minutes is not None
        else int(sent_cfg.get("lead_window_minutes", DEFAULT_LEAD_WINDOW_MINUTES))
    )
    lead_cooldown_seconds = (
        args.lead_cooldown_seconds
        if args.lead_cooldown_seconds is not None
        else int(sent_cfg.get("lead_cooldown_seconds", DEFAULT_LEAD_COOLDOWN_SECONDS))
    )
    lead_webhook = (
        args.lead_webhook
        if args.lead_webhook is not None
        else str(sent_cfg.get("lead_webhook", "") or "")
    ).strip()
    city_db = args.city_db if args.city_db is not None else paths["geoip_city_db"]
    asn_db = args.asn_db if args.asn_db is not None else paths["geoip_asn_db"]
    ipinfo_lite_db = paths.get("geoip_ipinfo_lite_db", rep.DEFAULT_IPINFO_LITE_DB)
    fallback_city_db = paths.get("geoip_fallback_db", rep.FALLBACK_GEOIP_DB)
    cache_db = args.cache_db or paths["cache_db"]

    lead_sites: set[str] | None = None
    if args.lead_sites.strip():
        lead_sites = {d.strip() for d in args.lead_sites.split(",") if d.strip()}

    now_bjt = dt.datetime.now(rep.BJT)
    now_epoch = time.time()

    findings, leads = scan_sites_health_and_leads(
        log_dir=log_dir,
        sites=sites,
        window_minutes=window_minutes,
        threshold_5xx=threshold_5xx,
        stale_hours=stale_hours,
        now_bjt=now_bjt,
        internal_ips=internal_ips,
        collect_leads=collect_leads,
        lead_sites=lead_sites,
        lead_window_minutes=lead_window_minutes,
        city_db=city_db,
        asn_db=asn_db,
        cache_db=cache_db,
        ipinfo_lite_db=ipinfo_lite_db,
        fallback_city_db=fallback_city_db,
    )

    state = load_state(state_file)
    state_dirty = False

    to_notify: list[dict[str, Any]] = []
    for f in findings:
        last_sent = state.get(f["key"], 0.0)
        if (now_epoch - last_sent) >= cooldown_seconds:
            to_notify.append(f)

    leads_to_notify: list[dict[str, Any]] = []
    for l in leads:
        last_sent = state.get(l["key"], 0.0)
        if (now_epoch - last_sent) >= lead_cooldown_seconds:
            leads_to_notify.append(l)

    smtp_cfg = None
    email_sent = False
    lead_email_sent = False
    webhook_sent = False
    webhook_error = ""

    if to_notify and not args.no_email:
        smtp_cfg = rep.load_smtp_config(smtp_file)
        subject, body = render_alert_email(to_notify, now_bjt, portal_domain=portal_domain)
        rep.send_report_email(smtp_cfg=smtp_cfg, recipient=recipient, subject=subject, body_html=body)
        email_sent = True
        for f in to_notify:
            state[f["key"]] = now_epoch
        state_dirty = True

    if leads_to_notify:
        delivered = False
        if not args.no_email:
            if smtp_cfg is None:
                smtp_cfg = rep.load_smtp_config(smtp_file)
            l_subj, l_body = render_lead_alert_email(leads_to_notify, now_bjt, portal_domain=portal_domain)
            rep.send_report_email(smtp_cfg=smtp_cfg, recipient=recipient, subject=l_subj, body_html=l_body)
            lead_email_sent = True
            delivered = True
        if lead_webhook:
            try:
                send_lead_webhook(lead_webhook, leads_to_notify, now_bjt)
                webhook_sent = True
                delivered = True
            except Exception as exc:
                webhook_error = str(exc)
        if delivered:
            for l in leads_to_notify:
                state[l["key"]] = now_epoch
            state_dirty = True

    if state_dirty:
        state = {k: v for k, v in state.items() if (now_epoch - v) < 7 * 86400}
        save_state(state_file, state)

    summary = {
        "checked_at": now_bjt.strftime("%Y-%m-%d %H:%M:%S UTC+8"),
        "sites_checked": len(sites),
        "findings": findings,
        "notified": [f["key"] for f in to_notify] if email_sent else [],
        "email_sent": email_sent,
        "leads": leads,
        "leads_notified": [l["key"] for l in leads_to_notify] if (lead_email_sent or webhook_sent) else [],
        "lead_email_sent": lead_email_sent,
        "webhook_sent": webhook_sent,
        "webhook_error": webhook_error,
    }
    if args.json_summary:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(
            f"[OK] Sentinel checked {len(sites)} sites | "
            f"findings={len(findings)} notified={len(summary['notified'])} | "
            f"leads={len(leads)} leads_notified={len(summary['leads_notified'])}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
