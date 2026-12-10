#!/usr/bin/env python3
"""
Multi-Site Lightweight Read-Only Health Sentinel (health_sentinel.py)
=====================================================================
Invoked every 15 minutes via cron. Performs fast reverse-chunk tailing across
all configured site Nginx access logs (<0.3s total) and emails a concise alert
ONLY when genuine operational anomalies occur:
  1. Real non-scanner HTTP 5xx >= threshold (default: 5 in last 15 minutes)
  2. Active site log staleness > threshold (default: 6 hours without writes)

Built-in 2-hour per-(site, issue) cooldown prevents alert storms.
Zero CMS / Nginx / DB / Redis mutations.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import sys
import time
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import config_loader
    import multi_site_dashboard as msd
    import traffic_report as rep
else:
    from . import config_loader
    from . import multi_site_dashboard as msd
    from . import traffic_report as rep


DEFAULT_STATE_FILE = "/var/log/nginx-traffic-pulse/sentinel_state.json"
DEFAULT_WINDOW_MINUTES = 15
DEFAULT_5XX_THRESHOLD = 5
DEFAULT_STALE_HOURS = 6.0
DEFAULT_COOLDOWN_SECONDS = 2 * 3600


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


def check_sites_health(
    log_dir: str,
    sites: list[dict[str, str]],
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    threshold_5xx: int = DEFAULT_5XX_THRESHOLD,
    stale_hours: float = DEFAULT_STALE_HOURS,
    now_bjt: dt.datetime | None = None,
    internal_ips: set[str] | None = None,
) -> list[dict[str, Any]]:
    now = now_bjt or dt.datetime.now(rep.BJT)
    since = now - dt.timedelta(minutes=window_minutes)
    now_epoch = now.timestamp()
    skip_ips = internal_ips if internal_ips is not None else set(rep.DEFAULT_INTERNAL_IPS)
    findings: list[dict[str, Any]] = []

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

        lines, _trunc, _br = rep.tail_log_files_since(log_path, since, max_bytes=8 * 1024 * 1024)
        count_5xx = 0
        samples: list[str] = []
        for raw in lines:
            entry = rep.parse_log_line(raw)
            if entry is None or entry.ts_bjt < since:
                continue
            if entry.ip in skip_ips:
                continue
            if 500 <= entry.status <= 599:
                if rep.is_scanner_request(entry, entry.ua.lower()):
                    continue
                count_5xx += 1
                if len(samples) < 3:
                    samples.append(f"[{entry.status}] {entry.clean_path} ({entry.ip})")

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


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Multi-site lightweight read-only health sentinel.")
    p.add_argument("--config", help="Path to config.json (defaults to NTP_CONFIG or ./config.json).")
    p.add_argument("--log-dir", help="Nginx access log directory override.")
    p.add_argument("--state-file", help="Alert cooldown state JSON path override.")
    p.add_argument("--smtp-file", help="SMTP credentials file override.")
    p.add_argument("--to", help="Alert recipient email override.")
    p.add_argument("--window-minutes", type=int)
    p.add_argument("--threshold-5xx", type=int)
    p.add_argument("--stale-hours", type=float)
    p.add_argument("--cooldown-seconds", type=int)
    p.add_argument("--no-email", action="store_true")
    p.add_argument("--json-summary", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = config_loader.load_config(args.config)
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

    now_bjt = dt.datetime.now(rep.BJT)
    now_epoch = time.time()

    findings = check_sites_health(
        log_dir=log_dir,
        sites=sites,
        window_minutes=window_minutes,
        threshold_5xx=threshold_5xx,
        stale_hours=stale_hours,
        now_bjt=now_bjt,
        internal_ips=internal_ips,
    )

    state = load_state(state_file)
    to_notify: list[dict[str, Any]] = []
    for f in findings:
        last_sent = state.get(f["key"], 0.0)
        if (now_epoch - last_sent) >= cooldown_seconds:
            to_notify.append(f)

    email_sent = False
    if to_notify and not args.no_email:
        smtp_cfg = rep.load_smtp_config(smtp_file)
        subject, body = render_alert_email(to_notify, now_bjt, portal_domain=portal_domain)
        rep.send_report_email(smtp_cfg=smtp_cfg, recipient=recipient, subject=subject, body_html=body)
        email_sent = True
        for f in to_notify:
            state[f["key"]] = now_epoch
        state = {k: v for k, v in state.items() if (now_epoch - v) < 7 * 86400}
        save_state(state_file, state)

    summary = {
        "checked_at": now_bjt.strftime("%Y-%m-%d %H:%M:%S UTC+8"),
        "sites_checked": len(sites),
        "findings": findings,
        "notified": [f["key"] for f in to_notify] if email_sent else [],
        "email_sent": email_sent,
    }
    if args.json_summary:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(
            f"[OK] Sentinel checked {len(sites)} sites | "
            f"findings={len(findings)} notified={len(summary['notified'])}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
