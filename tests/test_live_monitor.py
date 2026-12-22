#!/usr/bin/env python3
"""Unit tests for src/live_monitor.py and src/health_sentinel.py."""

from __future__ import annotations

import datetime as dt
import http.server
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
from unittest import mock

from src import health_sentinel as sentinel
from src import live_monitor as lm
from src import multi_site_dashboard as msd
from src import traffic_report as rep


class TestLiveMonitor(unittest.TestCase):
    def test_broadcast_vs_native_ip(self) -> None:
        self.assertEqual(lm.evaluate_broadcast_status("US", "US"), ("native", "原生 IP (US→US)"))
        self.assertEqual(lm.evaluate_broadcast_status("DE", "EU"), ("native", "原生 IP (EU→DE)"))
        self.assertEqual(lm.evaluate_broadcast_status("HK", "US"), ("broadcast", "广播 IP (US→HK)"))
        self.assertEqual(lm.evaluate_broadcast_status("SG", "SC"), ("broadcast", "广播 IP (SC→SG)"))
        self.assertEqual(lm.evaluate_broadcast_status("US", ""), ("unknown", "待深度体检"))

    def test_cleanliness_and_datacenter_org(self) -> None:
        self.assertTrue(lm.is_datacenter_org_name("Hetzner Online GmbH"))
        self.assertTrue(lm.is_datacenter_org_name("DigitalOcean, LLC"))
        self.assertFalse(lm.is_datacenter_org_name("Verizon Business"))
        self.assertFalse(lm.is_datacenter_org_name("Regional Fiber Broadband"))

        self.assertEqual(
            lm.evaluate_cleanliness({"deep_checked": True, "risk_score": 0, "is_datacenter": False}),
            ("clean", "干净 (0分)"),
        )
        self.assertEqual(
            lm.evaluate_cleanliness({"deep_checked": True, "risk_score": 20, "is_datacenter": True}),
            ("warn", "机房 IP (20分)"),
        )
        self.assertEqual(
            lm.evaluate_cleanliness({"deep_checked": True, "risk_score": 85, "is_vpn": True}),
            ("risk", "高风险 (85分)"),
        )
        self.assertEqual(
            lm.evaluate_cleanliness({"deep_checked": True, "risk_score": 50, "is_proxy": True}),
            ("risk", "代理 50分"),
        )

    def test_4_tier_live_traffic_classification(self) -> None:
        internal = set(rep.DEFAULT_INTERNAL_IPS)
        human = rep.parse_log_line(
            '198.51.100.42 - - [02/Dec/2026:03:00:00 +0000] "GET /products/model-x/ HTTP/2.0" 200 18000 "https://www.google.com/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Mobile/15E148 Safari/604.1"'
        )
        self.assertEqual(lm.classify_live_entry(human, internal), ("human", "真人访客"))

        gbot = rep.parse_log_line(
            '198.51.100.66 - - [02/Dec/2026:03:00:05 +0000] "GET /robots.txt HTTP/2.0" 200 200 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"'
        )
        self.assertEqual(lm.classify_live_entry(gbot, internal), ("official_bot", "Googlebot"))

        oai = rep.parse_log_line(
            '198.51.100.67 - - [02/Dec/2026:03:00:06 +0000] "GET /llms.txt HTTP/2.0" 200 6000 "-" "Mozilla/5.0; compatible; OAI-SearchBot/1.0"'
        )
        self.assertEqual(lm.classify_live_entry(oai, internal), ("official_bot", "OAI-SearchBot"))

        other = rep.parse_log_line(
            '203.0.113.44 - - [02/Dec/2026:03:00:07 +0000] "GET / HTTP/2.0" 200 5000 "-" "Mozilla/5.0 (compatible; AhrefsBot/7.0)"'
        )
        self.assertEqual(lm.classify_live_entry(other, internal), ("other_bot", "AhrefsBot"))

        scan = rep.parse_log_line(
            '203.0.113.45 - - [02/Dec/2026:03:00:08 +0000] "POST /wp-login.php HTTP/2.0" 200 2500 "-" "Mozilla/5.0 (Windows NT 10.0)"'
        )
        self.assertEqual(lm.classify_live_entry(scan, internal), ("scanner", "wp-login 撞库探测"))

    def test_cache_and_live_query_with_disguised_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_db = os.path.join(tmpdir, "cache.db")
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=cache_db)
            svc.save_cache(
                "198.51.100.10",
                {
                    "ip": "198.51.100.10",
                    "country": "香港",
                    "country_code": "HK",
                    "city": "Hong Kong",
                    "asn": "AS14061",
                    "org": "DigitalOcean, LLC",
                    "isp": "DigitalOcean",
                    "is_datacenter": True,
                    "is_vpn": False,
                    "is_proxy": True,
                    "is_tor": False,
                    "is_mobile": False,
                    "risk_score": 65,
                    "rdap_country": "US",
                    "rdap_name": "DIGITALOCEAN",
                    "deep_checked": True,
                    "source": "offline+ipquery.io+RDAP",
                },
            )

            now_utc = dt.datetime.now(dt.timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
            log_path = os.path.join(tmpdir, "example.com.log")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write(
                    f'198.51.100.10 - - [{now_utc}] "GET /products/ HTTP/2.0" 200 22000 "https://www.google.com/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36"\n'
                )
                fh.write(
                    f'198.51.100.66 - - [{now_utc}] "GET /products/test/ HTTP/2.0" 200 18000 "-" "Mozilla/5.0 (compatible; Googlebot/2.1)"\n'
                )

            res = lm.query_live_data(
                domain="example.com",
                window_key="30m",
                category_filter="all",
                log_dir=tmpdir,
                intel_svc=svc,
                auto_deep_check=False,
            )
            self.assertEqual(res["counts"]["human_ips"], 1)
            self.assertEqual(res["counts"]["official_bot_ips"], 1)
            human_sess = [s for s in res["sessions"] if s["category"] == "human"][0]
            self.assertTrue(human_sess["disguised_warning"])
            self.assertEqual(human_sess["intel"]["broadcast_code"], "broadcast")
            self.assertEqual(human_sess["intel"]["broadcast_label"], "广播 IP (US→HK)")
            self.assertEqual(human_sess["browser"], "Chrome")
            self.assertEqual(human_sess["device"], "Desktop")

    def test_rendered_live_ui_script_syntax(self) -> None:
        html_doc = lm.render_live_ui_html(msd.DEFAULT_SITES, portal_domain="analytics.example.com")
        m = re.search(r"<script>(.*)</script>", html_doc, re.S)
        self.assertIsNotNone(m)
        js_code = m.group(1)
        node_bin = shutil.which("node")
        if node_bin:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".js", delete=False) as tf:
                tf.write(js_code)
                js_path = tf.name
            try:
                proc = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            finally:
                os.unlink(js_path)

    def test_ssrf_url_validation_blocks_http_and_private_ips(self) -> None:
        for bad_url in (
            "http://ip-api.com/json/8.8.8.8",
            "file:///etc/passwd",
            "https://127.0.0.1/secret",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/admin",
            "https://192.168.1.1/",
            "https://[::1]/",
            "https://1.1.1.1:8080/",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_url}"):
                lm.validate_public_https_url(bad_url)
        lm.validate_public_https_url("https://1.1.1.1/ip")

    def test_live_human_pv_alignment_and_spoof_isolation_and_high_intent(self) -> None:
        now_utc = dt.datetime.now(dt.timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_db = os.path.join(tmpdir, "cache.db")
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=cache_db)
            svc.save_cache(
                "198.51.100.5",
                {
                    "ip": "198.51.100.5",
                    "country": "德国",
                    "country_code": "DE",
                    "city": "Munich",
                    "asn": "AS3320",
                    "org": "Deutsche Telekom",
                    "isp": "Deutsche Telekom",
                    "is_datacenter": False,
                    "is_vpn": False,
                    "is_proxy": False,
                    "is_tor": False,
                    "is_mobile": True,
                    "risk_score": 0,
                    "rdap_country": "DE",
                    "rdap_name": "DTAG",
                    "deep_checked": True,
                    "source": "offline+ipquery.io+RDAP",
                },
            )
            log_path = os.path.join(tmpdir, "example.com.log")
            lines = [
                f'198.51.100.5 - - [{now_utc}] "GET /products/model-a/ HTTP/2.0" 200 22000 "https://www.google.com/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile/15E148 Safari/604.1"',
                f'198.51.100.5 - - [{now_utc}] "GET /products/model-b/ HTTP/2.0" 200 22000 "https://example.com/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile/15E148 Safari/604.1"',
                f'198.51.100.5 - - [{now_utc}] "GET /quote/ HTTP/2.0" 200 18000 "https://example.com/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile/15E148 Safari/604.1"',
                f'198.51.100.5 - - [{now_utc}] "GET /api/v1/items/123/spec-sheet HTTP/2.0" 200 68000 "https://example.com/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile/15E148 Safari/604.1"',
                f'198.51.100.5 - - [{now_utc}] "GET /nonexistent-page/ HTTP/2.0" 404 1200 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile/15E148 Safari/604.1"',
                f'198.51.100.22 - - [{now_utc}] "POST /search/ HTTP/2.0" 302 0 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"',
                f'203.0.113.30 - - [{now_utc}] "GET / HTTP/2.0" 200 18000 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"',
                f'203.0.113.30 - - [{now_utc}] "GET /products/ HTTP/2.0" 200 18000 "-" "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"',
            ]
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")

            res = lm.query_live_data(
                domain="example.com",
                window_key="30m",
                category_filter="all",
                log_dir=tmpdir,
                intel_svc=svc,
                auto_deep_check=False,
            )
            self.assertEqual(res["counts"]["human_ips"], 1)
            self.assertEqual(res["counts"]["human_hits"], 4)
            self.assertEqual(res["counts"]["high_intent_ips"], 1)
            self.assertEqual(res["counts"]["official_bot_ips"], 0)
            self.assertEqual(res["counts"]["scanner_ips"], 1)
            self.assertEqual(res["counts"]["scanner_hits"], 2)
            self.assertFalse(res["truncated"])

            human_sess = [s for s in res["sessions"] if s["category"] == "human"][0]
            self.assertTrue(human_sess["high_intent"])
            self.assertGreaterEqual(human_sess["intent_score"], 5)

            hi_res = lm.query_live_data(
                domain="example.com",
                window_key="30m",
                category_filter="high_intent",
                log_dir=tmpdir,
                intel_svc=svc,
                auto_deep_check=False,
            )
            self.assertEqual(len(hi_res["sessions"]), 1)
            self.assertEqual(hi_res["sessions"][0]["ip"], "198.51.100.5")

    def test_wal_batch_lookup_prune_and_force_cooldown(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_db = os.path.join(tmpdir, "cache.db")
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=cache_db)

            conn = sqlite3.connect(cache_db)
            jm = conn.execute("PRAGMA journal_mode").fetchone()[0]
            old_ts = int(time.time()) - 10 * 86400
            conn.execute(
                "INSERT INTO ip_intel (ip, data_json, updated_at) VALUES (?, ?, ?)",
                ("203.0.113.99", '{"ip":"203.0.113.99","deep_checked":true}', old_ts),
            )
            conn.commit()
            conn.close()
            self.assertEqual(jm.lower(), "wal")

            svc.save_cache(
                "203.0.113.10",
                {"ip": "203.0.113.10", "country": "美国", "country_code": "US", "deep_checked": True, "risk_score": 0},
            )
            deleted = svc.prune_expired(force=True)
            self.assertEqual(deleted, 1)

            batch = svc.get_fast_many(["203.0.113.10", "203.0.113.11"])
            self.assertTrue(batch["203.0.113.10"]["deep_checked"])
            self.assertFalse(batch["203.0.113.11"]["deep_checked"])

            with mock.patch.object(svc, "_http_get_json", return_value=None):
                first = svc.deep_check("203.0.113.10", force=True)
                self.assertFalse(first.get("cooldown", False))
                second = svc.deep_check("203.0.113.10", force=True)
                self.assertTrue(second.get("cooldown", False))

    def test_reverse_tail_log_since_and_truncation_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "test.log")
            t_old = "01/Dec/2026:10:00:00 +0000"
            t_new = "02/Dec/2026:02:00:00 +0000"
            with open(log_path, "w", encoding="utf-8") as fh:
                for i in range(100):
                    fh.write(f'192.0.2.1 - - [{t_old}] "GET /old/{i} HTTP/2.0" 200 100 "-" "Mozilla/5.0"\n')
                for i in range(50):
                    fh.write(f'192.0.2.2 - - [{t_new}] "GET /new/{i} HTTP/2.0" 200 100 "-" "Mozilla/5.0"\n')

            since = dt.datetime(2026, 12, 2, 0, 0, 0, tzinfo=rep.BJT)
            lines, trunc, _br = rep.tail_log_since(log_path, since, max_bytes=1024 * 1024, chunk_size=1024)
            self.assertFalse(trunc)
            self.assertTrue(any("/new/0" in ln for ln in lines))
            self.assertTrue(any("/new/49" in ln for ln in lines))

            _lines2, trunc2, _br2 = rep.tail_log_since(log_path, since, max_bytes=512, chunk_size=256)
            self.assertTrue(trunc2)

    def test_cross_site_ip_correlation_and_health_sentinel(self) -> None:
        now_bjt = dt.datetime.now(rep.BJT)
        now_utc = now_bjt.astimezone(dt.timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        sites = [
            {"domain": "site-a.example", "label": "站A", "category": "主站"},
            {"domain": "site-b.example", "label": "站B", "category": "商城"},
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            a_path = os.path.join(tmpdir, "site-a.example.log")
            b_path = os.path.join(tmpdir, "site-b.example.log")
            with open(a_path, "w", encoding="utf-8") as fh:
                for i in range(5):
                    fh.write(
                        f'198.51.100.77 - - [{now_utc}] "GET /page/{i} HTTP/2.0" 502 512 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n'
                    )
                fh.write(f'198.51.100.88 - - [{now_utc}] "GET /.env HTTP/2.0" 500 512 "-" "Mozilla/5.0"\n')
            with open(b_path, "w", encoding="utf-8") as fh:
                fh.write(
                    f'198.51.100.77 - - [{now_utc}] "GET /product/1 HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n'
                )

            cross = lm.query_ip_cross_site("198.51.100.77", tmpdir, sites)
            self.assertEqual(cross["sites_hit"], 2)
            self.assertEqual(cross["total_hits"], 6)

            findings = sentinel.check_sites_health(
                log_dir=tmpdir,
                sites=sites,
                window_minutes=15,
                threshold_5xx=5,
                stale_hours=6.0,
                now_bjt=now_bjt,
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["domain"], "site-a.example")
            self.assertEqual(findings[0]["kind"], "5xx_spike")

            old_t = time.time() - 8 * 3600
            os.utime(b_path, (old_t, old_t))
            findings2 = sentinel.check_sites_health(
                log_dir=tmpdir,
                sites=sites,
                window_minutes=15,
                threshold_5xx=5,
                stale_hours=6.0,
                now_bjt=now_bjt,
            )
            self.assertEqual({f["kind"] for f in findings2}, {"5xx_spike", "stale_log"})

    def test_multi_site_dashboard_ai_geo_and_health(self) -> None:
        now_bjt = dt.datetime.now(rep.BJT)
        now_utc = now_bjt.astimezone(dt.timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "example.com.log")
            lines = [
                f'198.51.100.2 - - [{now_utc}] "GET / HTTP/2.0" 200 22000 "-" "Mozilla/5.0 (compatible; GPTBot/1.3; +https://openai.com/gptbot)"',
                f'198.51.100.5 - - [{now_utc}] "GET /products/model-x/ HTTP/2.0" 200 24000 "https://chatgpt.com/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile/15E148 Safari/604.1"',
            ]
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            geo = rep.GeoLookup(None)
            res = msd.analyze_site_single_pass(
                domain="example.com",
                log_path=log_path,
                now_bjt=now_bjt,
                internal_ips=set(rep.DEFAULT_INTERNAL_IPS),
                geo=geo,
            )
            self.assertEqual(res["health_level"], "ok")
            self.assertEqual(res["buckets"]["7d"]["ai_crawler_hits"], 1)
            self.assertEqual(res["buckets"]["7d"]["ai_referral_hits"], 1)

    def test_smtp_retry_succeeds_after_transient_error(self) -> None:
        calls = {"n": 0}

        class FakeSMTP:
            def __init__(self, host, port, timeout=30):
                calls["n"] += 1
                if calls["n"] < 2:
                    raise OSError("temporary network blip")

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def ehlo(self):
                pass

            def starttls(self, context=None):
                pass

            def login(self, user, password):
                pass

            def send_message(self, msg):
                pass

        cfg = {"SMTP_HOST": "smtp.example.com", "SMTP_USER": "a@example.com", "SMTP_PASS": "secret"}
        with mock.patch("smtplib.SMTP", FakeSMTP):
            rep.send_report_email(cfg, "to@example.com", "sub", "<b>ok</b>", retries=3, retry_delays=(0.0, 0.0))
        self.assertEqual(calls["n"], 2)

    def test_timezone_local_time_and_deep_check_extraction(self) -> None:
        ts = dt.datetime(2026, 12, 3, 11, 20, 0, tzinfo=dt.timezone.utc).timestamp()
        riyadh = lm.format_visitor_local_time(ts, "Asia/Riyadh", 10800)
        self.assertEqual(riyadh["local_time"], "14:20")
        self.assertEqual(riyadh["utc_offset"], "UTC+3")
        self.assertEqual(riyadh["period_code"], "work")

        la = lm.format_visitor_local_time(ts, "America/Los_Angeles", -28800)
        self.assertEqual(la["local_time"], "03:20")
        self.assertEqual(la["utc_offset"], "UTC-8")
        self.assertEqual(la["period_code"], "night")

        india = lm.format_visitor_local_time(ts, "Asia/Kolkata", 19800)
        self.assertEqual(india["local_time"], "16:50")
        self.assertEqual(india["utc_offset"], "UTC+5:30")

        ref_utc = dt.datetime(2026, 12, 3, 2, 50, 44, tzinfo=dt.timezone.utc)
        self.assertEqual(lm.parse_localtime_offset_seconds("2026-12-02T18:50:44", ref_utc=ref_utc), -28800)

        with tempfile.TemporaryDirectory() as tmpdir:
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=os.path.join(tmpdir, "c.db"))
            riyadh_now = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%S")
            fake_ipq = {
                "ip": "203.0.113.50",
                "isp": {"asn": "AS25019", "org": "Example Telecom", "isp": "Example ISP"},
                "location": {
                    "country": "Saudi Arabia",
                    "country_code": "SA",
                    "city": "Riyadh",
                    "timezone": "Asia/Riyadh",
                    "localtime": riyadh_now,
                },
                "risk": {"is_datacenter": False, "is_vpn": False, "is_proxy": False, "is_tor": False, "is_mobile": True, "risk_score": 0},
            }
            fake_rdap = {"country": "SA", "name": "EXAMPLE-SA"}
            with mock.patch.object(lm, "is_valid_public_ip", return_value=True), mock.patch.object(
                svc, "_http_get_json", side_effect=[fake_ipq, fake_rdap]
            ):
                res = svc.deep_check("203.0.113.50", force=True)
            self.assertEqual(res["timezone"], "Asia/Riyadh")
            self.assertEqual(res["current_local_time"]["utc_offset"], "UTC+3")

            fake_ipwho = {
                "success": True,
                "country": "United States",
                "country_code": "US",
                "city": "Los Angeles",
                "timezone": {"id": "America/Los_Angeles", "offset": -28800, "utc": "-08:00"},
                "connection": {"asn": 64512, "org": "Example Broadband", "isp": "Example Broadband"},
            }
            with mock.patch.object(lm, "is_valid_public_ip", return_value=True), mock.patch.object(
                svc, "_http_get_json", side_effect=[None, fake_ipwho, {"country": "US", "name": "EXAMPLE-US"}]
            ):
                res2 = svc.deep_check("203.0.113.51", force=True)
            self.assertEqual(res2["timezone"], "America/Los_Angeles")
            self.assertEqual(res2["tz_offset_sec"], -28800)
            self.assertEqual(res2["current_local_time"]["utc_offset"], "UTC-8")

    def test_locale_consistency_and_missing_headers_detection(self) -> None:
        now_utc = dt.datetime.now(dt.timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        with tempfile.TemporaryDirectory() as tmpdir:
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=os.path.join(tmpdir, "c.db"))
            svc.save_cache(
                "203.0.113.1",
                {
                    "ip": "203.0.113.1", "country": "沙特阿拉伯", "country_code": "SA", "city": "Riyadh",
                    "timezone": "Asia/Riyadh", "tz_offset_sec": 10800,
                    "is_datacenter": False, "is_vpn": False, "is_proxy": False, "is_tor": False,
                    "is_mobile": True, "risk_score": 0, "rdap_country": "SA", "deep_checked": True, "source": "ipquery.io+RDAP",
                },
            )
            svc.save_cache(
                "203.0.113.2",
                {
                    "ip": "203.0.113.2", "country": "沙特阿拉伯", "country_code": "SA", "city": "Jeddah",
                    "timezone": "Asia/Riyadh", "tz_offset_sec": 10800,
                    "is_datacenter": False, "is_vpn": False, "is_proxy": False, "is_tor": False,
                    "is_mobile": False, "risk_score": 0, "rdap_country": "SA", "deep_checked": True, "source": "ipquery.io+RDAP",
                },
            )
            svc.save_cache(
                "203.0.113.3",
                {
                    "ip": "203.0.113.3", "country": "美国", "country_code": "US", "city": "Los Angeles",
                    "timezone": "America/Los_Angeles", "tz_offset_sec": -28800,
                    "is_datacenter": False, "is_vpn": False, "is_proxy": False, "is_tor": False,
                    "is_mobile": False, "risk_score": 0, "rdap_country": "US", "deep_checked": True, "source": "ipquery.io+RDAP",
                },
            )
            svc.save_cache(
                "203.0.113.4",
                {
                    "ip": "203.0.113.4", "country": "阿联酋", "country_code": "AE", "city": "Dubai",
                    "timezone": "Asia/Dubai", "tz_offset_sec": 14400,
                    "is_datacenter": False, "is_vpn": False, "is_proxy": False, "is_tor": False,
                    "is_mobile": False, "risk_score": 0, "rdap_country": "AE", "deep_checked": True, "source": "ipquery.io+RDAP",
                },
            )

            log_path = os.path.join(tmpdir, "example.com.log")
            lines = [
                f'203.0.113.1 - - [{now_utc}] "GET /products/model-a/ HTTP/2.0" 200 22000 "https://www.google.com/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile/15E148 Safari/604.1" "ar-SA,ar;q=0.9,en-US;q=0.8" "cross-site" "navigate"',
                f'203.0.113.1 - - [{now_utc}] "GET /quote/ HTTP/2.0" 200 18000 "https://example.com/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile/15E148 Safari/604.1" "ar-SA,ar;q=0.9,en-US;q=0.8" "same-origin" "navigate"',
                f'203.0.113.2 - - [{now_utc}] "GET /products/model-a/ HTTP/2.0" 200 22000 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36" "zh-CN,zh;q=0.9" "none" "navigate"',
                f'203.0.113.3 - - [{now_utc}] "GET /products/model-a/ HTTP/2.0" 200 22000 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36" "-" "-" "-"',
                f'203.0.113.4 - - [{now_utc}] "GET /products/model-a/ HTTP/2.0" 200 22000 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36" "en-US,en;q=0.9" "-" "-"',
            ]
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")

            res = lm.query_live_data(
                domain="example.com",
                window_key="30m",
                category_filter="all",
                log_dir=tmpdir,
                intel_svc=svc,
                auto_deep_check=False,
            )
            by_ip = {s["ip"]: s for s in res["sessions"]}
            self.assertEqual(by_ip["203.0.113.1"]["locale_check"]["status"], "match")
            self.assertFalse(by_ip["203.0.113.1"]["disguised_warning"])
            self.assertTrue(by_ip["203.0.113.1"]["high_intent"])
            self.assertEqual(by_ip["203.0.113.1"]["local_time"]["utc_offset"], "UTC+3")

            self.assertEqual(by_ip["203.0.113.2"]["locale_check"]["status"], "mismatch")
            self.assertTrue(by_ip["203.0.113.2"]["locale_check"]["mismatch"])

            self.assertEqual(by_ip["203.0.113.3"]["locale_check"]["status"], "missing_lang")
            self.assertTrue(by_ip["203.0.113.3"]["disguised_warning"])
            self.assertFalse(by_ip["203.0.113.3"]["high_intent"])

            self.assertEqual(by_ip["203.0.113.4"]["locale_check"]["status"], "missing_fetch")
            self.assertTrue(by_ip["203.0.113.4"]["disguised_warning"])
            self.assertFalse(by_ip["203.0.113.4"]["high_intent"])

    def test_legacy_multi_tz_cache_backfill_runs_once_and_skips_single_tz(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=os.path.join(tmpdir, "c.db"))
            svc.save_cache(
                "203.0.113.60",
                {"ip": "203.0.113.60", "country": "沙特阿拉伯", "country_code": "SA", "deep_checked": True},
            )
            svc.save_cache(
                "203.0.113.61",
                {"ip": "203.0.113.61", "country": "美国", "country_code": "US", "deep_checked": True},
            )

            submitted: list[tuple[str, bool]] = []

            def fake_submit(fn, ip, refresh_tz=False):
                submitted.append((ip, refresh_tz))
                fn(ip, refresh_tz)

            fake_ipq = {
                "ip": "203.0.113.61",
                "isp": {"asn": "AS64512", "org": "Example ISP", "isp": "Example ISP"},
                "location": {"country": "United States", "country_code": "US", "city": "Phoenix", "timezone": "America/Phoenix"},
                "risk": {"is_datacenter": False, "is_vpn": False, "is_proxy": False, "is_tor": False, "is_mobile": False, "risk_score": 0},
            }
            with mock.patch.object(lm, "is_valid_public_ip", return_value=True), mock.patch.object(
                svc._executor, "submit", side_effect=fake_submit
            ), mock.patch.object(svc, "_http_get_json", side_effect=[fake_ipq, {"country": "US", "name": "EXAMPLE-US"}]):
                svc.schedule_background_check(["203.0.113.60", "203.0.113.61"], max_new=6)
                self.assertEqual(submitted, [("203.0.113.61", True)])
                svc.schedule_background_check(["203.0.113.60", "203.0.113.61"], max_new=6)
                self.assertEqual(len(submitted), 1)

            refreshed = svc.get_fast("203.0.113.61")
            self.assertEqual(refreshed["timezone"], "America/Phoenix")
            self.assertTrue(refreshed.get("tz_backfill_tried"))

    def test_responsive_sticky_actions_and_mobile_card_styles_present(self) -> None:
        html_doc = lm.render_live_ui_html(msd.DEFAULT_SITES)
        self.assertIn(".actions-col", html_doc)
        self.assertIn("position:sticky; right:0;", html_doc)
        self.assertIn("@media (max-width: 768px)", html_doc)
        self.assertIn('data-label="IP / 归属地 / 当地时间"', html_doc)

    def test_24h_rolling_window_rotated_logs_and_http_today_alias(self) -> None:
        now_bjt = dt.datetime(2026, 12, 10, 10, 30, 0, tzinfo=rep.BJT)
        t_old_26h = (now_bjt - dt.timedelta(hours=26)).strftime("%d/%b/%Y:%H:%M:%S +0800")
        t_rot_18h = (now_bjt - dt.timedelta(hours=18, minutes=15)).strftime("%d/%b/%Y:%H:%M:%S +0800")
        t_act_45m = (now_bjt - dt.timedelta(minutes=45)).strftime("%d/%b/%Y:%H:%M:%S +0800")

        with tempfile.TemporaryDirectory() as tmpdir:
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=os.path.join(tmpdir, "cache.db"))
            rot_path = os.path.join(tmpdir, "example.com.log-20261210")
            log_path = os.path.join(tmpdir, "example.com.log")
            with open(rot_path, "w", encoding="utf-8") as fh:
                fh.write(f'198.51.100.1 - - [{t_old_26h}] "GET /too-old/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
                fh.write(f'198.51.100.2 - - [{t_rot_18h}] "GET /products/model-a/ HTTP/2.0" 200 18000 "https://www.google.com/" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write(f'198.51.100.3 - - [{t_act_45m}] "GET /products/model-b/ HTTP/2.0" 200 18000 "https://www.google.com/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile/15E148 Safari/604.1"\n')

            for w_arg in ("24h", "today"):
                res = lm.query_live_data(
                    domain="example.com",
                    window_key=w_arg,
                    category_filter="all",
                    log_dir=tmpdir,
                    intel_svc=svc,
                    auto_deep_check=False,
                    now_bjt=now_bjt,
                )
                self.assertEqual(res["window"], "24h")
                self.assertEqual(res["window_label"], "过去 24 小时")
                self.assertEqual(res["max_tail_mb"], 32)
                self.assertFalse(res["truncated"])
                self.assertEqual(res["counts"]["human_ips"], 2)
                self.assertEqual(res["counts"]["human_hits"], 2)
                by_ip = {s["ip"]: s for s in res["sessions"]}
                self.assertEqual(by_ip["198.51.100.2"]["last_time"], (now_bjt - dt.timedelta(hours=18, minutes=15)).strftime("%m-%d %H:%M:%S"))
                self.assertEqual(by_ip["198.51.100.3"]["last_time"], (now_bjt - dt.timedelta(minutes=45)).strftime("%H:%M:%S"))

            live_now = dt.datetime.now(rep.BJT)
            t_live_1h = (live_now - dt.timedelta(hours=1)).strftime("%d/%b/%Y:%H:%M:%S +0800")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write(f'198.51.100.4 - - [{t_live_1h}] "GET /products/live-http/ HTTP/2.0" 200 15000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
            sites = [{"domain": "example.com", "label": "主站", "category": "主站"}]
            handler_cls = lm.create_handler(tmpdir, svc, sites)
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with mock.patch.object(svc, "schedule_background_check"):
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/live/api/live?site=example.com&window=today", timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["window"], "24h")
                self.assertEqual(body["window_label"], "过去 24 小时")
                self.assertEqual(body["max_tail_mb"], 32)
            finally:
                srv.shutdown()
                srv.server_close()
                svc.close()

    def test_cross_site_ip_correlation_24h_rotated_and_truncated_sites(self) -> None:
        now_bjt = dt.datetime(2026, 12, 10, 10, 30, 0, tzinfo=rep.BJT)
        t_rot = (now_bjt - dt.timedelta(hours=16)).strftime("%d/%b/%Y:%H:%M:%S +0800")
        t_act = (now_bjt - dt.timedelta(hours=1)).strftime("%d/%b/%Y:%H:%M:%S +0800")
        sites = [
            {"domain": "site-a.example", "label": "站A", "category": "主站"},
            {"domain": "site-b.example", "label": "站B", "category": "商城"},
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "site-a.example.log-20261210"), "w", encoding="utf-8") as fh:
                fh.write(f'198.51.100.77 - - [{t_rot}] "GET /rot/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
            with open(os.path.join(tmpdir, "site-a.example.log"), "w", encoding="utf-8") as fh:
                fh.write(f'198.51.100.77 - - [{t_act}] "GET /act/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')

            with open(os.path.join(tmpdir, "site-b.example.log"), "w", encoding="utf-8") as fh:
                for i in range(10):
                    fh.write(f'198.51.100.99 - - [{t_act}] "GET /pad/{i}/long-padding-url-for-truncation HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
                fh.write(f'198.51.100.77 - - [{t_act}] "GET /b-hit/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')

            with mock.patch.object(lm, "CROSS_SITE_TAIL_BYTES", 300):
                cross = lm.query_ip_cross_site("198.51.100.77", tmpdir, sites, now_bjt=now_bjt)
            self.assertEqual(cross["window"], "24h")
            self.assertEqual(cross["window_label"], "过去 24 小时")
            self.assertEqual(cross["sites_hit"], 2)
            self.assertEqual(cross["total_hits"], 3)
            self.assertIn("site-b.example", cross["truncated_sites"])
            self.assertNotIn("site-a.example", cross["truncated_sites"])

    def test_health_sentinel_5xx_across_rotated_and_active_logs(self) -> None:
        now_bjt = dt.datetime(2026, 12, 10, 8, 5, 0, tzinfo=rep.BJT)
        t_pre = (now_bjt - dt.timedelta(minutes=7)).strftime("%d/%b/%Y:%H:%M:%S +0800")
        t_post = (now_bjt - dt.timedelta(minutes=3)).strftime("%d/%b/%Y:%H:%M:%S +0800")
        sites = [{"domain": "site-a.example", "label": "站A", "category": "主站"}]
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "site-a.example.log-20261210"), "w", encoding="utf-8") as fh:
                for i in range(3):
                    fh.write(f'198.51.100.10 - - [{t_pre}] "GET /p/{i} HTTP/2.0" 502 512 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
            with open(os.path.join(tmpdir, "site-a.example.log"), "w", encoding="utf-8") as fh:
                for i in range(2):
                    fh.write(f'198.51.100.10 - - [{t_post}] "GET /q/{i} HTTP/2.0" 502 512 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')

            findings = sentinel.check_sites_health(
                log_dir=tmpdir,
                sites=sites,
                window_minutes=15,
                threshold_5xx=5,
                stale_hours=6.0,
                now_bjt=now_bjt,
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["kind"], "5xx_spike")
            self.assertIn("出现 5 次非扫描 5xx 错误", findings[0]["summary"])

    def test_mixed_offsets_live_monitor_query_monotonic(self) -> None:
        now_bjt = dt.datetime(2026, 12, 10, 0, 20, 0, tzinfo=rep.BJT)
        with tempfile.TemporaryDirectory() as tmpdir:
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=os.path.join(tmpdir, "c.db"))
            with open(os.path.join(tmpdir, "example.com.log"), "w", encoding="utf-8") as fh:
                fh.write('198.51.100.10 - - [09/Dec/2026:16:05:00 +0000] "GET /utc-line/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
                fh.write('198.51.100.11 - - [10/Dec/2026:00:15:00 +0800] "GET /bjt-line/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
            res = lm.query_live_data(
                domain="example.com",
                window_key="30m",
                category_filter="all",
                log_dir=tmpdir,
                intel_svc=svc,
                auto_deep_check=False,
                now_bjt=now_bjt,
            )
            self.assertEqual(res["counts"]["human_ips"], 2)
            self.assertEqual(res["counts"]["human_hits"], 2)
            by_ip = {s["ip"]: s for s in res["sessions"]}
            self.assertEqual(by_ip["198.51.100.10"]["last_time"], "00:05:00")
            self.assertEqual(by_ip["198.51.100.11"]["last_time"], "00:15:00")
            svc.close()

    def test_no_duplicate_datacenter_badge_css_wrap_and_memory_bounds(self) -> None:
        self.assertEqual(
            lm.evaluate_cleanliness({"deep_checked": False, "is_datacenter": True}),
            ("warn", "离线初判·机房"),
        )
        self.assertEqual(
            lm.evaluate_cleanliness({"deep_checked": True, "risk_score": None, "is_datacenter": True}),
            ("warn", "机房特征·未评分"),
        )
        self.assertEqual(
            lm.evaluate_cleanliness({"deep_checked": True, "risk_score": 20, "is_datacenter": True}),
            ("warn", "机房 IP (20分)"),
        )
        dec = lm.IpIntelService._decorate({"ip": "198.51.100.70", "is_datacenter": True})
        self.assertEqual(dec["ip_type"], "数据中心/云")
        self.assertEqual(dec["ip_type_code"], "datacenter")

        html_doc = lm.render_live_ui_html(msd.DEFAULT_SITES)
        self.assertIn('data-win="24h">过去 24 小时</button>', html_doc)
        self.assertNotIn('data-win="today"', html_doc)
        self.assertIn("min-width:170px; max-width:265px;", html_doc)
        self.assertIn(".path-url { overflow-wrap:break-word; word-break:break-word; font-size:12px; }", html_doc)
        self.assertNotIn(".path-url { overflow-wrap:anywhere", html_doc)
        self.assertIn("white-space:normal; word-break:keep-all;", html_doc)

        # Verify truncated_sites notice appears across both branches of showManualResult
        sm_idx = html_doc.find("function showManualResult")
        self.assertGreater(sm_idx, -1)
        sm_block = html_doc[sm_idx : sm_idx + 1800]
        self.assertIn("cross.truncated_sites", sm_block)
        self.assertGreaterEqual(sm_block.count("' + tn"), 2)

        # Verify naive now_bjt handling in query_live_data and query_ip_cross_site
        naive_now = dt.datetime(2026, 12, 10, 12, 0, 0)
        with tempfile.TemporaryDirectory() as tmpdir_naive:
            svc_naive = lm.IpIntelService(city_db="", asn_db="", cache_db=os.path.join(tmpdir_naive, "n.db"))
            with open(os.path.join(tmpdir_naive, "example.com.log"), "w", encoding="utf-8") as fh:
                fh.write('198.51.100.51 - - [10/Dec/2026:11:50:00 +0800] "GET /products/naive/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
            naive_res = lm.query_live_data(
                domain="example.com",
                window_key="24h",
                category_filter="all",
                log_dir=tmpdir_naive,
                intel_svc=svc_naive,
                auto_deep_check=False,
                now_bjt=naive_now,
            )
            self.assertEqual(naive_res["counts"]["human_ips"], 1)
            naive_cross = lm.query_ip_cross_site(
                "198.51.100.51",
                tmpdir_naive,
                [{"domain": "example.com", "label": "主站", "category": "主站"}],
                now_bjt=naive_now,
            )
            self.assertEqual(naive_cross["total_hits"], 1)
            svc_naive.close()

        now_bjt = dt.datetime(2026, 12, 10, 12, 0, 0, tzinfo=rep.BJT)
        with tempfile.TemporaryDirectory() as tmpdir:
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=os.path.join(tmpdir, "cache.db"))
            log_path = os.path.join(tmpdir, "example.com.log")
            with open(log_path, "w", encoding="utf-8") as fh:
                for i in range(220):
                    ts = (now_bjt - dt.timedelta(seconds=220 - i)).strftime("%d/%b/%Y:%H:%M:%S +0800")
                    fh.write(f'198.51.100.50 - - [{ts}] "GET /products/item-{i}/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')

            res = lm.query_live_data(
                domain="example.com",
                window_key="30m",
                category_filter="all",
                log_dir=tmpdir,
                intel_svc=svc,
                auto_deep_check=False,
                now_bjt=now_bjt,
            )
            self.assertEqual(len(res["events"]), 150)
            self.assertEqual(res["sessions"][0]["hits"], 220)
            self.assertEqual(len(res["sessions"][0]["trail"]), 25)
            self.assertEqual(res["sessions"][0]["latest_path"], "/products/item-219/")

    def test_js_byte_budget_and_node_check(self) -> None:
        live_html = lm.render_live_ui_html(msd.DEFAULT_SITES, portal_domain="analytics.example.com")
        portal_html = msd.render_portal_index([], "2026-12-10 00:00", portal_domain="analytics.example.com")
        node_bin = shutil.which("node")
        for html_doc, max_bytes in ((live_html, 36000), (portal_html, 501)):
            m = re.search(r"<script[^>]*>(.*?)</script>", html_doc, re.S)
            self.assertIsNotNone(m)
            js_code = m.group(1)
            self.assertLessEqual(len(js_code.encode("utf-8")), max_bytes)
            if node_bin:
                with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".js", delete=False) as tf:
                    tf.write(js_code)
                    js_path = tf.name
                try:
                    proc = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True, check=False)
                    self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                finally:
                    os.unlink(js_path)

    def test_v130_per_site_rules_and_multilingual_locale_stripping(self) -> None:
        self.assertEqual(rep.strip_locale_prefix("/ru/product/camera-1/"), "/product/camera-1/")
        self.assertEqual(rep.strip_locale_prefix("/zh-cn/quote/"), "/quote/")
        pp, ck = msd.get_site_rules("example.com")
        self.assertTrue(rep.is_product_content_path("/ru/product/camera-1/", prefixes=pp))
        self.assertTrue(rep.is_high_intent_path("/es/contact-us/", keywords=ck))
        pp_shop, _ck_shop = msd.get_site_rules("shop.example.com")
        self.assertTrue(rep.is_product_content_path("/ar/catalog/item-1/", prefixes=pp_shop))

    def test_v130_full_window_high_intent_pagination_filters_and_csv(self) -> None:
        now_bjt = dt.datetime.now(rep.BJT).replace(microsecond=0)
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_db = os.path.join(tmpdir, "cache.db")
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=cache_db)
            try:
                early_ip = "203.0.113.1"
                dc_ip = "203.0.113.2"
                zh_ip = "203.0.113.3"
                svc.save_cache(early_ip, {"ip": early_ip, "country_code": "RU", "country": "俄罗斯", "city": "Moscow", "is_datacenter": False, "deep_checked": True, "risk_score": 0, "rdap_country": "RU", "timezone": "Europe/Moscow"})
                svc.save_cache(dc_ip, {"ip": dc_ip, "country_code": "US", "country": "美国", "city": "Ashburn", "is_datacenter": True, "deep_checked": True, "risk_score": 75, "org": "Amazon AWS"})
                svc.save_cache(zh_ip, {"ip": zh_ip, "country_code": "CN", "country": "中国", "city": "Shenzhen", "is_datacenter": False, "deep_checked": True, "risk_score": 0})

                log_path = os.path.join(tmpdir, "example.com.log")
                with open(log_path, "w", encoding="utf-8") as fh:
                    t0 = (now_bjt - dt.timedelta(hours=20)).strftime("%d/%b/%Y:%H:%M:%S +0800")
                    fh.write(f'{early_ip} - - [{t0}] "GET /ru/product/item-pro/ HTTP/2.0" 200 10000 "https://www.google.com/" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "ru-RU,ru;q=0.9" "cross-site" "navigate"\n')
                    fh.write(f'{early_ip} - - [{t0}] "GET /ru/quote/ HTTP/2.0" 200 10000 "https://example.com/ru/product/item-pro/" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "ru-RU,ru;q=0.9" "same-origin" "navigate"\n')
                    t1 = (now_bjt - dt.timedelta(hours=2)).strftime("%d/%b/%Y:%H:%M:%S +0800")
                    fh.write(f'{dc_ip} - - [{t1}] "GET /=CMD_PROBE HTTP/2.0" 200 5000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "en-US" "none" "navigate"\n')
                    for k in range(5):
                        tzh = (now_bjt - dt.timedelta(minutes=30 - k)).strftime("%d/%b/%Y:%H:%M:%S +0800")
                        fh.write(f'{zh_ip} - - [{tzh}] "GET /page-{k}/ HTTP/2.0" 200 8000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "zh-CN,zh;q=0.9" "none" "navigate"\n')
                    for i in range(4, 166):
                        ti = (now_bjt - dt.timedelta(seconds=200 - i)).strftime("%d/%b/%Y:%H:%M:%S +0800")
                        fh.write(f'198.51.100.{i % 250 + 1} - - [{ti}] "GET /blog/post-{i}/ HTTP/2.0" 200 4000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "en-US" "none" "navigate"\n')

                res_hi = lm.query_live_data(
                    "example.com", "24h", "high_intent", tmpdir, svc,
                    auto_deep_check=False, now_bjt=now_bjt, sort_by="intent",
                )
                self.assertEqual(res_hi["counts"]["high_intent_ips"], 2)
                self.assertEqual(res_hi["sessions"][0]["ip"], early_ip)
                self.assertEqual({s["ip"] for s in res_hi["sessions"]}, {early_ip, zh_ip})

                res_p1 = lm.query_live_data(
                    "example.com", "24h", "all", tmpdir, svc,
                    auto_deep_check=False, now_bjt=now_bjt, page=1, page_size=50, sort_by="pv",
                )
                self.assertEqual(len(res_p1["sessions"]), 50)
                self.assertEqual(res_p1["sessions"][0]["ip"], zh_ip)
                self.assertEqual(res_p1["pagination"]["total_sessions"], 165)
                self.assertEqual(res_p1["pagination"]["total_pages"], 4)

                res_no_zh = lm.query_live_data(
                    "example.com", "24h", "all", tmpdir, svc,
                    auto_deep_check=False, now_bjt=now_bjt, lang_filter="exclude_zh", hide_disguised=True,
                    return_all_sessions=True,
                )
                ips_no_zh = {s["ip"] for s in res_no_zh["sessions"]}
                self.assertNotIn(zh_ip, ips_no_zh)
                self.assertNotIn(dc_ip, ips_no_zh)
                self.assertIn(early_ip, ips_no_zh)

                self.assertEqual(lm._csv_safe_cell("=SUM(1,1)"), "'=SUM(1,1)")
                self.assertEqual(lm._csv_safe_cell("-"), "-")

                handler_cls = lm.create_handler(tmpdir, svc, msd.DEFAULT_SITES, trends_db=os.path.join(tmpdir, "trends.db"))
                srv = lm.BoundedThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
                port = srv.server_address[1]
                th = threading.Thread(target=srv.serve_forever, daemon=True)
                th.start()
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/live/api/export.csv?site=example.com&window=24h&category=all", timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        raw_csv = resp.read()
                        self.assertTrue(raw_csv.startswith(b"\xef\xbb\xbf"))
                        csv_text = raw_csv.decode("utf-8-sig")
                        self.assertIn(early_ip, csv_text)
                finally:
                    srv.shutdown()
                    srv.server_close()
            finally:
                svc.close()

    def test_v130_daily_trends_sqlite_archive_and_http_api(self) -> None:
        now_bjt = dt.datetime(2026, 12, 10, 12, 0, 0, tzinfo=rep.BJT)
        with tempfile.TemporaryDirectory() as tmpdir:
            trends_db = os.path.join(tmpdir, "daily_trends.db")
            log_path = os.path.join(tmpdir, "example.com.log")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write('198.51.100.10 - - [08/Dec/2026:10:00:00 +0800] "GET /products/p1/ HTTP/2.0" 200 5000 "https://chatgpt.com/" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "en-US" "cross-site" "navigate"\n')
                fh.write('198.51.100.10 - - [08/Dec/2026:10:01:00 +0800] "GET /quote/ HTTP/2.0" 200 5000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "en-US" "same-origin" "navigate"\n')
                fh.write('198.51.100.11 - - [09/Dec/2026:11:00:00 +0800] "GET /products/p2/ HTTP/2.0" 200 5000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "ru-RU" "none" "navigate"\n')

            geo = rep.GeoLookup(None)
            res = msd.analyze_site_single_pass("example.com", log_path, now_bjt, set(rep.DEFAULT_INTERNAL_IPS), geo)
            saved = msd.upsert_daily_site_stats(trends_db, res["daily_records"])
            self.assertEqual(saved, 2)

            conn = sqlite3.connect(trends_db)
            try:
                self.assertEqual(str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower(), "delete")
            finally:
                conn.close()

            rows = msd.query_daily_site_stats(trends_db, domain="example.com", days=30, ref_date_bjt=now_bjt.date())
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["high_intent_ips"], 1)

            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=os.path.join(tmpdir, "cache.db"))
            handler_cls = lm.create_handler(tmpdir, svc, msd.DEFAULT_SITES, trends_db=trends_db)
            srv = lm.BoundedThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/live/api/trends?site=all&days=30", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    payload = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(payload["domain"], "all")
                    self.assertGreaterEqual(payload["summary"]["total_high_intent"], 1)
            finally:
                srv.shutdown()
                srv.server_close()
                svc.close()

    def test_v130_sentinel_overseas_lead_alerts_and_webhook(self) -> None:
        now_bjt = dt.datetime(2026, 12, 10, 15, 0, 0, tzinfo=rep.BJT)
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_db = os.path.join(tmpdir, "cache.db")
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=cache_db)
            svc.save_cache("203.0.113.10", {"ip": "203.0.113.10", "country_code": "RU", "country": "俄罗斯", "city": "Moscow", "is_datacenter": False, "deep_checked": True, "risk_score": 0, "timezone": "Europe/Moscow"})
            svc.save_cache("203.0.113.11", {"ip": "203.0.113.11", "country_code": "SA", "country": "沙特阿拉伯", "city": "Riyadh", "is_datacenter": False, "deep_checked": True, "risk_score": 0, "timezone": "Asia/Riyadh"})
            svc.save_cache("203.0.113.12", {"ip": "203.0.113.12", "country_code": "US", "country": "美国", "city": "Ashburn", "is_datacenter": True, "deep_checked": True, "risk_score": 80, "org": "Amazon AWS"})
            svc.save_cache("203.0.113.13", {"ip": "203.0.113.13", "country_code": "CN", "country": "中国", "city": "Shenzhen", "is_datacenter": False, "deep_checked": True, "risk_score": 0})
            svc.save_cache("203.0.113.14", {"ip": "203.0.113.14", "country_code": "DE", "country": "德国", "city": "Berlin", "is_datacenter": False, "deep_checked": True, "risk_score": 0})
            svc.close()

            ts = (now_bjt - dt.timedelta(minutes=5)).strftime("%d/%b/%Y:%H:%M:%S +0800")
            log_path = os.path.join(tmpdir, "example.com.log")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write(f'203.0.113.10 - - [{ts}] "GET /ru/quote/ HTTP/2.0" 200 12000 "https://www.google.com/" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "ru-RU,ru;q=0.9" "cross-site" "navigate"\n')
                for idx in (1, 2, 3):
                    fh.write(f'203.0.113.11 - - [{ts}] "GET /products/model-{idx}/ HTTP/2.0" 200 12000 "https://www.google.com/" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "ar-SA,ar;q=0.9" "same-origin" "navigate"\n')
                fh.write(f'203.0.113.12 - - [{ts}] "GET /quote/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "en-US" "none" "navigate"\n')
                fh.write(f'203.0.113.13 - - [{ts}] "GET /quote/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "en-US" "none" "navigate"\n')
                fh.write(f'203.0.113.14 - - [{ts}] "GET /quote/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "zh-CN,zh;q=0.9" "none" "navigate"\n')
                fh.write(f'203.0.113.15 - - [{ts}] "GET /quote/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "-" "-" "-"\n')

            os.utime(log_path, (now_bjt.timestamp(), now_bjt.timestamp()))
            sites_sub = [s for s in msd.DEFAULT_SITES if s["domain"] == "example.com"]
            findings, leads = sentinel.scan_sites_health_and_leads(
                log_dir=tmpdir,
                sites=sites_sub,
                now_bjt=now_bjt,
                collect_leads=True,
                city_db="",
                asn_db="",
                cache_db=cache_db,
            )
            self.assertEqual(findings, [])
            self.assertEqual({l["ip"] for l in leads}, {"203.0.113.10", "203.0.113.11"})

            subj, body = sentinel.render_lead_alert_email(leads, now_bjt)
            self.assertIn("高意向海外买家提醒", subj)
            self.assertIn("203.0.113.10", body)

            with self.assertRaises(ValueError):
                sentinel.send_lead_webhook("http://hooks.example.com/leads", leads, now_bjt)

    def test_v131_channel_filter_alignment_and_aliases(self) -> None:
        html_doc = lm.render_live_ui_html(msd.DEFAULT_SITES)
        self.assertIn('value="Social &amp; Messaging"', html_doc)
        self.assertIn('value="External Referral"', html_doc)
        self.assertNotIn('value="Social"', html_doc)
        self.assertNotIn('value="Referral"', html_doc)

        now_bjt = dt.datetime.now(rep.BJT).replace(microsecond=0)
        ts = (now_bjt - dt.timedelta(minutes=5)).strftime("%d/%b/%Y:%H:%M:%S +0800")
        with tempfile.TemporaryDirectory() as tmpdir:
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=os.path.join(tmpdir, "cache.db"))
            try:
                log_path = os.path.join(tmpdir, "example.com.log")
                with open(log_path, "w", encoding="utf-8") as fh:
                    fh.write(f'198.51.100.1 - - [{ts}] "GET /products/a/ HTTP/2.0" 200 10000 "https://l.facebook.com/l.php" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
                    fh.write(f'198.51.100.2 - - [{ts}] "GET /products/b/ HTTP/2.0" 200 10000 "https://partner.example.org/p" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
                    fh.write(f'198.51.100.3 - - [{ts}] "GET /products/c/ HTTP/2.0" 200 10000 "https://www.google.com/" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')

                for ch_query, expected_ip in (
                    ("Social & Messaging", "198.51.100.1"),
                    ("Social", "198.51.100.1"),
                    ("External Referral", "198.51.100.2"),
                    ("Referral", "198.51.100.2"),
                ):
                    res = lm.query_live_data(
                        "example.com", "30m", "all", tmpdir, svc,
                        auto_deep_check=False, now_bjt=now_bjt, channel_filter=ch_query,
                    )
                    self.assertEqual([s["ip"] for s in res["sessions"]], [expected_ip], msg=f"channel={ch_query}")
            finally:
                svc.close()

    def test_v131_shared_snapshot_multi_tab_intel_refresh_and_on_demand_events(self) -> None:
        now_bjt = dt.datetime.now(rep.BJT).replace(microsecond=0)
        ts = (now_bjt - dt.timedelta(minutes=5)).strftime("%d/%b/%Y:%H:%M:%S +0800")
        with tempfile.TemporaryDirectory() as tmpdir:
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=os.path.join(tmpdir, "cache.db"))
            log_path = os.path.join(tmpdir, "example.com.log")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write(f'198.51.100.20 - - [{ts}] "GET /products/p1/ HTTP/2.0" 200 12000 "https://www.google.com/" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "en-US" "cross-site" "navigate"\n')
                fh.write(f'198.51.100.20 - - [{ts}] "GET /quote/ HTTP/2.0" 200 12000 "https://example.com/" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "en-US" "same-origin" "navigate"\n')
                fh.write(f'198.51.100.21 - - [{ts}] "GET /robots.txt HTTP/2.0" 200 400 "-" "Mozilla/5.0 (compatible; GPTBot/1.3)"\n')
                fh.write(f'198.51.100.22 - - [{ts}] "GET /.env HTTP/2.0" 403 400 "-" "Mozilla/5.0"\n')

            sites = [s for s in msd.DEFAULT_SITES if s["domain"] == "example.com"]
            handler_cls = lm.create_handler(tmpdir, svc, sites, trends_db=os.path.join(tmpdir, "t.db"))
            srv = lm.BoundedThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            orig_tail = rep.tail_log_files_since
            tail_calls = {"n": 0}

            def counting_tail(*args, **kwargs):
                tail_calls["n"] += 1
                return orig_tail(*args, **kwargs)

            try:
                with mock.patch.object(svc, "schedule_background_check"), mock.patch.object(
                    rep, "tail_log_files_since", side_effect=counting_tail
                ):
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/live/api/live?site=example.com&window=24h&category=all&include_events=0",
                        timeout=5,
                    ) as resp:
                        body_all = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(body_all["events"], [])
                    self.assertEqual(body_all["pagination"]["total_sessions"], 3)
                    self.assertEqual(tail_calls["n"], 1)

                    # Switching tabs reuses the SAME (domain, window) snapshot with ZERO extra log scans
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/live/api/live?site=example.com&window=24h&category=official_bot&include_events=1",
                        timeout=5,
                    ) as resp:
                        body_bot = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(tail_calls["n"], 1)
                    self.assertEqual([s["ip"] for s in body_bot["sessions"]], ["198.51.100.21"])
                    self.assertEqual(len(body_bot["events"]), 1)

                    # Advancing intel_svc.version refreshes intel in RAM immediately on cached 24h snapshot
                    svc.save_cache(
                        "198.51.100.20",
                        {
                            "ip": "198.51.100.20",
                            "country": "德国",
                            "country_code": "DE",
                            "city": "Berlin",
                            "timezone": "Europe/Berlin",
                            "is_datacenter": False,
                            "deep_checked": True,
                            "risk_score": 0,
                            "rdap_country": "DE",
                        },
                    )
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/live/api/live?site=example.com&window=24h&category=human&include_events=0",
                        timeout=5,
                    ) as resp:
                        body_human = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(tail_calls["n"], 1)
                    self.assertEqual(body_human["sessions"][0]["intel"]["country_code"], "DE")
                    self.assertEqual(body_human["sessions"][0]["intel"]["city"], "Berlin")
                    self.assertTrue(body_human["sessions"][0]["intel"]["deep_checked"])
            finally:
                srv.shutdown()
                srv.server_close()
                svc.close()

    def test_v131_ipinfo_lite_schema_reload_dc_keywords_tiered_ttl_and_batch_ipquery(self) -> None:
        # Tightened DC keywords: no false positives on generic ISP names containing "Cloud" or "Server"
        self.assertFalse(lm.is_datacenter_org_name("China Telecom Cloud Broadband"))
        self.assertFalse(lm.is_datacenter_org_name("Regional Access Server ISP"))
        self.assertTrue(lm.is_datacenter_org_name("Dedicated Server Hosting LLC"))
        self.assertTrue(lm.is_datacenter_org_name("Hetzner Online GmbH"))

        # IPinfo Lite flat schema extraction
        self.assertEqual(
            rep.extract_geo_from_record({"country_code": "DE", "country": "Germany", "asn": "AS3320", "as_name": "Deutsche Telekom"}),
            ("德国", "-"),
        )

        # OfflineGeoAsn prefers daily IPinfo Lite Country + ASN when present
        class FakeReader:
            def __init__(self, data):
                self._data = data
                self.closed = False

            def get(self, ip):
                return self._data.get(ip)

            def close(self):
                self.closed = True

        geo = lm.OfflineGeoAsn(city_db="", asn_db="")
        geo._city_reader = FakeReader({"198.51.100.5": {"country": {"iso_code": "US", "names": {"zh-CN": "美国"}}, "city": {"names": {"en": "OldCity"}}}})
        geo._asn_reader = FakeReader({"198.51.100.5": {"autonomous_system_number": 1234, "autonomous_system_organization": "Old ASN"}})
        geo._ipinfo_reader = FakeReader({"198.51.100.5": {"country_code": "DE", "country": "Germany", "asn": "AS3320", "as_name": "Deutsche Telekom AG"}})
        info = geo.lookup("198.51.100.5")
        self.assertEqual(info["country_code"], "DE")
        self.assertEqual(info["country"], "德国")
        self.assertEqual(info["asn"], "AS3320")
        self.assertEqual(info["org"], "Deutsche Telekom AG")
        geo.close()

        # Batch ipquery prefetch for >=2 background IPs + city refinement + tiered 3d risk TTL + reload bump
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_db = os.path.join(tmpdir, "cache.db")
            svc = lm.IpIntelService(city_db="", asn_db="", cache_db=cache_db, force_cooldown_seconds=30.0)
            try:
                v0 = svc.version
                svc.reload_offline_dbs()
                self.assertEqual(svc.version, v0 + 1)

                # Tiered TTL: 4-day-old VPN record is treated as expired (3d TTL), 4-day-old clean record stays valid (7d TTL)
                four_days_ago = int(time.time()) - 4 * 86400
                conn = sqlite3.connect(cache_db)
                conn.execute(
                    "INSERT INTO ip_intel (ip, data_json, updated_at) VALUES (?, ?, ?)",
                    ("203.0.113.80", json.dumps({"ip": "203.0.113.80", "is_vpn": True, "deep_checked": True}), four_days_ago),
                )
                conn.execute(
                    "INSERT INTO ip_intel (ip, data_json, updated_at) VALUES (?, ?, ?)",
                    ("203.0.113.81", json.dumps({"ip": "203.0.113.81", "is_vpn": False, "deep_checked": True}), four_days_ago),
                )
                conn.commit()
                conn.close()
                self.assertIsNone(svc.get_cached("203.0.113.80"))
                self.assertIsNotNone(svc.get_cached("203.0.113.81"))

                # Batch prefetch via _run_bg_batch makes ONE ipquery call for 2 IPs
                batch_payload = [
                    {
                        "ip": "203.0.113.90",
                        "isp": {"asn": "AS3320", "org": "Deutsche Telekom", "isp": "Deutsche Telekom"},
                        "location": {"country": "Germany", "country_code": "DE", "city": "Frankfurt", "timezone": "Europe/Berlin"},
                        "risk": {"is_datacenter": False, "is_vpn": False, "is_proxy": False, "is_tor": False, "is_mobile": False, "risk_score": 0},
                    },
                    {
                        "ip": "203.0.113.91",
                        "isp": {"asn": "AS25019", "org": "Saudi Telecom", "isp": "STC"},
                        "location": {"country": "Saudi Arabia", "country_code": "SA", "city": "Riyadh", "timezone": "Asia/Riyadh"},
                        "risk": {"is_datacenter": False, "is_vpn": False, "is_proxy": False, "is_tor": False, "is_mobile": True, "risk_score": 0},
                    },
                ]
                seen_urls: list[str] = []

                def fake_get(url, timeout=5.0):
                    seen_urls.append(url)
                    if "api.ipquery.io/203.0.113.90,203.0.113.91" in url:
                        return batch_payload
                    if "rdap.org/ip/203.0.113.90" in url:
                        return {"country": "DE", "name": "DTAG"}
                    if "rdap.org/ip/203.0.113.91" in url:
                        return {"country": "SA", "name": "STC"}
                    return None

                with mock.patch.object(lm, "is_valid_public_ip", return_value=True), mock.patch.object(
                    svc, "_http_get_json", side_effect=fake_get
                ):
                    svc._run_bg_batch([("203.0.113.90", False), ("203.0.113.91", False)])

                ipq_calls = [u for u in seen_urls if "api.ipquery.io" in u]
                self.assertEqual(len(ipq_calls), 1)
                self.assertEqual(svc.get_fast("203.0.113.90")["city"], "Frankfurt")
                self.assertEqual(svc.get_fast("203.0.113.91")["country"], "沙特阿拉伯")
            finally:
                svc.close()


if __name__ == "__main__":
    unittest.main()
