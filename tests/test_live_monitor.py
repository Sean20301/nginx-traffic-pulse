#!/usr/bin/env python3
"""Unit tests for src/live_monitor.py and src/health_sentinel.py."""

from __future__ import annotations

import datetime as dt
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest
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


if __name__ == "__main__":
    unittest.main()
