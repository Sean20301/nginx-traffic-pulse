#!/usr/bin/env python3
"""Unit tests for src/traffic_report.py, src/multi_site_dashboard.py, and src/config_loader.py."""

from __future__ import annotations

import contextlib
import datetime as dt
import gzip
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import src
from src import config_loader
from src import live_monitor as lm
from src import multi_site_dashboard as msd
from src import traffic_report as rep


class TestTrafficReport(unittest.TestCase):
    def test_config_loader_merges_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "site_name": "Acme Corp",
                        "paths": {"log_dir": "/custom/logs"},
                        "sites": [{"domain": "acme.example", "label": "Acme", "category": "主站"}],
                    },
                    fh,
                )
            loaded = config_loader.load_config(cfg_path)
            self.assertEqual(loaded["site_name"], "Acme Corp")
            self.assertEqual(loaded["paths"]["log_dir"], "/custom/logs")
            # Unspecified nested defaults preserved
            self.assertEqual(loaded["paths"]["geoip_city_db"], config_loader.DEFAULT_CONFIG["paths"]["geoip_city_db"])
            self.assertEqual(loaded["sites"][0]["domain"], "acme.example")

    def test_period_windows_bjt(self) -> None:
        ref = dt.date(2026, 12, 2)

        daily = rep.compute_period_window("daily", ref)
        self.assertEqual(daily.slug, "2026-12-01")
        self.assertEqual(daily.start_bjt, dt.datetime(2026, 12, 1, 0, 0, tzinfo=rep.BJT))
        self.assertEqual(daily.end_bjt, dt.datetime(2026, 12, 2, 0, 0, tzinfo=rep.BJT))
        self.assertEqual(daily.prev_start_bjt, dt.datetime(2026, 11, 30, 0, 0, tzinfo=rep.BJT))

        weekly = rep.compute_period_window("weekly", ref)
        self.assertEqual(weekly.slug, "2026-11-23_to_2026-11-29")
        self.assertEqual(weekly.start_bjt, dt.datetime(2026, 11, 23, 0, 0, tzinfo=rep.BJT))
        self.assertEqual(weekly.end_bjt, dt.datetime(2026, 11, 30, 0, 0, tzinfo=rep.BJT))

        monthly = rep.compute_period_window("monthly", ref)
        self.assertEqual(monthly.slug, "2026-11")
        self.assertEqual(monthly.start_bjt, dt.datetime(2026, 11, 1, 0, 0, tzinfo=rep.BJT))
        self.assertEqual(monthly.end_bjt, dt.datetime(2026, 12, 1, 0, 0, tzinfo=rep.BJT))
        self.assertEqual(monthly.prev_start_bjt, dt.datetime(2026, 10, 1, 0, 0, tzinfo=rep.BJT))

    def test_referer_classification(self) -> None:
        self.assertIsNone(rep.classify_referer("https://example.com/products/"))
        self.assertIsNone(rep.classify_referer("https://www.example.com/"))
        self.assertEqual(rep.classify_referer("-"), ("Direct", "Direct / No Referrer", "-"))
        self.assertEqual(
            rep.classify_referer("https://www.google.com/search?q=widgets"),
            ("Organic Search", "Google", "www.google.com"),
        )
        self.assertEqual(
            rep.classify_referer("https://yandex.ru/search/?text=widgets"),
            ("Organic Search", "Yandex", "yandex.ru"),
        )
        self.assertEqual(
            rep.classify_referer("https://chatgpt.com/c/12345"),
            ("AI Search & Assistants", "ChatGPT", "chatgpt.com"),
        )
        self.assertEqual(
            rep.classify_referer("https://www.perplexity.ai/search/widgets"),
            ("AI Search & Assistants", "Perplexity", "www.perplexity.ai"),
        )
        self.assertEqual(
            rep.classify_referer("https://l.facebook.com/l.php?u=test"),
            ("Social & Messaging", "Facebook", "l.facebook.com"),
        )
        self.assertEqual(
            rep.classify_referer("https://www.tradeforum.example/thread/1"),
            ("External Referral", "tradeforum.example", "tradeforum.example"),
        )

    def test_device_and_os_classification(self) -> None:
        self.assertEqual(
            rep.classify_device_and_os(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1"
            ),
            ("Mobile", "iOS"),
        )
        self.assertEqual(
            rep.classify_device_and_os(
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36"
            ),
            ("Mobile", "Android"),
        )
        self.assertEqual(
            rep.classify_device_and_os(
                "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1"
            ),
            ("Tablet", "iOS"),
        )
        self.assertEqual(
            rep.classify_device_and_os(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
            ),
            ("Desktop", "Windows"),
        )

    def test_log_analysis_and_timezone_boundary(self) -> None:
        lines = [
            '192.0.2.1 - - [30/Nov/2026:15:55:00 +0000] "GET / HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"',
            '198.51.100.8 - - [30/Nov/2026:16:05:00 +0000] "GET /products/model-x/ HTTP/2.0" 200 25000 "https://www.google.com/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile/15E148 Safari/604.1"',
            '198.51.100.8 - - [30/Nov/2026:16:06:00 +0000] "GET /quote/ HTTP/2.0" 200 18000 "https://example.com/products/model-x/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile/15E148 Safari/604.1"',
            '198.51.100.8 - - [30/Nov/2026:16:07:00 +0000] "GET /api/v1/items/1001/spec-sheet HTTP/2.0" 200 68000 "https://example.com/products/model-x/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile/15E148 Safari/604.1"',
            '203.0.113.9 - - [01/Dec/2026:05:10:00 +0000] "GET /docs/quickstart/ HTTP/2.0" 200 31000 "https://chatgpt.com/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36"',
            '127.0.0.1 - - [01/Dec/2026:06:00:00 +0000] "POST /wp-cron.php HTTP/1.1" 200 10 "-" "HealthCheck/1.0"',
            '198.51.100.66 - - [01/Dec/2026:07:00:00 +0000] "GET /products/model-x/ HTTP/2.0" 200 24000 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"',
            '198.51.100.67 - - [01/Dec/2026:07:05:00 +0000] "GET /robots.txt HTTP/2.0" 403 273 "-" "Mozilla/5.0; compatible; OAI-SearchBot/1.0"',
            '203.0.113.50 - - [01/Dec/2026:08:00:00 +0000] "POST /wp-login.php HTTP/2.0" 200 2500 "-" "Mozilla/5.0 (Windows NT 10.0)"',
            '203.0.113.51 - - [01/Dec/2026:08:05:00 +0000] "GET /shell.php HTTP/2.0" 404 1200 "-" "Hello from Palo Alto Networks Cortex-Xpanse"',
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            gz_path = os.path.join(tmpdir, "example.com.log-20261130.gz")
            log_path = os.path.join(tmpdir, "example.com.log")
            with gzip.open(gz_path, "wt", encoding="utf-8") as fh:
                fh.write("\n".join(lines[:2]) + "\n")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines[2:]) + "\n")

            discovered = rep.discover_log_files(log_path)
            self.assertEqual(len(discovered), 2)

            win = rep.compute_period_window("daily", dt.date(2026, 12, 2))
            cur, prev = rep.analyze_logs(discovered, win, set(rep.DEFAULT_INTERNAL_IPS))

            self.assertEqual(prev["human_pv"], 1)
            self.assertEqual(len(prev["human_ips"]), 1)

            self.assertEqual(cur["human_pv"], 3)
            self.assertEqual(cur["human_ips"], {"198.51.100.8", "203.0.113.9"})
            self.assertEqual(len(cur["devices_ips"]["Mobile"]), 1)
            self.assertEqual(len(cur["devices_ips"]["Desktop"]), 1)
            self.assertEqual(cur["channels_hits"]["Organic Search"], 1)
            self.assertEqual(cur["channels_hits"]["AI Search & Assistants"], 1)
            self.assertEqual(cur["spec_sheet_downloads"], 1)
            self.assertEqual(cur["scanner_hits"], 2)
            self.assertEqual(cur["scanner_wp_login"], 1)
            self.assertEqual(cur["internal_skipped"], 1)
            self.assertEqual(cur["official_crawlers"]["Googlebot"]["200"], 1)
            self.assertEqual(cur["official_crawlers"]["OAI-SearchBot"]["403"], 1)
            self.assertEqual(len(cur["cleaned_human_lines"]), 3)

            geo = rep.GeoLookup(None)
            subject, body = rep.render_email_html(
                window=win,
                cur=cur,
                prev=prev,
                geo=geo,
                wp_inquiries=2,
                has_goaccess_attachment=False,
                is_test=True,
                site_name="Example Corp",
            )
            self.assertIn("[TEST]", subject)
            self.assertIn("[Example Corp]", subject)
            self.assertIn("2 IP", subject)
            self.assertIn("3 PV", subject)
            self.assertIn("OAI-SearchBot", body)
            self.assertIn("异常告警", body)
            self.assertIn("198.51.100.8", body)
            self.assertIn("2 单（数据库实查）", body)

    def test_geo_record_extraction(self) -> None:
        std_rec = {
            "country": {"iso_code": "US", "names": {"en": "United States", "zh-CN": "美国"}},
            "city": {"names": {"en": "Los Angeles", "zh-CN": "洛杉矶"}},
        }
        self.assertEqual(rep.extract_geo_from_record(std_rec), ("美国", "洛杉矶"))

        en_only_rec = {
            "country": {"iso_code": "GH", "names": {"en": "Ghana"}},
            "city": {"names": {"en": "Accra"}},
        }
        self.assertEqual(rep.extract_geo_from_record(en_only_rec), ("Ghana", "Accra"))

        custom_rec = {
            "country": {"country": "中国", "province": "江苏", "city": "南京"},
        }
        self.assertEqual(rep.extract_geo_from_record(custom_rec), ("中国", "南京"))
        self.assertEqual(rep.extract_geo_from_record(None), ("Unknown", "-"))

    def test_goaccess_chinese_env_and_custom_site_hosts(self) -> None:
        env = rep.build_goaccess_env("zh_CN.UTF-8")
        self.assertEqual(env["LANG"], "zh_CN.UTF-8")
        self.assertEqual(env["LC_ALL"], "zh_CN.UTF-8")
        self.assertEqual(env["LANGUAGE"], "zh_CN:zh")

        self.assertIsNone(
            rep.classify_referer("https://shop.example.com/product/1", site_hosts={"shop.example.com"})
        )
        self.assertEqual(
            rep.classify_referer("https://partner.example.org/", site_hosts={"shop.example.com"}),
            ("External Referral", "partner.example.org", "partner.example.org"),
        )

    def test_load_smtp_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_file = os.path.join(tmpdir, "smtp.env")
            with open(cfg_file, "w", encoding="utf-8") as fh:
                fh.write("# comment\nSMTP_HOST=smtp.example.com\nSMTP_PORT_STARTTLS: 587\nFROM_NAME='Traffic Pulse'\n")
            cfg = rep.load_smtp_config(cfg_file)
            self.assertEqual(cfg["SMTP_HOST"], "smtp.example.com")
            self.assertEqual(cfg["SMTP_PORT_STARTTLS"], "587")
            self.assertEqual(cfg["FROM_NAME"], "Traffic Pulse")

    def test_spoofed_crawler_probes_do_not_trigger_alerts(self) -> None:
        lines = [
            '198.51.100.1 - - [29/Nov/2026:10:00:00 +0000] "GET /products/model-x/ HTTP/2.0" 200 24000 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"',
            '198.51.100.2 - - [29/Nov/2026:10:05:00 +0000] "GET / HTTP/2.0" 200 24000 "-" "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.3; +https://openai.com/gptbot)"',
            '198.51.100.2 - - [29/Nov/2026:10:06:00 +0000] "GET /llms.txt HTTP/2.0" 200 5000 "-" "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)"',
            '203.0.113.10 - - [29/Nov/2026:14:39:20 +0000] "GET / HTTP/2.0" 200 24000 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"',
            '203.0.113.10 - - [29/Nov/2026:14:39:25 +0000] "POST /cgi-bin/php-cgi.exe?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input HTTP/2.0" 403 1817 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"',
            '203.0.113.10 - - [29/Nov/2026:14:39:26 +0000] "POST /index.php?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input HTTP/2.0" 403 1817 "-" "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.4; +https://openai.com/gptbot"',
            '203.0.113.10 - - [29/Nov/2026:14:39:35 +0000] "GET /userfiles?path=../../../.env HTTP/2.0" 403 1817 "-" "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)"',
            '203.0.113.10 - - [29/Nov/2026:14:39:35 +0000] "GET /storage/logs/laravel.log HTTP/2.0" 403 146 "-" "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot"',
            '203.0.113.20 - - [24/Nov/2026:01:05:48 +0000] "GET /.git/config HTTP/2.0" 403 1817 "-" "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)"',
            '203.0.113.20 - - [24/Nov/2026:01:05:53 +0000] "GET /public/.env HTTP/2.0" 403 1817 "-" "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"',
            '203.0.113.20 - - [24/Nov/2026:01:05:53 +0000] "GET /%2eenv HTTP/2.0" 403 1817 "-" "Mozilla/5.0 (compatible; Claude-User/1.0; +claudebot@anthropic.com)"',
            '203.0.113.20 - - [24/Nov/2026:01:05:53 +0000] "GET /dashboard%2F.env HTTP/2.0" 403 1817 "-" "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)"',
            '203.0.113.20 - - [24/Nov/2026:01:05:53 +0000] "GET /actuator/heapdump HTTP/2.0" 403 1817 "-" "Mozilla/5.0 (compatible; GPTBot/1.3; +https://openai.com/gptbot)"',
            '203.0.113.20 - - [24/Nov/2026:01:05:54 +0000] "GET /.env.bak HTTP/2.0" 403 146 "-" "Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://openai.com/bot)"',
            '203.0.113.20 - - [24/Nov/2026:01:05:55 +0000] "GET /elmah.axd HTTP/2.0" 444 0 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"',
            '203.0.113.30 - - [25/Nov/2026:02:00:00 +0000] "GET / HTTP/2.0" 200 24000 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"',
            '203.0.113.30 - - [25/Nov/2026:02:00:05 +0000] "GET /products/ HTTP/2.0" 403 1817 "-" "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"',
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "example.com.log")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")

            win = rep.compute_period_window("weekly", dt.date(2026, 12, 2))
            cur, prev = rep.analyze_logs([log_path], win, set(rep.DEFAULT_INTERNAL_IPS))

            self.assertEqual(cur["official_crawlers"]["Googlebot"]["total"], 1)
            self.assertEqual(cur["official_crawlers"]["Googlebot"]["200"], 1)
            self.assertEqual(cur["official_crawlers"]["Googlebot"]["403"], 0)
            self.assertEqual(cur["official_crawlers"]["GPTBot"]["200"], 1)
            self.assertEqual(cur["official_crawlers"]["OAI-SearchBot"]["200"], 1)
            self.assertEqual(cur["official_crawlers"]["ClaudeBot"]["total"], 0)
            self.assertEqual(cur["official_crawlers"]["YandexBot"]["total"], 0)

            self.assertEqual(cur["spoofed_crawler_hits"], 14)
            self.assertEqual(cur["spoofed_crawler_ips"], {"203.0.113.10", "203.0.113.20", "203.0.113.30"})
            self.assertEqual(cur["scanner_hits"], 14)

            geo = rep.GeoLookup(None)
            _subj, body = rep.render_email_html(
                window=win,
                cur=cur,
                prev=prev,
                geo=geo,
                wp_inquiries=0,
                has_goaccess_attachment=False,
            )
            self.assertNotIn("爬虫状态码异常告警", body)
            self.assertIn("伪造官方爬虫 UA 扫描", body)
            self.assertIn("14", body)

    def test_real_crawler_403_still_alerts_with_sample_path_and_ip(self) -> None:
        lines = [
            '198.51.100.1 - - [01/Dec/2026:07:00:00 +0000] "GET /products/model-x/ HTTP/2.0" 403 1817 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"',
            '198.51.100.2 - - [01/Dec/2026:07:05:00 +0000] "GET /llms.txt HTTP/2.0" 429 120 "-" "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.3; +https://openai.com/gptbot)"',
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "example.com.log")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")

            win = rep.compute_period_window("daily", dt.date(2026, 12, 2))
            cur, prev = rep.analyze_logs([log_path], win, set(rep.DEFAULT_INTERNAL_IPS))

            self.assertEqual(cur["official_crawlers"]["Googlebot"]["403"], 1)
            self.assertEqual(cur["official_crawlers"]["GPTBot"]["429"], 1)
            self.assertEqual(cur["spoofed_crawler_hits"], 0)

            geo = rep.GeoLookup(None)
            _subj, body = rep.render_email_html(
                window=win,
                cur=cur,
                prev=prev,
                geo=geo,
                wp_inquiries=0,
                has_goaccess_attachment=False,
            )
            self.assertIn("爬虫状态码异常告警", body)
            self.assertIn("Googlebot [403] /products/model-x/ (198.51.100.1)", body)
            self.assertIn("GPTBot [429] /llms.txt (198.51.100.2)", body)

    def test_multi_site_dashboard_prioritizes_scanner_over_crawler_ua(self) -> None:
        lines = [
            '203.0.113.20 - - [02/Dec/2026:01:05:53 +0000] "GET /public/.env HTTP/2.0" 403 1817 "-" "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"',
            '198.51.100.1 - - [02/Dec/2026:01:10:00 +0000] "GET / HTTP/2.0" 200 24000 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"',
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "example.com.log")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")

            geo = rep.GeoLookup(None)
            now_bjt = dt.datetime(2026, 12, 2, 11, 0, 0, tzinfo=rep.BJT)
            res = msd.analyze_site_single_pass(
                domain="example.com",
                log_path=log_path,
                now_bjt=now_bjt,
                internal_ips=set(rep.DEFAULT_INTERNAL_IPS),
                geo=geo,
            )
            self.assertEqual(res["buckets"]["today"]["scanner_hits"], 1)
            self.assertEqual(res["buckets"]["today"]["bot_hits"], 1)

    def test_live_monitor_classifies_spoofed_crawler_probe_as_scanner(self) -> None:
        spoof_entry = rep.parse_log_line(
            '203.0.113.10 - - [02/Dec/2026:01:05:53 +0000] "GET /userfiles?path=../../../.env HTTP/2.0" 403 1817 "-" "Mozilla/5.0 (compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)"'
        )
        real_entry = rep.parse_log_line(
            '198.51.100.1 - - [02/Dec/2026:01:10:00 +0000] "GET / HTTP/2.0" 200 24000 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"'
        )
        self.assertIsNotNone(spoof_entry)
        self.assertIsNotNone(real_entry)
        self.assertEqual(
            lm.classify_live_entry(spoof_entry, set(rep.DEFAULT_INTERNAL_IPS)),
            ("scanner", "伪造官方爬虫 UA 扫描"),
        )
        self.assertEqual(
            lm.classify_live_entry(real_entry, set(rep.DEFAULT_INTERNAL_IPS)),
            ("official_bot", "Googlebot"),
        )

    def test_inject_nav_bar_handles_unicode_casefold_length_shift(self) -> None:
        sample = '<html><body><script>var x = "\u0130stanbul";</script></body></html>'
        with tempfile.TemporaryDirectory() as tmpdir:
            p = os.path.join(tmpdir, "report.html")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(sample)
            msd.inject_nav_bar(p, "example.com", "7d", msd.DEFAULT_SITES, "2026-12-02 12:00 UTC+8")
            with open(p, "r", encoding="utf-8") as fh:
                result = fh.read()
        self.assertIn("</script>\n<style id=\"ntp-portal-nav-css\">", result)
        self.assertTrue(result.endswith("</body></html>"))

    def test_extended_log_format_and_accept_language_parsing(self) -> None:
        legacy = rep.parse_log_line(
            '198.51.100.10 - - [02/Dec/2026:03:00:00 +0000] "GET /products/demo/ HTTP/2.0" 200 12000 "https://www.google.com/" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"'
        )
        self.assertIsNotNone(legacy)
        self.assertEqual(legacy.accept_lang, "")
        self.assertEqual(legacy.sec_fetch_site, "")
        self.assertEqual(legacy.sec_fetch_mode, "")
        self.assertFalse(rep.parse_accept_language(legacy.accept_lang)["captured"])

        ext = rep.parse_log_line(
            '198.51.100.11 - - [02/Dec/2026:03:01:00 +0000] "GET /products/demo/ HTTP/2.0" 200 12000 "https://www.google.com/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Safari/604.1" "fr;q=0.5, ar-sa;q=0.95, en-US;q=0.8" "cross-site" "navigate"'
        )
        self.assertIsNotNone(ext)
        self.assertEqual(ext.sec_fetch_site, "cross-site")
        self.assertEqual(ext.sec_fetch_mode, "navigate")
        lang = rep.parse_accept_language(ext.accept_lang)
        self.assertTrue(lang["captured"])
        self.assertTrue(lang["present"])
        self.assertEqual(lang["primary"], "ar-SA")
        self.assertEqual(lang["base"], "ar")
        self.assertEqual(lang["region"], "SA")
        self.assertIn("阿拉伯语", lang["label"])
        self.assertEqual(lang["tags"][:3], ["ar-SA", "en-US", "fr"])

        missing = rep.parse_accept_language("-")
        self.assertTrue(missing["captured"])
        self.assertFalse(missing["present"])
        self.assertEqual(missing["primary"], "-")

    def test_email_report_includes_language_table_only_when_captured(self) -> None:
        window = rep.compute_period_window("daily", ref_date_bjt=dt.date(2026, 12, 3))
        geo = rep.GeoLookup(None)
        with tempfile.TemporaryDirectory() as tmpdir:
            ext_log = os.path.join(tmpdir, "ext.log")
            with open(ext_log, "w", encoding="utf-8") as fh:
                fh.write(
                    '198.51.100.20 - - [02/Dec/2026:04:00:00 +0000] "GET /products/demo/ HTTP/2.0" 200 18000 "https://www.google.com/" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" "ar-SA,ar;q=0.9,en;q=0.8" "cross-site" "navigate"\n'
                )
            cur, prev = rep.analyze_logs([ext_log], window, set(rep.DEFAULT_INTERNAL_IPS))
            _sub, body = rep.render_email_html(window, cur, prev, geo, None, False)
            self.assertIn("访客浏览器主语言（Top 10）", body)
            self.assertIn("ar-SA · 阿拉伯语", body)

            legacy_log = os.path.join(tmpdir, "legacy.log")
            with open(legacy_log, "w", encoding="utf-8") as fh:
                fh.write(
                    '198.51.100.21 - - [02/Dec/2026:04:00:00 +0000] "GET /products/demo/ HTTP/2.0" 200 18000 "https://www.google.com/" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n'
                )
            cur2, prev2 = rep.analyze_logs([legacy_log], window, set(rep.DEFAULT_INTERNAL_IPS))
            _sub2, body2 = rep.render_email_html(window, cur2, prev2, geo, None, False)
            self.assertNotIn("访客浏览器主语言（Top 10）", body2)

    def test_discover_log_files_mixed_naming_and_sort_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            primary = os.path.join(tmpdir, "example.com.log")
            names = [
                "example.com.log",
                "example.com.log-20261209",
                "example.com.log-20261208.gz",
                "example.com.log.1",
                "example.com.log.2.gz",
            ]
            for name in names:
                p = os.path.join(tmpdir, name)
                if name.endswith(".gz"):
                    with gzip.open(p, "wt", encoding="utf-8") as fh:
                        fh.write("")
                else:
                    with open(p, "w", encoding="utf-8") as fh:
                        fh.write("")

            discovered = rep.discover_log_files(primary)
            self.assertEqual(len(discovered), 5)
            self.assertEqual(discovered[-1], primary)
            for p in discovered[:-1]:
                k = rep._archive_sort_key(p, os.path.basename(primary))
                self.assertEqual(len(k), 3)
                self.assertTrue(all(isinstance(x, int) for x in k))

    def test_tail_log_files_since_rotated_gz_prefix_truncated_and_corrupt_gz(self) -> None:
        since_bjt = dt.datetime(2026, 12, 9, 12, 0, 0, tzinfo=rep.BJT)
        with tempfile.TemporaryDirectory() as tmpdir:
            gz_path = os.path.join(tmpdir, "example.com.log-20261208.gz")
            rot_path = os.path.join(tmpdir, "example.com.log-20261209")
            log_path = os.path.join(tmpdir, "example.com.log")

            with gzip.open(gz_path, "wt", encoding="utf-8") as fh:
                fh.write('198.51.100.1 - - [09/Dec/2026:11:00:00 +0800] "GET /old HTTP/2.0" 200 100 "-" "Mozilla/5.0"\n')
                fh.write('198.51.100.10 - - [09/Dec/2026:13:00:00 +0800] "GET /gz-hit HTTP/2.0" 200 100 "-" "Mozilla/5.0"\n')
            with open(rot_path, "w", encoding="utf-8") as fh:
                fh.write('198.51.100.20 - - [09/Dec/2026:20:00:00 +0800] "GET /rot-other HTTP/2.0" 200 100 "-" "Mozilla/5.0"\n')
                fh.write('198.51.100.10 - - [09/Dec/2026:21:00:00 +0800] "GET /rot-hit HTTP/2.0" 200 100 "-" "Mozilla/5.0"\n')
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write('198.51.100.10 - - [10/Dec/2026:09:00:00 +0800] "GET /active-hit HTTP/2.0" 200 100 "-" "Mozilla/5.0"\n')

            lines, truncated, _br = rep.tail_log_files_since(log_path, since_bjt, max_bytes=1024 * 1024, chunk_size=256)
            self.assertFalse(truncated)
            self.assertEqual(len(lines), 4)
            self.assertIn("/gz-hit", lines[0])
            self.assertIn("/rot-other", lines[1])
            self.assertIn("/rot-hit", lines[2])
            self.assertIn("/active-hit", lines[3])

            pref_lines, pref_trunc, _ = rep.tail_log_files_since(
                log_path,
                since_bjt,
                max_bytes=1024 * 1024,
                chunk_size=128,
                line_prefix=b"198.51.100.10 ",
            )
            self.assertFalse(pref_trunc)
            self.assertEqual([ln.split()[6] for ln in pref_lines], ["/gz-hit", "/rot-hit", "/active-hit"])

            _l1, trunc_pos, _ = rep.tail_log_files_since(log_path, since_bjt, max_bytes=40, chunk_size=20)
            self.assertTrue(trunc_pos)

            active_size = os.path.getsize(log_path)
            _l2, trunc_arch, _ = rep.tail_log_files_since(log_path, since_bjt, max_bytes=active_size, chunk_size=active_size)
            self.assertTrue(trunc_arch)

            budget_to_gz = os.path.getsize(log_path) + os.path.getsize(rot_path) + 20
            _l3, trunc_gz, _ = rep.tail_log_files_since(log_path, since_bjt, max_bytes=budget_to_gz, chunk_size=512)
            self.assertTrue(trunc_gz)

            with open(gz_path, "wb") as fh:
                fh.write(b"not-a-valid-gzip-stream")
            res_lines, _trunc_bad, _ = rep.tail_log_files_since(log_path, since_bjt, max_bytes=1024 * 1024)
            self.assertTrue(any("/active-hit" in ln for ln in res_lines))
            self.assertTrue(any("/rot-hit" in ln for ln in res_lines))

    def test_corrupt_gzip_header_zlib_error_recovery(self) -> None:
        since_bjt = dt.datetime(2026, 12, 9, 12, 0, 0, tzinfo=rep.BJT)
        with tempfile.TemporaryDirectory() as tmpdir:
            gz_path = os.path.join(tmpdir, "example.com.log-20261208.gz")
            log_path = os.path.join(tmpdir, "example.com.log")
            with open(gz_path, "wb") as fh:
                fh.write(b"\x1f\x8b\x08\x00corrupt-gzip-payload-truncated")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write('198.51.100.10 - - [10/Dec/2026:09:00:00 +0800] "GET /valid-after-zlib/ HTTP/2.0" 200 100 "-" "Mozilla/5.0"\n')

            tailed, truncated, _ = rep.tail_log_files_since(log_path, since_bjt, max_bytes=1024 * 1024)
            self.assertFalse(truncated)
            self.assertTrue(any("/valid-after-zlib/" in ln for ln in tailed))

            iterated = list(rep.iter_log_lines([gz_path, log_path]))
            self.assertTrue(any("/valid-after-zlib/" in ln for ln in iterated))

    def test_24h_period_window_series_email_and_cli_as_of(self) -> None:
        now_bjt = dt.datetime(2026, 12, 10, 17, 30, 0, tzinfo=rep.BJT)
        w24 = rep.compute_period_window("24h", now_bjt=now_bjt)
        w24_naive = rep.compute_period_window("24h", now_bjt=dt.datetime(2026, 12, 10, 17, 30, 0))
        self.assertEqual(w24_naive.start_bjt, w24.start_bjt)
        self.assertEqual(w24_naive.end_bjt, w24.end_bjt)
        self.assertEqual(w24.period, "24h")
        self.assertEqual(w24.label_zh, "24小时快报")
        self.assertEqual(w24.start_bjt, dt.datetime(2026, 12, 9, 17, 30, 0, tzinfo=rep.BJT))
        self.assertEqual(w24.end_bjt, now_bjt)
        self.assertEqual(w24.prev_start_bjt, dt.datetime(2026, 12, 8, 17, 30, 0, tzinfo=rep.BJT))
        self.assertEqual(w24.prev_end_bjt, w24.start_bjt)
        self.assertEqual(w24.slug, "2026-12-10_1730")

        lines = [
            '198.51.100.1 - - [09/Dec/2026:16:00:00 +0800] "GET /prev/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"',
            '198.51.100.2 - - [09/Dec/2026:18:10:00 +0800] "GET /products/model-1/ HTTP/2.0" 200 18000 "https://www.google.com/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile/15E148 Safari/604.1"',
            '198.51.100.3 - - [10/Dec/2026:09:20:00 +0800] "GET /products/model-2/ HTTP/2.0" 200 18000 "https://chatgpt.com/" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"',
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "example.com.log")
            report_dir = os.path.join(tmpdir, "reports")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")

            cur, prev = rep.analyze_logs([log_path], w24, set(rep.DEFAULT_INTERNAL_IPS))
            self.assertEqual(prev["human_pv"], 1)
            self.assertEqual(cur["human_pv"], 2)
            self.assertEqual(cur["time_buckets_pv"]["12-09 18:00"], 1)
            self.assertEqual(cur["time_buckets_pv"]["12-10 09:00"], 1)

            rows = rep.build_time_series_rows(w24, cur)
            row_map = {lbl: (uv, pv) for lbl, uv, pv in rows}
            self.assertIn("12-09 18:00", row_map)
            self.assertIn("12-10 09:00", row_map)
            self.assertEqual(row_map["12-09 18:00"], (1, 1))
            self.assertEqual(row_map["12-10 09:00"], (1, 1))

            geo = rep.GeoLookup(None)
            _sub, body = rep.render_email_html(w24, cur, prev, geo, None, False)
            self.assertIn("过去 24 小时逐时分布（北京时间 UTC+8，仅列活跃时段）", body)

            w_daily = rep.compute_period_window("daily", ref_date_bjt=dt.date(2026, 12, 10))
            _sub_d, body_d = rep.render_email_html(w_daily, cur, prev, geo, None, False)
            self.assertIn("昨日全天 24 小时访问分布（2026-12-09 UTC+8，仅列活跃时段）", body_d)

            buf = io.StringIO()
            with mock.patch.object(rep, "generate_goaccess_html", return_value=False), contextlib.redirect_stdout(buf):
                rc = rep.main(
                    [
                        "--period",
                        "24h",
                        "--as-of",
                        "2026-12-10T17:30:00+08:00",
                        "--log",
                        log_path,
                        "--geoip-db",
                        "",
                        "--report-dir",
                        report_dir,
                        "--no-wp",
                        "--no-email",
                        "--json-summary",
                    ]
                )
            self.assertEqual(rc, 0)
            summary = json.loads(buf.getvalue())
            self.assertEqual(summary["period"], "24h")
            self.assertEqual(summary["slug"], "2026-12-10_1730")
            self.assertEqual(summary["human_uv"], 2)
            self.assertEqual(summary["human_pv"], 2)
            self.assertTrue(os.path.isfile(summary["email_html"]))

    def test_mixed_offsets_and_normalize_log_line_to_bjt(self) -> None:
        utc_line = (
            '198.51.100.10 - - [09/Dec/2026:16:05:00 +0000] '
            '"GET /search?ts=[01/Jan/2020:00:00:00 +0000] HTTP/2.0" 200 12000 '
            '"https://www.google.com/" "Mozilla/5.0 [01/Jan/2020:00:00:00 +0000] Chrome/131.0"'
        )
        norm = rep.normalize_log_line_to_bjt(utc_line)
        self.assertIn("[10/Dec/2026:00:05:00 +0800]", norm)
        self.assertEqual(norm.count("[01/Jan/2020:00:00:00 +0000]"), 2)

        bjt_line = '198.51.100.11 - - [10/Dec/2026:01:05:00 +0800] "GET /products/demo/ HTTP/2.0" 200 15000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"'
        self.assertEqual(rep.normalize_log_line_to_bjt(bjt_line), bjt_line)

        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "example.com.log")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write(utc_line + "\n" + bjt_line + "\n")

            since_bjt = dt.datetime(2026, 12, 10, 0, 0, 0, tzinfo=rep.BJT)
            tailed, truncated, _ = rep.tail_log_files_since(log_path, since_bjt)
            self.assertFalse(truncated)
            self.assertEqual(len(tailed), 2)

            win = rep.compute_period_window("24h", now_bjt=dt.datetime(2026, 12, 10, 2, 0, 0, tzinfo=rep.BJT))
            cur, _prev = rep.analyze_logs([log_path], win, set(rep.DEFAULT_INTERNAL_IPS))
            self.assertEqual(cur["human_pv"], 2)
            self.assertEqual(cur["human_ips"], {"198.51.100.10", "198.51.100.11"})

            msd_res = msd.analyze_site_single_pass(
                domain="example.com",
                log_path=log_path,
                now_bjt=dt.datetime(2026, 12, 10, 2, 0, 0, tzinfo=rep.BJT),
                internal_ips=set(rep.DEFAULT_INTERNAL_IPS),
                geo=rep.GeoLookup(None),
            )
            self.assertEqual(msd_res["buckets"]["24h"]["pv"], 2)

    def test_multi_site_dashboard_24h_large_log_warning_and_main_outputs(self) -> None:
        now_bjt = dt.datetime(2026, 12, 10, 12, 0, 0, tzinfo=rep.BJT)
        t_16h = (now_bjt - dt.timedelta(hours=16)).strftime("%d/%b/%Y:%H:%M:%S +0800")
        t_1h = (now_bjt - dt.timedelta(hours=1)).strftime("%d/%b/%Y:%H:%M:%S +0800")
        t_26h = (now_bjt - dt.timedelta(hours=26)).strftime("%d/%b/%Y:%H:%M:%S +0800")

        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = os.path.join(tmpdir, "logs")
            out_dir = os.path.join(tmpdir, "out")
            os.makedirs(log_dir, exist_ok=True)
            rot_path = os.path.join(log_dir, "example.com.log-20261210")
            log_path = os.path.join(log_dir, "example.com.log")
            with open(rot_path, "w", encoding="utf-8") as fh:
                fh.write(f'198.51.100.1 - - [{t_26h}] "GET /old-26h/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
                fh.write(f'198.51.100.2 - - [{t_16h}] "GET /rot-16h/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write(f'198.51.100.3 - - [{t_1h}] "GET /active-1h/ HTTP/2.0" 200 12000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')

            geo = rep.GeoLookup(None)
            res = msd.analyze_site_single_pass("example.com", log_path, now_bjt, set(rep.DEFAULT_INTERNAL_IPS), geo)
            self.assertEqual(res["buckets"]["24h"]["pv"], 2)
            self.assertIs(res["buckets"]["today"], res["buckets"]["24h"])
            self.assertFalse(res["large_log_warning"])

            orig_getsize = os.path.getsize
            with mock.patch("os.path.getsize", side_effect=lambda p: 25 * 1024 * 1024 if p == log_path else orig_getsize(p)):
                res_big = msd.analyze_site_single_pass("example.com", log_path, now_bjt, set(rep.DEFAULT_INTERNAL_IPS), geo)
            self.assertTrue(res_big["large_log_warning"])

            lock_file = os.path.join(tmpdir, "msd.lock")
            buf = io.StringIO()
            with mock.patch.object(rep, "generate_goaccess_html", return_value=False), mock.patch.object(
                rep, "get_mmdb_version_label", return_value="2026-12"
            ), contextlib.redirect_stdout(buf):
                rc = msd.main(
                    [
                        "--output-dir",
                        out_dir,
                        "--log-dir",
                        log_dir,
                        "--geoip-db",
                        "",
                        "--asn-db",
                        "",
                        "--lock-file",
                        lock_file,
                        "--sites",
                        "example.com",
                        "--json-summary",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            site_sum = payload["sites"][0]
            self.assertIn("h24_uv", site_sum)
            self.assertIn("h24_pv", site_sum)
            self.assertEqual(site_sum["h24_uv"], site_sum["today_uv"])
            self.assertEqual(site_sum["h24_pv"], site_sum["today_pv"])

            site_dir = os.path.join(out_dir, "sites", "example.com")
            self.assertTrue(os.path.isfile(os.path.join(site_dir, "24h.html")))
            self.assertTrue(os.path.isfile(os.path.join(site_dir, "7d.html")))
            self.assertTrue(os.path.isfile(os.path.join(site_dir, "30d.html")))
            today_redir = os.path.join(site_dir, "today.html")
            self.assertTrue(os.path.isfile(today_redir))
            with open(today_redir, "r", encoding="utf-8") as fh:
                self.assertIn("url=./24h.html", fh.read())

            with open(os.path.join(out_dir, "index.html"), "r", encoding="utf-8") as fh:
                idx_html = fh.read()
            self.assertIn("过去 24 小时合计", idx_html)
            m = re.search(r"<script[^>]*>(.*?)</script>", idx_html, re.S)
            self.assertIsNotNone(m)
            js_code = m.group(1)
            self.assertLessEqual(len(js_code.encode("utf-8")), 501)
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

    def test_version_sync_and_oss_sanitization(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[1]
        version_txt = (repo_root / "VERSION").read_text(encoding="utf-8").strip()
        changelog_txt = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")
        readme_txt = (repo_root / "README.md").read_text(encoding="utf-8")

        self.assertEqual(version_txt, "1.3.1")
        self.assertEqual(src.__version__, "1.3.1")
        self.assertIn("## [1.3.1]", changelog_txt)
        self.assertIn("1.3.1", readme_txt)

        forbidden_domains = [
            "automall" + "china",
            "parking" + "lpr",
            "hk" + "gram",
            "kox" + "ir",
            "bwc" + "xbk",
            "saijan" + "auto",
            "apk" + "rss",
            "vn" + "ker",
            "barriergate" + "oem",
        ]
        forbidden_ips = [
            ".".join(["5", "9", "78", "190"]),
            ".".join(["10", "10", "10", ""]),
        ]
        forbidden_terms_exact = [
            "30" + "%",
            "un38." + "3",
            "son" + "cap",
            "amc_" + "traffic_report",
        ]
        trade_word = re.compile(r"\b" + "v" + "in" + r"\b", re.I)

        scan_roots = [
            repo_root / "VERSION",
            repo_root / "CHANGELOG.md",
            repo_root / "README.md",
            repo_root / "config.example.json",
            repo_root / "smtp.example.env",
            repo_root / "src",
            repo_root / "deploy",
            repo_root / "docs",
            repo_root / "scripts",
        ]
        files_to_check: list[pathlib.Path] = []
        for target in scan_roots:
            if target.is_file():
                files_to_check.append(target)
            elif target.is_dir():
                files_to_check.extend(
                    p for p in target.rglob("*") if p.is_file() and "__pycache__" not in p.parts
                )

        for fp in files_to_check:
            txt = fp.read_text(encoding="utf-8", errors="ignore")
            low = txt.lower()
            for term in forbidden_domains + forbidden_ips + forbidden_terms_exact:
                self.assertNotIn(term, low, msg=f"Forbidden term found in {fp}")
            self.assertIsNone(trade_word.search(txt), msg=f"Forbidden word found in {fp}")
            for email in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", txt):
                domain_part = email.rsplit("@", 1)[1].lower()
                self.assertIn(
                    domain_part,
                    {"example.com", "example.org", "example.net"},
                    msg=f"Non-example email {email} found in {fp}",
                )

    def test_v131_fast_timestamp_parser_per_site_rules_and_dc_trends_exclusion(self) -> None:
        # Fast-path timestamp parser parity across multiple offsets
        for ts_str in (
            "02/Dec/2026:01:36:33 +0000",
            "10/Dec/2026:09:36:33 +0800",
            "28/Feb/2024:23:59:59 -0500",
            "29/Feb/2024:12:00:00 +0530",
        ):
            expected = dt.datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z").astimezone(rep.BJT)
            self.assertEqual(rep.parse_nginx_timestamp(ts_str), expected)
        self.assertIsNone(rep.parse_nginx_timestamp("invalid-timestamp"))

        # configure_timezone wires custom offset and restores cleanly
        try:
            tz_neg5 = rep.configure_timezone(-5)
            self.assertEqual(tz_neg5.utcoffset(None), dt.timedelta(hours=-5))
        finally:
            rep.configure_timezone(8)

        # analyze_logs respects per-site product_prefixes & conversion_keywords
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "custom.log")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write('198.51.100.1 - - [01/Dec/2026:10:00:00 +0800] "GET /custom-sku/a1/ HTTP/2.0" 200 10000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
                fh.write('198.51.100.1 - - [01/Dec/2026:10:01:00 +0800] "GET /book-demo/ HTTP/2.0" 200 10000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
            win = rep.compute_period_window("daily", dt.date(2026, 12, 2))
            cur, _prev = rep.analyze_logs(
                [log_path],
                win,
                set(rep.DEFAULT_INTERNAL_IPS),
                product_prefixes=("/custom-sku/",),
                conversion_keywords=("/book-demo",),
            )
            self.assertEqual(cur["product_pages_pv"]["/custom-sku/a1/"], 1)
            self.assertEqual(cur["conversion_pages_pv"]["/book-demo/"], 1)

            # multi_site_dashboard daily_trends high_intent excludes datacenter IPs when checker provided
            now_bjt = dt.datetime(2026, 12, 2, 12, 0, 0, tzinfo=rep.BJT)
            log2 = os.path.join(tmpdir, "example.com.log")
            with open(log2, "w", encoding="utf-8") as fh:
                fh.write('198.51.100.10 - - [02/Dec/2026:09:00:00 +0800] "GET /quote/ HTTP/2.0" 200 10000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
                fh.write('198.51.100.11 - - [02/Dec/2026:09:01:00 +0800] "GET /quote/ HTTP/2.0" 200 10000 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"\n')
            res = msd.analyze_site_single_pass(
                "example.com",
                log2,
                now_bjt,
                set(rep.DEFAULT_INTERNAL_IPS),
                rep.GeoLookup(None),
                datacenter_checker=lambda ip: ip == "198.51.100.10",
            )
            self.assertEqual(res["daily_records"][0]["high_intent_ips"], 1)


if __name__ == "__main__":
    unittest.main()
