#!/usr/bin/env python3
"""Unit tests for src/traffic_report.py, src/multi_site_dashboard.py, and src/config_loader.py."""

from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
