#!/usr/bin/env python3
"""
Unified configuration loader for nginx-traffic-pulse.

Resolution priority (highest first):
  1. Explicit `config_path` argument (--config)
  2. Environment variable `NTP_CONFIG`
  3. `./config.json` (project working directory)
  4. `/etc/nginx-traffic-pulse/config.json`
  5. Built-in safe generic defaults (RFC 5737 / example.com)
"""

from __future__ import annotations

import copy
import json
import os
from typing import Any


DEFAULT_CONFIG: dict[str, Any] = {
    "site_name": "Example Site",
    "primary_domain": "example.com",
    "site_hosts": ["example.com", "www.example.com"],
    "portal_domain": "analytics.example.com",
    "portal_title": "多站点中文流量统计与 IP 体检中心",
    "timezone_offset_hours": 8,
    "internal_ips": ["127.0.0.1", "::1"],
    "paths": {
        "log_dir": "/var/log/nginx",
        "primary_log": "/var/log/nginx/example.com.log",
        "portal_output_dir": "/var/www/analytics.example.com",
        "report_dir": "/var/log/nginx-traffic-pulse/reports",
        "geoip_city_db": "/opt/nginx-traffic-pulse/data/dbip-city-lite.mmdb",
        "geoip_asn_db": "/opt/nginx-traffic-pulse/data/dbip-asn-lite.mmdb",
        "geoip_ipinfo_lite_db": "/opt/nginx-traffic-pulse/data/ipinfo-lite.mmdb",
        "geoip_fallback_db": "",
        "cache_db": "/var/lib/nginx-traffic-pulse/ip_intel_cache.db",
        "trends_db": "/var/lib/nginx-traffic-pulse/daily_trends.db",
        "sentinel_state_file": "/var/log/nginx-traffic-pulse/sentinel_state.json",
        "smtp_file": "/etc/nginx-traffic-pulse/smtp.env",
    },
    "email": {
        "recipient": "admin@example.com",
        "retention_days": 90,
    },
    "live_monitor": {
        "host": "127.0.0.1",
        "port": 18790,
        "max_tail_mb": 32,
        "force_check_cooldown_seconds": 60,
    },
    "sentinel": {
        "window_minutes": 15,
        "threshold_5xx": 5,
        "stale_hours": 6.0,
        "cooldown_seconds": 7200,
        "lead_alerts": True,
        "lead_window_minutes": 30,
        "lead_cooldown_seconds": 86400,
        "lead_webhook": "",
    },
    "optional_wp": {
        "enabled": False,
        "wp_bin": "/usr/local/bin/wp",
        "wp_path": "",
        "inquiry_post_type": "inquiry",
    },
    "sites": [
        {
            "domain": "example.com",
            "label": "主站官网",
            "category": "官网",
            "lead_alerts": True,
            "product_prefixes": ["/product/", "/products/", "/solutions/", "/cases/"],
            "conversion_keywords": ["/contact", "/quote", "/inquiry", "/rfq", "/whatsapp", "/price"],
        },
        {
            "domain": "shop.example.com",
            "label": "在线商城",
            "category": "电商",
            "lead_alerts": True,
            "product_prefixes": ["/product/", "/catalog/", "/item/", "/shop/"],
            "conversion_keywords": ["/checkout", "/cart", "/quote", "/contact", "/inquiry"],
        },
        {
            "domain": "blog.example.com",
            "label": "技术博客",
            "category": "内容",
            "lead_alerts": False,
            "product_prefixes": ["/posts/", "/articles/", "/guides/"],
            "conversion_keywords": ["/contact", "/about"],
        },
    ],
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = _deep_merge(merged[k], v)
        else:
            merged[k] = copy.deepcopy(v)
    return merged


def resolve_config_path(explicit_path: str | None = None) -> str | None:
    if explicit_path:
        return explicit_path
    env_path = os.environ.get("NTP_CONFIG", "").strip()
    if env_path:
        return env_path
    for candidate in (
        os.path.join(os.getcwd(), "config.json"),
        "/etc/nginx-traffic-pulse/config.json",
    ):
        if os.path.isfile(candidate):
            return candidate
    return None


def load_config(explicit_path: str | None = None) -> dict[str, Any]:
    cfg_path = resolve_config_path(explicit_path)
    if not cfg_path or not os.path.isfile(cfg_path):
        return copy.deepcopy(DEFAULT_CONFIG)
    with open(cfg_path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise ValueError(f"Configuration file must contain a JSON object: {cfg_path}")
    return _deep_merge(DEFAULT_CONFIG, raw)
