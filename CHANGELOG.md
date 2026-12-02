# Changelog

All notable changes to **Nginx Traffic Pulse** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-02

### Added
- **Unified Config System (`src/config_loader.py`)**: Decoupled all domains, log directories, internal IPs, SMTP files, and site lists into `config.json` (`config.example.json` & `smtp.example.env`), supporting `--config` and `NTP_CONFIG`.
- **Single-Site Scheduled Reporter (`src/traffic_report.py`)**:
  - Read-only Nginx combined log analyzer supporting plain `.log` and rotated `.gz` archives.
  - Daily / Weekly / Monthly HTML email briefings with interactive Chinese GoAccess attachments.
  - Scanner-first classification with URL double-decoding, directory traversal & PHP-CGI RCE detection, plus cross-vendor spoofed crawler IP isolation (prevents false-positive 403 crawler alerts).
  - Concrete sample paths & IPs shown directly in crawler health alert banners.
  - 3-attempt exponential backoff SMTP delivery retry.
- **Multi-Site GoAccess Portal (`src/multi_site_dashboard.py`)**:
  - Builds responsive Chinese overview (`index.html`) and per-site Today / 7d / 30d GoAccess reports with fixed switcher bar.
  - Per-site health badges (`ok` / `warn` / `stale`), 7-day official AI crawler & AI assistant referral metrics, and offline MMDB build date footer.
- **Real-Time Visitor Monitor & Hybrid IP Intelligence (`src/live_monitor.py`)**:
  - Reverse-chunk log tailing (`tail_log_since`, up to 32 MB) with explicit truncation detection.
  - Strict `GET 200/304` human PV alignment matching GoAccess reports, plus window-level spoofed crawler isolation.
  - High-intent B2B buyer scoring & one-click filter, color-coded HTTP status badges, read-only block rule snippet copy, and 10-site cross-site IP correlation (`/api/ip-cross-site`).
  - Hardened `BoundedThreadingHTTPServer` (daemon threads, concurrency cap, socket timeout), WAL-mode SQLite cache with batch `IN (...)` lookups, in-memory LRU, automatic 7-day TTL pruning, 3s response micro-cache, and gzip compression.
  - SSRF-safe HTTPS-only outbound fetcher (`SafeHTTPSRedirectHandler` blocking non-HTTPS and private/reserved IPs on every redirect hop), replacing cleartext HTTP lookups with HTTPS `ipwho.is` fallback.
- **Multi-Site Lightweight Health Sentinel (`src/health_sentinel.py`)**:
  - 15-minute read-only check for non-scanner 5xx spikes and stale logs with 2-hour alert cooldown.
- **Deployment & Automation Suite**:
  - One-step `scripts/install.sh` and monthly validated `scripts/update_mmdb.sh`.
  - Production-hardened templates under `deploy/` (least-privilege non-root systemd sandbox with `CAP_DAC_READ_SEARCH`, Nginx Basic Auth + rate limiting + security headers, logrotate, cron).
  - GitHub Actions CI workflow (Python 3.11/3.12/3.13 + Node.js JS syntax validation + `VERSION` sync check).
