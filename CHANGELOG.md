# Changelog

All notable changes to **Nginx Traffic Pulse** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-10

### Added & Changed
- **Unified Rolling 24-Hour Window (`24h`) Across All Modules**:
  - `src/live_monitor.py`: Unified the long window to `"24h"` (`过去 24 小时` rolling window) in UI controls, `/live/api/live`, and `/live/api/ip-cross-site` (`CROSS_SITE_TAIL_BYTES = 32 * 1024 * 1024`), while preserving `"today"` / `?win=today` as backward-compatible aliases to `"24h"`. Added `max_tail_mb` in `/api/live` and `window`, `window_label`, `truncated_sites` in `/api/ip-cross-site`, plus cross-midnight `%m-%d %H:%M:%S` timestamp disambiguation.
  - `src/multi_site_dashboard.py`: Replaced `today` with `24h` (`近 24 小时` rolling 24h) in `RANGE_DEFS`, overview metrics, and `/sites/<domain>/24h.html`, while generating a static meta-refresh redirect at `/sites/<domain>/today.html`, keeping `buckets["today"]` / `today_uv` / `today_pv` aliases, and adding `large_log_warning` detection (`>= 100 MB` total or `>= 24 MB` 24h active logs).
  - `src/traffic_report.py`: Added `--period 24h` (`24小时快报`) and `--as-of` deterministic timestamp override for rolling 24-hour email briefings while keeping calendar-day `daily` (`昨日全天 24 小时`), `weekly`, and `monthly` archive reports intact.
- **Rotated & Compressed Log Tailing (`src/traffic_report.py`, `src/live_monitor.py`, `src/health_sentinel.py`)**:
  - Added `_archive_sort_key` and `tail_log_files_since` supporting newest-first reverse-chunk tailing across active `.log`, uncompressed rotated archives (`-YYYYMMDD`, `.1`), and `.gz` archives with raw-byte `line_prefix` pre-filtering, immediate `< since_bjt` line discard in `.gz`, and defensive `(OSError, EOFError, gzip.BadGzipFile)` handling. Eliminates silent data loss across midnight/morning `logrotate` boundaries.
  - Hardened `iter_log_lines()` against mid-scan file rotation or truncated `.gz` archives.
- **Mixed `+0000` / `+0800` GoAccess Compatibility (`src/traffic_report.py`)**:
  - Added line-start-anchored `normalize_log_line_to_bjt()` used in `generate_goaccess_html()` temporary inputs so GoAccess hourly/daily distributions remain accurate on days when Nginx switches between UTC (`+0000`) and `Asia/Shanghai` (`+0800`).
- **Memory & Concurrency Optimizations (`src/live_monitor.py`)**:
  - Released `tail_log_since` / `tail_log_files_since` byte buffers immediately, stored compact tuples in `parsed_items` and cleared `lines` / `parsed_items` between passes, bounded `events` (`deque(maxlen=150)`) with deferred `parse_accept_language()`, bounded session `trail` (`deque(maxlen=25)`), added `BoundedSemaphore(2)` heavy-scan concurrency guard, capped `live_cache` at 24 gzip-only entries, silenced `(BrokenPipeError, ConnectionResetError)` disconnects, executed `PRAGMA journal_mode=WAL` once in `_init_db()` with short-lived connections, and added `IpIntelService.close()` / `OfflineGeoAsn.close()` cleanup.
- **UI & CSS Fixes with 0 B Net Added JS (`src/live_monitor.py`)**:
  - Fixed duplicate `机房 IP` badges by distinguishing offline (`离线初判·机房`), unrated deep-checked (`机房特征·未评分`), and type (`数据中心/云`) labels.
  - Fixed desktop URL column collapse and table header squeezing via pure-CSS `table.live-tbl th` wrapping and `.path-cell` / `.path-url` (`overflow-wrap: break-word`) rules.
- **Deployment & Documentation Updates**:
  - Raised `MemoryMax=512M` in `deploy/live-monitor.service.example` and `docs/SECURITY.md` with Linux cgroup v2 MMDB mmap page cache (~129 MB) headroom notes.
  - Added UTC vs `Asia/Shanghai` dual-mode schedule examples in `deploy/cron.d.example` and a complete `Asia/Shanghai` timezone migration & mixed-offset guide in `docs/DEPLOYMENT.md` and `docs/ARCHITECTURE.md`.

## [1.1.1] - 2026-12-03

### Fixed & Improved
- **Responsive Mobile Card Layout & Sticky Actions Column (`src/live_monitor.py`)**:
  - Added sticky right-aligned actions column (`.actions-col`) and tightened URL wrapping (`.path-cell` / `overflow-wrap: anywhere`) so laptop viewports (`1280px–1366px`) never clip action buttons behind long product URLs.
  - Added full mobile responsive layout (`@media (max-width: 768px)`): transforms session and raw-event tables into touch-friendly vertical visitor cards (`data-label`) with zero horizontal scrolling, static compact topbar, full-width touch buttons (`min-height: 36px`), and seamlessly attached expandable trail cards.
- **Automatic Multi-Timezone Legacy Cache Backfill (`src/live_monitor.py`)**:
  - `IpIntelService.schedule_background_check()` now queues legacy v1.0 cached IPs belonging to multi-timezone countries (e.g. US, BR, RU, CA, AU) that lack an IANA `timezone` field for a single background refresh (`tz_backfill_tried` prevents repeat queries), while continuing to skip single-timezone countries already covered offline.
- **Documentation Sync**:
  - Updated `README.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, and `scripts/install.sh` with `deploy/nginx-log-format.conf.example` (`ntp_extended`) architecture, privacy/SEO-neutrality notes, and responsive UI coverage.

## [1.1.0] - 2026-12-03

### Added
- **Visitor Local Timezone & Daypart Context (`src/live_monitor.py`)**:
  - Extracts IANA `timezone` and UTC offset from `api.ipquery.io` and `ipwho.is` during deep checks (persisted in SQLite WAL cache), with instant offline timezone lookup for single-timezone countries.
  - Uses Python built-in `zoneinfo.ZoneInfo` (DST-aware, zero third-party deps, with clean UTC-offset fallback on tzdata-less systems) to render visitor local time, UTC offset, and work/evening/morning/night daypart indicators in the live monitor & manual IP check panel.
- **Zero-JS Browser Language & `Sec-Fetch` Verification (`src/traffic_report.py`, `src/live_monitor.py`)**:
  - Backward-compatible extended Nginx log parsing (`LOG_LINE_RE`) supporting optional trailing `"$http_accept_language" "$http_sec_fetch_site" "$http_sec_fetch_mode"` fields without breaking standard `combined` logs or `goaccess --log-format=COMBINED`.
  - BCP-47 `Accept-Language` parser (`parse_accept_language`) with q-value priority ranking and localized language labels.
  - Cross-validation engine (`evaluate_locale_consistency`): detects IP-country vs. browser-language match, international business English exemption, cross-border language mismatch (e.g. non-Chinese IP using `zh-CN`), and missing `Accept-Language` / `Sec-Fetch-*` headers on spoofed modern browsers.
  - Enhanced high-intent buyer scoring (`evaluate_high_intent`) and disguised-visitor warning reasons.
  - Optional Top-10 Browser Language distribution table in HTML email briefings (auto-hidden when parsing legacy combined logs).
- **Nginx Extended Log Template**: Added `deploy/nginx-log-format.conf.example` (`log_format ntp_extended`) and deployment instructions in `docs/DEPLOYMENT.md`.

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
