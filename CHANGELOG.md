# Changelog

All notable changes to **Nginx Traffic Pulse** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.1] - 2026-12-22

### Fixed
- **Channel Filter Alignment (`src/live_monitor.py`)**:
  - Fixed `<select id="channel-select">` option values from `Social`/`Referral` to exact backend channel names `Social & Messaging` and `External Referral`, and added backward-compatible alias mapping (`CHANNEL_FILTER_ALIASES`) in `slice_live_snapshot()`.
- **Full `config.json` Runtime Wiring (`src/config_loader.py`, `src/traffic_report.py`, `src/multi_site_dashboard.py`, `src/live_monitor.py`, `src/health_sentinel.py`)**:
  - Wired `timezone_offset_hours` (`configure_timezone`), `paths.geoip_fallback_db`, `paths.geoip_ipinfo_lite_db`, `live_monitor.max_tail_mb`, and `live_monitor.force_check_cooldown_seconds` into all runtime entrypoints.
  - Wired per-site `product_prefixes` and `conversion_keywords` into `traffic_report.py:analyze_logs()` and aligned `multi_site_dashboard.py` daily trends `high_intent_ips` to exclude offline datacenter IPs.
  - Fixed `OfflineGeoAsn` reader lifecycle cleanup (`try...finally: close()`) and added `_safe_hops` + transient-error retry in `health_sentinel.py:send_lead_webhook()`.
- **Instant Post-Deep-Check Refresh on `24h` Window (`src/live_monitor.py`)**:
  - Added `refresh_snapshot_intel()` so cached `24h` snapshots immediately reflect new manual/background deep-check results in RAM (<2 ms, zero log re-reads) whenever `intel_svc.version` advances; updated frontend `inspectIp()` to invoke `fetchLive(true)`.

### Performance & IP Intelligence Upgrade
- **Shared `(domain, window)` Snapshot & On-Demand `events` (`src/live_monitor.py`)**:
  - Consolidated `snap_cache` to key by `(domain, window)` instead of `(domain, window, category)`, eliminating 3–5× redundant log scans when switching category tabs.
  - Added `include_events=0|1` on `/live/api/live` (UI sends `include_events=0` in session view and loads events on demand when switching to raw stream), skipping 150 unused `ZoneInfo` conversions and shrinking response payloads.
- **5–8× Faster Log Parsing Hot Path (`src/traffic_report.py`)**:
  - Replaced per-line `datetime.strptime()` in `parse_nginx_timestamp()` with a fixed-format slice + cached timezone offset fast path (with `strptime` fallback).
  - Added `"%"` and `"//"` fast-path guards in `is_scanner_request()` to avoid unnecessary double URL decoding and regex substitutions on normal paths.
- **Multi-Source Offline MMDB & Zero-Downtime `SIGHUP` Reload (`src/live_monitor.py`, `src/traffic_report.py`, `scripts/update_mmdb.sh`, `deploy/live-monitor.service.example`)**:
  - Added full support for daily **IPinfo Lite MMDB** (commercial-grade Country + ASN) alongside **MaxMind GeoLite2** and zero-registration **DB-IP Lite** (with automatic previous-month rollover fallback and strict non-null benchmark IP validation).
  - Implemented thread-safe `OfflineGeoAsn.reload()` + `SIGHUP` handler (`ExecReload=/bin/kill -HUP $MAINPID`) for zero-downtime MMDB swaps.
  - Tightened `DATACENTER_ORG_KEYWORDS` to eliminate broad ISP false positives, enabled `api.ipquery.io` multi-IP batch prefetch for background deep checks, allowed live deep checks to refine stale offline cities, and introduced tiered cache TTL (`3d` for VPN/proxy/Tor/mobile/high-risk, `7d` default).

## [1.3.0] - 2026-12-10

### Added & Changed
- **Full-Window High-Intent Buyer Scanning (`src/live_monitor.py`)**:
  - Removed the legacy 150-session pre-scoring cap so every human session across the entire `24h` window is scored and filtered without missing earlier high-intent buyers on busy sites. `counts.high_intent_ips` stays accurate regardless of which category tab is active.
- **Server-Side Pagination, Multi-Dimensional Filtering & Sorting (`/live/api/live`)**:
  - Added `page`, `page_size` (`50`/`100`/`200`), `sort` (`recent`/`pv`/`intent`), `country`, `lang` (including `exclude_zh` and `missing`), `channel`, `q` (IP/path/source/city/ASN/org search), and `hide_disguised=1` parameters, plus `pagination` metadata and dynamic `facets` (`countries`, `langs`) for instant UI dropdowns.
- **One-Click Full-Window CSV Export (`GET /live/api/export.csv`)**:
  - Reuses all active filter & sort parameters to export up to 20,000 filtered sessions in Excel-friendly UTF-8 with BOM (`\ufeff`), including spreadsheet formula-injection neutralization (`=`/`+`/`-`/`@`/`\t`/`\r`).
- **Per-Site Product & Conversion Rules + Multilingual Locale Stripping (`src/traffic_report.py`, `src/multi_site_dashboard.py`, `src/config_loader.py`)**:
  - Added `strip_locale_prefix()` (`/ru/product/...`, `/es/quote/` -> `/product/...`, `/quote/`) and configurable per-site `product_prefixes`, `conversion_keywords`, and `lead_alerts` flags via `config.json`.
- **High-Intent Overseas Buyer Real-Time Alerts (`src/health_sentinel.py`)**:
  - Reuses the existing 15-minute read-only tail scan (zero duplicate log reads) to detect high-confidence overseas buyers (clean non-DC/VPN/proxy/Tor IP, real browser headers, non-CN / non-`zh` browser, touched conversion path OR `>= 3` product pages) with 24-hour per-`(site, IP)` cooldown (`lead:<domain>:<ip>`), strict read-only SQLite URI access (`?mode=ro`) to `ip_intel_cache.db`, HTML email notifications, and optional SSRF-validated HTTPS `--lead-webhook` JSON push.
- **Lightweight SQLite Long-Term Daily Trends Archive & Inline SVG Chart (`src/multi_site_dashboard.py`, `src/live_monitor.py`)**:
  - Added dedicated `/var/lib/nginx-traffic-pulse/daily_trends.db` (`PRAGMA journal_mode=DELETE`, `0644`) populated automatically during `multi_site_dashboard.py`'s existing 30-day single-pass scan (auto-backfills 30 days on first run) and queried strictly read-only (`?mode=ro`) via `GET /live/api/trends?site=<domain|all>&days=30|90|365`, rendered with a zero-dependency inline SVG trend view (`📈 长期趋势`) in `/live/`.
- **1280px Laptop 7-Column Layout Tightening (`src/live_monitor.py`)**:
  - Tightened desktop table column widths and cell spacing so all 7 columns fit comfortably inside `1280×820` without sticky `.actions-col` overlap, while keeping `390×844` mobile cards responsive.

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
