# 系统架构与核心设计（Architecture）

## 1. 设计原则

1. **零业务侵入（Zero Footprint）**：严禁在业务网站注入 JS、安装插件、写入业务数据库或清理业务缓存；所有洞察均源自只读解析 Nginx Combined 日志。
2. **口径一致（Single Source of Truth）**：日报/周报/月报、多站 GoAccess 门户、实时流与健康哨兵共享同一套日志解析、扫描识别、官方爬虫家族映射与倒序分块读取原语（位于 `src/traffic_report.py`）。
3. **监控与执行解耦**：系统永远只读不改防火墙；对恶意扫描 IP 仅提供“一键复制封禁规则”，把变更权完全交给运维人员。

## 2. 流量四层清洗与反伪造爬虫算法

日志条目在归类时严格遵循以下优先级（防止漏洞扫描器伪造官方爬虫 UA 制造误报）：

```text
原始 Nginx 日志行
  ├─ 命中 internal_ips ──────────────────────────────► 跳过（本机回环/健康检查）
  ├─ 命中 is_scanner_request()（两层 URL 解码 + 路径/后缀/Query/444）
  │    └─ 若同时含官方爬虫 UA ──► 标记该 IP 为 spoofed_crawler_ip
  │    └─ 计入 scanner_hits（安全噪音）
  ├─ 命中 match_official_crawler()（13 类搜索与生成式 AI 官方爬虫）
  │    └─ 暂存事件并记录该 IP 使用的厂商家族（Google / OpenAI / Anthropic / Perplexity / Microsoft / Yandex / Apple）
  │    └─ 周期结束结算：若该 IP 曾触发扫描探测 或 跨 ≥2 个不同厂商家族轮换 UA
  │         ├─ 是 ──► 整 IP 隔离至 spoofed_crawler_hits + scanner_hits（不触发告警）
  │         └─ 否 ──► 计入 official_crawlers（仅真实 403/429/5xx 触发告警并附样本路径与 IP）
  ├─ 命中 is_generic_bot() ──────────────────────────► other_bots_hits
  ├─ 命中转换下载/后台/静态资源过滤 ──────────────────► 转化统计或跳过
  └─ 仅 method == GET 且 status in (200, 304) ───────► 真人页面访问（human_pv / human_ips）
```

> **为什么按“厂商家族”而不是按“爬虫名”判断轮换？**  
> 真实 OpenAI 出口 IP 可能同时发送 `GPTBot` 与 `OAI-SearchBot`（同属 `OpenAI` 家族），真实 Google 出口可能同时发送 `Googlebot` 与 `Google-Extended`（同属 `Google` 家族）。按厂商家族聚合既能放行真实官方爬虫，又能 100% 捕获同一扫描器冒充 Google + OpenAI + Anthropic 轮换探测的行为。

## 3. 跨轮转归档倒序尾读、内存优化与 24 小时窗口统一（v1.2.0+）

- **跨轮转归档倒序分块尾读（`tail_log_files_since`）**：
  - 通过 `_archive_sort_key()` 将日期后缀归档（`-YYYYMMDD(.gz)`）与序号归档（`.N(.gz)`）按从旧到新统一排序，主日志文件（`.log`）永远位于最后（最新）。
  - 从最新文件开始按 256 KB 分块倒序读取：若当前活动 `.log` 在 `logrotate` 刚轮转后已无早于 `since_bjt` 的历史记录，自动无缝接续上一个未压缩归档（如 `-YYYYMMDD` / `.1`），必要时再按行流式解压 `.gz` 归档（立即丢弃早于 `since_bjt` 的旧行，并防御 `OSError`/`EOFError`/`BadGzipFile`），彻底消除跨日/轮转后的静默丢数。
  - 保留 `tail_log_since()` 向后兼容；支持 `line_prefix` 原始字节前缀预过滤（用于 `/api/ip-cross-site` 在解码 UTF-8 之前直接跳过 99.9% 不匹配行）。
- **流式内存控制与并发保护（`src/live_monitor.py`）**：
  - 分块读取与两遍扫描之间立即释放 `chunks`、`raw`、`lines` 与精简元组列表 `parsed_items`（不保留原始整行文本与完整路径）。
  - 原始流水 `events` 使用 `collections.deque(maxlen=150)` 有界队列，并将 `parse_accept_language()` 推迟至仅对最终保留的最多 150 条记录执行；会话轨迹 `trail` 使用 `deque(maxlen=25)` 保证始终反映最新访问状态。
  - 使用 `threading.BoundedSemaphore(2)` 限制并发大日志扫描数量；`/api/live` 微缓存缩减至最多 24 条且仅保存 `gzip` 压缩字节；`IpIntelService` 仅在 `_init_db()` 执行一次 `PRAGMA journal_mode=WAL`，业务查询采用短连接并在 `finally:` 关闭。
- **统一「过去 24 小时（`24h`）」滚动窗口**：
  - `live_monitor.py`（`window=24h` + `today` 兼容别名）、`multi_site_dashboard.py`（`24h.html` + `today.html` 静态跳转 + `large_log_warning` 大日志提示）与 `traffic_report.py`（`--period 24h` + `--as-of`）统一提供跨午夜准确的 24 小时滚动窗口，同时完整保留 `daily`/`weekly`/`monthly` 自然日历周期报表。
- **混合 `+0000` / `+0800` 日志与 GoAccess 兼容（`normalize_log_line_to_bjt`）**：
  - 所有 Python 解析器统一将日志时间戳转换至固定 `UTC+8`（`BJT`），不依赖宿主 `/etc/localtime`。
  - 当服务器从 UTC 切换为 `Asia/Shanghai` 当天，同一日志中可能同时存在 `+0000` 与 `+0800` 记录。`generate_goaccess_html()` 在写入临时分析文件前通过行首锚定的 `normalize_log_line_to_bjt()` 将前导 `[ts]` 统一规范为 `+0800`（绝不修改原日志文件或 URL/UA 中的方括号），确保 GoAccess 小时图表连续准确。
- **混合缓存架构（`IpIntelService`）**：
  - L1：进程内 `OrderedDict` LRU 缓存（上限 4,000 条，微秒级命中）；
  - L2：WAL 模式 SQLite（`/var/lib/nginx-traffic-pulse/ip_intel_cache.db`），单次 `/api/live` 请求合并全部去重 IP 做单条 `SELECT ... WHERE ip IN (...)` 批量查询，每 6 小时自动清理超 7 天过期行；
  - L3：离线 DB-IP City + ASN MMDB（零网络延迟初判），新真人 IP 异步提交 4 线程后台队列做深度检查。
- **传输优化**：`/api/live` 内置基于 `(log_size, log_mtime_ns, intel_version)` 的 3 秒微缓存，配合按需 `gzip` 压缩（典型 JSON 体积缩减 92%–96%）。

## 4. 零 JS 扩展日志解析、访客时区与地域语言交叉核验（v1.1.0+）

1. **向后兼容的扩展日志格式（`deploy/nginx-log-format.conf.example`）**：
   - 在标准 Nginx `combined` 格式末尾追加 3 个浏览器原生 HTTP 请求头：`"$http_accept_language" "$http_sec_fetch_site" "$http_sec_fetch_mode"`。
   - 正则 `LOG_LINE_RE` 将末尾 3 个引号组设为可选，严格区分**旧格式未采集（`""`）**与**已开启但客户端未发送（`"-"`）**，并经实测 100% 向后兼容 `goaccess --log-format=COMBINED`。
2. **IANA 当地时区与多时区旧缓存自动补全**：
   - 深度体检从 `api.ipquery.io` / `ipwho.is` 提取标准 IANA `timezone`（如 `Asia/Riyadh`、`America/Los_Angeles`）与 UTC 偏移秒数写入 SQLite 缓存；单时区国家由离线映射表即时补全。
   - 使用 Python 内置 `zoneinfo.ZoneInfo`（支持夏令时，无 `tzdata` 环境自动降级为 UTC 偏移）将访客最近活跃时间换算为当地时间与作息分段（工作时间 / 晚间 / 清晨 / 深夜）。
   - 对于升级前已缓存的多时区国家旧记录，后台队列自动执行一次 `tz_backfill_tried` 补查，避免重复请求。
3. **IP 地域 × 浏览器语言 × `Sec-Fetch` 交叉判定（`evaluate_locale_consistency`）**：
   - 使用 BCP-47 权重解析器（`parse_accept_language`）按 `q` 值提取最高优先级主语言；
   - 自动豁免全球外贸商务通用英语（`en-*`）与多语种国家，精准标注「地域语言一致」、「跨境语言错配（如非华语区 IP + `zh-CN`）」、「缺语言头·疑似脚本」以及「现代 Chrome/Edge/Firefox 缺失 `Sec-Fetch` 伪装脚本」，并联动高意向买家评分。

## 5. 全窗口分析、跨用户只读 SQLite 长期归档与商机实时提醒（v1.3.0+）

1. **全窗口高意向扫描与服务端分页/筛选/导出（`src/live_monitor.py`）**：
   - 取消早期 150 会话硬截断，对整个 `24h` 窗口内全部会话完成意图打分、动态 `facets` 统计与多维过滤后，再按 `page`/`page_size` 切片输出，避免高流量站点漏掉较早到访的高意向买家；
   - `GET /live/api/export.csv` 复用全套筛选排序条件导出 UTF-8 BOM CSV，并对以 `=`/`+`/`-`/`@`/`\t`/`\r` 开头的单元格执行防公式注入转义。
2. **跨用户只读 SQLite 长期趋势归档（`daily_trends.db`）**：
   - `multi_site_dashboard.py`（root cron）在既有 30 天单遍扫描中顺带按日聚合各站指标并幂等写入独立文件 `daily_trends.db`（`PRAGMA journal_mode=DELETE`、`0644`），首次运行即自动回填过去 30 天；
   - `live_monitor.py`（非 root 沙箱用户）通过 `file:///.../daily_trends.db?mode=ro` 严格只读 URI 查询 `/live/api/trends`，彻底规避跨用户 WAL/SHM 锁冲突。
3. **高意向海外买家实时提醒（`src/health_sentinel.py`）**：
   - 与 15 分钟健康检查共用单遍日志尾读（零重复 I/O），严格只读访问 `ip_intel_cache.db`（`?mode=ro`）+ 离线 MMDB，仅对满足「非机房/VPN/代理/Tor + 浏览器请求头真实 + 非 CN/非中文浏览器 + 触达询价页或深度浏览 ≥3 产品页」的高置信度海外买家触发邮件或 SSRF 安全 HTTPS Webhook 提醒，同 `(site, IP)` 24 小时去重冷却。

## 6. 多源离线 IP 库、共享快照与热路径优化（v1.3.1+）

1. **多源离线 MMDB 架构 + `SIGHUP` 零停机热重载**：
   - 支持 **IPinfo Lite（每日更新，商业同源 Country + ASN）**、**MaxMind GeoLite2（每周 2 次）** 与零注册 **DB-IP Lite（月更 + 月初自动回退上月）** 三源协同；当安装 `ipinfo-lite.mmdb` 时优先采用其日更 Country/ASN，与 City MMDB 互补。
   - `OfflineGeoAsn.reload()` 原子切换 MMDB Reader，`live_monitor.py` 捕获 `SIGHUP` 零停机热重载并递增 `intel_svc.version`。
2. **在线深检批量化与分级 TTL**：
   - 后台深检对 `>=2` 个新 IP 自动使用 `api.ipquery.io/ip1,ip2,...` 批量预取；高风险/代理/VPN/移动蜂窝 IP 采用 3 天短 TTL，普通住宅/商宽保持 7 天 TTL。
3. **`(domain, window)` 共享快照与毫秒级内存刷新**：
   - `snap_cache` 按 `(domain, window)` 共享，切换分类 Tab 零磁盘重读；当 `intel_svc.version` 变化时通过 `refresh_snapshot_intel()` 在内存中直接刷新 IP 体检与意向评分，无需重扫日志；`/live/api/live` 支持 `include_events=0|1` 按需下发流水。
4. **日志解析热路径加速**：
   - `parse_nginx_timestamp()` 采用固定切片 + 时区偏移缓存快路径（较 `strptime` 提速约 5–8×），`is_scanner_request()` 对无 `%`/`//` 的正常路径跳过二次解码与正则替换。
