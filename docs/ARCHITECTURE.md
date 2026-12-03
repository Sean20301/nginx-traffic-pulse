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

## 3. 倒序分块尾读与性能优化

- **倒序分块尾读（`tail_log_since`）**：从文件末尾按 256 KB 分块回溯，遇到时间戳早于目标窗口 `since_bjt` 立即停止。常规站点 30 分钟窗口仅需读取几百 KB；即便大流量站切换「今日」，也可动态读取至多 32 MB 而不静默丢数据（超过 32 MB 时显式返回 `truncated: true`）。
- **混合缓存架构（`IpIntelService`）**：
  - L1：进程内 `OrderedDict` LRU 缓存（上限 4,000 条，微秒级命中）；
  - L2：WAL 模式 SQLite（`/var/lib/nginx-traffic-pulse/ip_intel_cache.db`），单次 `/api/live` 请求合并全部去重 IP 做单条 `SELECT ... WHERE ip IN (...)` 批量查询，每 6 小时自动清理超 7 天过期行；
  - L3：离线 DB-IP City + ASN MMDB（零网络延迟初判），新真人 IP 异步提交 4 线程后台队列做深度检查。
- **传输优化**：`/api/live` 内置基于 `(log_size, log_mtime_ns, intel_version)` 的 3 秒微缓存，配合按需 `gzip` 压缩（典型 JSON 体积从 ~300 KB 降至 ~20 KB，缩减 92%–96%）。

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
