# Nginx Traffic Pulse

> **零前台 JS、纯服务端只读**的 Nginx 多站点流量统计、AI/搜索爬虫健康监控、实时访客流与混合 IP 深度体检套件。

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Zero Frontend JS](https://img.shields.io/badge/Frontend%20JS-0%20B-0F766E.svg)](#为什么选择-nginx-traffic-pulse)
[![Version](https://img.shields.io/badge/Version-1.3.1-C8102E.svg)](CHANGELOG.md)

---

## 为什么选择 Nginx Traffic Pulse？

传统的 GA4 / Matomo / Umami 等前端埋点方案存在脚本阻塞首屏、容易被广告拦截器屏蔽、且看不到搜索引擎与 AI 爬虫（GPTBot / ClaudeBot / PerplexityBot / Googlebot）真实抓取状态码的问题；而 ClickHouse / ELK / Grafana 等重型日志栈对中小型多站服务器又过于臃肿。

**Nginx Traffic Pulse** 直接在服务端以严格只读模式解析标准 Nginx Combined 访问日志，配合 GoAccess 离线 HTML 与轻量 Python 标准库服务（常驻内存约 ~35 MB）：

- **被监控站点前台 0 B 新增 JS**：不装 CMS 插件、不改主题代码、不写业务 MySQL / Redis。
- **反伪造爬虫精准降噪**：先判安全扫描与跨厂商 UA 轮换，彻底杜绝恶意扫描器伪造 `GPTBot` / `Googlebot` / `ClaudeBot` UA 触发 `403` 误报告警。
- **全中文多站统一看板 + 实时流**：一处入口统管所有站点的历史报表、健康状态灯、7 天 AI 爬虫/引荐对比与秒级访客轨迹。
- **混合 IP 深度体检与真实客户画像（v1.1.0+）**：离线 DB-IP City & ASN 毫秒初判 + SSRF 安全 HTTPS-only 在线深检（机房 / VPN / 代理 / Tor / 风险分 / RIR RDAP 原生 vs 广播 IP / **IANA 当地时区与昼夜作息**）+ 可选零 JS 扩展日志格式（**`Accept-Language` × IP 地域一致性核验 & `Sec-Fetch` 伪装检测**）+ WAL SQLite 7 天缓存。
- **生产级最小权限沙箱**：专用无登录系统用户 + `ProtectSystem=strict` + `NoNewPrivileges=yes` + 仅只读 `CAP_DAC_READ_SEARCH`，与业务站点完全隔离。

---

## 核心功能矩阵

| 模块 | 文件 | 运行方式 | 核心能力 |
| :--- | :--- | :--- | :--- |
| **定时邮件报表引擎** | `src/traffic_report.py` | Cron（日/24h/周/月） | 真实人类 UV/PV、渠道来源（含 AI 助手引荐）、设备/国家/热门页、13 类官方搜索与 AI 爬虫健康度、伪造爬虫 UA 独立隔离统计、支持 `--period 24h` 滚动快报与混合 `+0000`/`+0800` GoAccess 时区归一化、SMTP 3 次指数退避重试 |
| **多站中文门户生成器** | `src/multi_site_dashboard.py` | Cron（每 30 分钟） | 单遍扫描生成多站点近 24 小时 / 7 天 / 30 天中文 GoAccess 交互报表（兼容 `today.html` 重定向）、每站独立产品/转化路径规则与多语种前缀剥离、**SQLite 长期每日趋势归档（`daily_trends.db`，首次自动回填 30 天）**、每站健康状态灯、7 天 AI 官方爬虫与 AI 引荐对比 |
| **实时访客与 IP 体检** | `src/live_monitor.py` | systemd 常驻（127.0.0.1） | 跨轮转归档倒序分块读取（最高 32 MB）、**全窗口无盲区高意向买家扫描**、**服务端分页/排序/多维筛选（国家/语言/排除中文/渠道/关键字/隐藏伪装）**、**一键全窗口 CSV 导出（UTF-8 BOM + 防公式注入）**、**📈 长期趋势零依赖内联 SVG 视图（30/90/365 天）**、访客当地时区与 `Accept-Language`/`Sec-Fetch` 核验、近 24h 跨站 IP 关联、1280px 紧凑 7 列表格 + 手机端响应式卡片 |
| **多站健康与商机哨兵** | `src/health_sentinel.py` | Cron（每 15 分钟） | 100 ms 级单遍全站巡检：真实非扫描 `5xx ≥ 5` 或日志超 6 小时停更告警（2 小时冷却）+ **高意向海外买家实时提醒**（排除机房/代理/脚本及中文浏览器，同 IP 24h 去重，支持 SMTP 邮件与可选 SSRF 安全 HTTPS Webhook） |
| **离线库多源更新器** | `scripts/update_mmdb.sh` | Cron（日/周/月） | 支持 **IPinfo Lite（日更，免费免降精度 Country+ASN）**、**MaxMind GeoLite2（周更 2 次）** 与免注册 **DB-IP Lite（月更 + 月初自动回退上月）**，经 `maxminddb` 严格非空校验后原子替换并通过 `SIGHUP` 零停机热重载 |

---

## 系统架构

```mermaid
flowchart LR
    ADMIN["管理员浏览器"] -->|"HTTPS + Basic Auth + 限流"| NGX["Nginx 私有看板反代\n(清除 Authorization + 安全头)"]
    NGX -->|"/ & /sites/*"| PORTAL["多站静态门户\nindex.html + GoAccess 中文 HTML"]
    NGX -->|"/live/*"| LIVE["live_monitor.py (127.0.0.1:18790)\n非 root systemd 沙箱 · WAL SQLite · gzip"]
    CRON["Linux Cron"] -->|"日/周/月"| REP["traffic_report.py\nSMTP 邮件 + GoAccess 附件"]
    CRON -->|"每 30 分钟"| DASH["multi_site_dashboard.py"] --> PORTAL
    CRON -->|"每 15 分钟"| SENT["health_sentinel.py\n5xx / 停更告警"]
    LIVE -->|"只读倒序分块"| LOGS["Nginx 访问日志\n/var/log/nginx/*.log (+ .gz)"]
    REP -->|"只读"| LOGS
    DASH -->|"只读"| LOGS
    SENT -->|"只读"| LOGS
    LIVE -->|"HTTPS-only SSRF 安全"| INTEL["ipquery.io / ipwho.is / RIR RDAP"]
```

更详细的架构与算法说明见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

---

## 快速开始（5 分钟部署）

### 1. 环境依赖（Debian / Ubuntu）

```bash
sudo apt-get update
sudo apt-get install -y python3 goaccess python3-maxminddb curl logrotate
```

> 仅使用 Python 3.11+ 标准库 + `python3-maxminddb`（无 `pip` 依赖地狱，无需虚拟环境）。

### 2. 克隆与一键安装

```bash
git clone https://github.com/Sean20301/nginx-traffic-pulse.git
cd nginx-traffic-pulse
sudo bash scripts/install.sh
```

### 3. 配置站点与邮箱

编辑 `/etc/nginx-traffic-pulse/config.json`（由 `config.example.json` 自动复制生成）：
- 填写 `site_name`、`primary_domain`、`site_hosts`、`portal_domain`、`internal_ips`（建议包含本机公网 IP）；
- 核对 `paths.log_dir`（原生 Nginx 为 `/var/log/nginx`，宝塔面板通常为 `/www/wwwlogs`）；
- 在 `sites` 列表中填入您要监控的所有站点域名与中文标签。

编辑 `/etc/nginx-traffic-pulse/smtp.env`（`chmod 600`）填入 SMTP 发信账号。

### 4. 下载离线 IP 库并启动服务

```bash
# 下载并校验 DB-IP City & ASN Lite 离线库
sudo bash /opt/nginx-traffic-pulse/update_mmdb.sh

# 启动最小权限沙箱实时监控服务
sudo systemctl enable --now nginx-traffic-pulse.service
curl -sS http://127.0.0.1:18790/live/api/health
```

### 5. 生成看板与验证报表

```bash
# 首次构建多站中文门户（不依赖 Cron）
sudo NTP_CONFIG=/etc/nginx-traffic-pulse/config.json \
  python3 /opt/nginx-traffic-pulse/src/multi_site_dashboard.py --json-summary

# 测试单站日报 / 24 小时滚动快报生成（不发邮件）
sudo NTP_CONFIG=/etc/nginx-traffic-pulse/config.json \
  python3 /opt/nginx-traffic-pulse/src/traffic_report.py --period daily --no-email --json-summary
sudo NTP_CONFIG=/etc/nginx-traffic-pulse/config.json \
  python3 /opt/nginx-traffic-pulse/src/traffic_report.py --period 24h --no-email --json-summary

# 测试 10 站健康哨兵（不发邮件）
sudo NTP_CONFIG=/etc/nginx-traffic-pulse/config.json \
  python3 /opt/nginx-traffic-pulse/src/health_sentinel.py --no-email --json-summary
```

完整生产部署（可选 `deploy/nginx-log-format.conf.example` 扩展日志格式、Nginx Basic Auth、限流、Cloudflare 边缘规则、宝塔面板适配、日志轮转）请见 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)。

---

## 实时监控 HTTP API 说明（仅监听 `127.0.0.1:18790`）

| 端点 | 参数 | 说明 |
| :--- | :--- | :--- |
| `GET /live/` | `?site=<domain>&win=30m` | 实时监控单页中文界面（支持 `win=5m/30m/2h/24h`，`win=today` 自动兼容映射为 `24h`，自动 gzip 压缩） |
| `GET /live/api/health` | 无 | 健康检查，返回 `{"ok": true, "sites": N, "cache_version": M}` |
| `GET /live/api/live` | `site`、`window`（`5m`/`30m`/`2h`/`24h`）、`category`、`page`、`page_size`（`50`/`100`/`200`）、`sort`（`recent`/`pv`/`intent`）、`country`、`lang`（支持 `exclude_zh`/`missing`）、`channel`、`q`、`hide_disguised=1`、`include_events=0|1` | 按 `(site, window)` 共享快照，零重读切换 Tab 并随 IP 深度体检实时内存刷新；支持按需返回 `events`、动态 `facets` 与服务端分页 |
| `GET /live/api/export.csv` | 复用 `/live/api/live` 全部筛选与排序参数 | 一键导出当前窗口全部命中访客（最多 20,000 行），UTF-8 BOM 编码且自动防御 CSV 公式注入 |
| `GET /live/api/trends` | `site`（指定站点域名或 `all`）、`days`（`7`–`365`，默认 `90`） | 严格只读查询 `daily_trends.db` 返回每日真人 UV/PV、高意向买家 IP、AI 引荐、爬虫与 5xx 长期趋势 |
| `GET /live/api/ip-check` | `ip`、`force`（`0`/`1`） | 混合 IP 深度体检（`force=1` 内置同 IP 60s 冷却 + 全局 20 次/分钟限流） |
| `GET /live/api/ip-cross-site` | `ip` | 只读查询该 IP 过去 24 小时（跨轮转归档）在全部已配置站点中的命中分布，返回 `window`、`window_label` 与 `truncated_sites` |

---

## 本地测试与质量保障

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

测试套件涵盖：
- 时区边界（UTC 日志转 UTC+8）与 `.gz` 归档自动发现；
- 伪造官方爬虫 UA 漏洞探测（`/.env`、`%2eenv`、`actuator`、`php-cgi` RCE、目录穿越、`444`）与同 IP 跨厂商轮换隔离；
- 真实官方爬虫 `403/429/5xx` 告警与样本路径/IP 展示；
- SSRF 外联 URL 拦截（阻止 `http://`、`file://`、内网与保留 IP）；
- SQLite WAL、批量查询、过期清理与 `force=1` 冷却限流；
- 倒序分块读取与截断标志、高意向买家评分、跨站 IP 关联、健康哨兵、SMTP 失败重试；
- 若本机安装 Node.js，自动对渲染出的实时页内联 JS 执行 `node --check` 语法校验。

---

## 安全与版本管理

- **安全模型与加固说明**：见 [docs/SECURITY.md](docs/SECURITY.md)。
- **版本规范**：遵循 [Semantic Versioning 2.0.0](https://semver.org/)，版本号在 `VERSION` 与 `src/__init__.py` 中同步维护，变更记录见 [CHANGELOG.md](CHANGELOG.md)。
- **GitHub Actions CI 模板**：已内置于 [deploy/github-workflows/ci.yml](deploy/github-workflows/ci.yml)（Python 3.11/3.12/3.13 + Node.js JS 语法检验 + 版本号同步校验），需要启用时复制到 `.github/workflows/ci.yml` 即可。

---

## License

本项目基于 [MIT License](LICENSE) 开源。离线 IP 数据采用 [DB-IP Lite](https://db-ip.com/db/lite.php)（CC BY 4.0），报表可视化基于 [GoAccess](https://goaccess.io/)。
