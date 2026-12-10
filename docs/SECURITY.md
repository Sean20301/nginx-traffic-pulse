# 安全模型与防护说明（Security）

## 1. 纵深防御清单

1. **进程与文件系统隔离**：
   - `live_monitor.py` 仅绑定 `127.0.0.1:18790`，不直接暴露到公网。
   - 运行在独立无登录用户 `ntp-analytics` 下，systemd 开启 `ProtectSystem=strict`、`ProtectHome=yes`、`PrivateTmp=yes`、`PrivateDevices=yes`、`NoNewPrivileges=yes`、`RestrictSUIDSGID=yes`、`LockPersonality=yes`、`MemoryMax=512M`、`CPUQuota=50%`，仅对 `/var/lib/nginx-traffic-pulse` 具备写权限。
   - **关于 `MemoryMax=512M`（cgroup v2 空间预留）**：Linux cgroup v2 会将 `maxminddb` mmap 映射的离线 DB-IP City + ASN 库文件页缓存（约 ~129 MB）计入服务 `MemoryMax`。若将上限设为 `256M`，在高并发 32 MB 日志尾读时容易触发内存回收或 swap 抖动；`512M` 可为 MMDB 页缓存、32 MB 流式扫描与 SQLite WAL 留足安全余量。
   - 通过 `CapabilityBoundingSet=CAP_DAC_READ_SEARCH` + `ReadOnlyPaths` 实现对 `0700` Nginx 访问日志的严格只读，无需 root 权限。
2. **SSRF 与明文外联防护**：
   - `validate_public_https_url()` 与 `SafeHTTPSRedirectHandler` 强制所有外联 IP 情报请求仅允许 `https://` 与标准端口 `443/8443`，并对初始目标及每一跳 30x 重定向（最多 3 跳）执行 DNS 解析校验，彻底拦截私有地址、回环地址、链路本地地址（含云元数据 `169.254.169.254`）与保留段。
   - 不使用任何明文 `http://` 第三方 IP 查询接口。
3. **资源耗尽与接口放大防护**：
   - `BoundedThreadingHTTPServer` 限制最大并发请求数（默认 16，超限直接返回 `503`），设置 `daemon_threads = True` 与 `15s` Socket 超时。
   - `/live/api/ip-check?force=1` 内置单 IP 60 秒冷却与全局 20 次/分钟限流，并配合 Nginx `limit_req` 双层限速。
4. **入口凭据与反泄露防护**：
   - Nginx 强制 HTTPS + `SHA512-crypt` Basic Auth + `limit_req` 限流；反代块通过 `proxy_set_header Authorization "";` 主动剥离认证头，防止凭据流入后端日志。
   - 响应统一携带 `X-Robots-Tag: noindex, nofollow, noarchive`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Strict-Transport-Security`。
5. **注入防护**：
   - 所有 HTML 渲染均经 `html.escape()` / 前端 `esc()` 转义；
   - SQLite 查询全部参数化；
   - 所有子进程调用（`goaccess`、可选 `wp` CLI）均采用参数列表，严禁 `shell=True`；
   - `domain` 参数严格校验白名单，`ip` 参数严格校验 `ipaddress.ip_address()`。
6. **隐私极简与 SEO / GEO 零侵入保障**：
   - 可选的 `ntp_extended` 扩展格式仅在 Nginx 完成响应后异步将浏览器原生标准头 `Accept-Language`、`Sec-Fetch-Site`、`Sec-Fetch-Mode` 写入本地日志，**不向客户端注入 1 字节 JS，不读取 Cookie/设备指纹，不修改任何 HTTP 响应头、HTML、状态码或缓存策略**，对被监控站点的 SEO、GEO 及 Core Web Vitals 零影响。

## 2. 凭据管理规范

- 严禁将 `config.json`、`smtp.env`、`*.pass`、`*.db`、`*.mmdb` 提交至 Git 仓库（已在 `.gitignore` 中排除）。
- `smtp.env` 权限必须为 `0600 (root:root)`。

## 3. 安全漏洞上报

如发现潜在安全问题，请通过 GitHub Security Advisory 或仓库 Issue 联系维护者（涉及高危漏洞请勿公开细节）。
