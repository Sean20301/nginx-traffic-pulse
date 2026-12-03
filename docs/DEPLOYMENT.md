# 生产部署指南（Deployment Guide）

本指南适用于 Debian 12/13、Ubuntu 22.04/24.04（兼容原生 Nginx 与宝塔面板环境）。

## 1. 前置检查：还原真实访客 IP 与可选扩展日志格式

1. **真实访客 IP**：若网站接入 Cloudflare 或其他 CDN，请确保 Nginx 已在 `http {}` 中正确配置 `set_real_ip_from` 与 `real_ip_header CF-Connecting-IP;`（或对应 CDN 的真实 IP 请求头），否则访问日志中的 `$remote_addr` 将是 CDN 节点 IP。
2. **可选启用扩展日志格式（v1.1.0+ 推荐，前台仍为 0 B JS）**：
   - 将 `deploy/nginx-log-format.conf.example` 复制到 Nginx `http {}` 包含目录（原生 Nginx 放 `/etc/nginx/conf.d/00-ntp-log-format.conf`，宝塔面板放 `/www/server/panel/vhost/nginx/0.ntp_log_format.conf`）；
   - 在需要识别「浏览器语言 × IP 地域一致性」与「缺失 `Sec-Fetch` 伪装脚本」的站点 `server {}` 中，将 `access_log` 改为：
     ```nginx
     access_log /var/log/nginx/example.com.log ntp_extended;
     ```
   - 该格式仅在标准 `combined` 末尾追加 3 个原生 HTTP 请求头，**完全向后兼容 `goaccess --log-format=COMBINED` 与历史归档日志**；不启用的站点也会自动平滑降级，零报错。

## 2. 安装依赖与程序

```bash
sudo apt-get update
sudo apt-get install -y python3 goaccess python3-maxminddb curl logrotate

git clone https://github.com/Sean20301/nginx-traffic-pulse.git
cd nginx-traffic-pulse
sudo bash scripts/install.sh
```

## 3. 编辑配置文件

编辑 `/etc/nginx-traffic-pulse/config.json`：
- **宝塔面板环境**：将 `paths.log_dir` 改为 `"/www/wwwlogs"`，`paths.primary_log` 改为 `"/www/wwwlogs/<主域名>.log"`，`paths.portal_output_dir` 改为门户站点目录（如 `"/www/wwwroot/analytics.example.com"`），并在 `deploy/live-monitor.service.example` 的 `ReadOnlyPaths` 中将 `/var/log/nginx` 改为 `/www/wwwlogs`。
- **原生 Nginx 环境**：保持默认 `/var/log/nginx` 即可。

配置 SMTP 发信凭据（仅用于邮件报表与健康哨兵）：
```bash
sudo nano /etc/nginx-traffic-pulse/smtp.env
sudo chmod 600 /etc/nginx-traffic-pulse/smtp.env
```

## 4. 下载离线 DB-IP 库并启动实时服务

```bash
sudo bash /opt/nginx-traffic-pulse/update_mmdb.sh
sudo systemctl enable --now nginx-traffic-pulse.service
sudo systemctl status nginx-traffic-pulse.service
curl -sS http://127.0.0.1:18790/live/api/health
```

> **宝塔系统加固兼容性提示**：宝塔 Linux 系统加固默认禁止 `www` 用户执行 `/usr/bin/python3`（会发 `SIGSEGV`）。本项目的 `install.sh` 默认创建独立的无登录系统用户 `ntp-analytics`，并通过 systemd `AmbientCapabilities=CAP_DAC_READ_SEARCH` + `ProtectSystem=strict` 实现只读访问 `0700 www:www` 日志，既脱离 `root` 又不触发宝塔拦截。

## 5. 配置 Nginx 私有门户与 Basic Auth

1. 生成强哈希 Basic Auth 密码文件（推荐 SHA-512）：
   ```bash
   sudo mkdir -p /etc/nginx/htpasswd
   # 使用 openssl passwd -6 生成 SHA512-crypt 哈希
   echo "admin:$(openssl passwd -6)" | sudo tee /etc/nginx/htpasswd/analytics.example.com.pass >/dev/null
   sudo chown root:www-data /etc/nginx/htpasswd/analytics.example.com.pass
   sudo chmod 640 /etc/nginx/htpasswd/analytics.example.com.pass
   ```
2. 部署限流区与站点配置：
   - 将 `deploy/nginx-ratelimit.conf.example` 复制到 Nginx `http {}` 包含目录（如 `/etc/nginx/conf.d/00-ntp-ratelimit.conf`）；
   - 按 `deploy/nginx-portal.conf.example` 创建门户虚拟主机并申请 HTTPS 证书；
   - 执行 `sudo nginx -t && sudo nginx -s reload`。

## 6. 建议配套的 Cloudflare 边缘防护（若门户走 Cloudflare）

仅对门户子域名（`http.host eq "analytics.example.com"`）追加以下 3 条免费规则（完全不影响主站）：
1. **WAF 阻断敏感探测**：拦截 `/.env`、`/.git`、`/wp-`、`*.php`、`*.sql*`、`*.bak`、`/cgi-bin/`；
2. **WAF 质询空 UA 与扫描器**：对空 UA、`python-requests`、`Go-http-client`、`curl/`、`Scrapy`、`zgrab` 等执行 `Managed Challenge`；
3. **边缘速率限制（Free 计划自带 1 条）**：同 IP 每 10 秒超过 40 次请求即在边缘 `block` 10 秒，有效阻止 Basic Auth 暴力猜解。

## 7. 配置日志轮转与定时任务

```bash
# 按实际域名调整后安装 logrotate
sudo cp deploy/logrotate.conf.example /etc/logrotate.d/nginx-traffic-pulse
sudo logrotate -d /etc/logrotate.d/nginx-traffic-pulse

# 安装定时任务
sudo cp deploy/cron.d.example /etc/cron.d/nginx-traffic-pulse
sudo chmod 644 /etc/cron.d/nginx-traffic-pulse
```

## 8. 卸载与回滚

```bash
sudo systemctl disable --now nginx-traffic-pulse.service
sudo rm -f /etc/systemd/system/nginx-traffic-pulse.service /etc/cron.d/nginx-traffic-pulse /etc/logrotate.d/nginx-traffic-pulse
sudo systemctl daemon-reload
sudo rm -rf /opt/nginx-traffic-pulse /var/lib/nginx-traffic-pulse /var/log/nginx-traffic-pulse /etc/nginx-traffic-pulse
```
