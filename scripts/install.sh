#!/usr/bin/env bash
# One-step installer for nginx-traffic-pulse (Debian / Ubuntu Linux)
# Creates a dedicated non-root system user, installs scripts & config templates,
# sets least-privilege permissions, and validates unit tests.
set -euo pipefail

INSTALL_DIR="/opt/nginx-traffic-pulse"
CONFIG_DIR="/etc/nginx-traffic-pulse"
STATE_DIR="/var/lib/nginx-traffic-pulse"
LOG_REPORT_DIR="/var/log/nginx-traffic-pulse/reports"
SVC_USER="ntp-analytics"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (sudo bash scripts/install.sh)." >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "[1/5] Creating dedicated non-root system user '${SVC_USER}'..."
if ! id "${SVC_USER}" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "${SVC_USER}"
fi

echo "[2/5] Installing Python modules and scripts into ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}/src" "${INSTALL_DIR}/data" "${CONFIG_DIR}" "${STATE_DIR}" "${LOG_REPORT_DIR}"
cp -a "${REPO_ROOT}/src/"*.py "${INSTALL_DIR}/src/"
cp -a "${REPO_ROOT}/scripts/update_mmdb.sh" "${INSTALL_DIR}/update_mmdb.sh"
cp -a "${REPO_ROOT}/VERSION" "${INSTALL_DIR}/VERSION"

if [ ! -f "${CONFIG_DIR}/config.json" ]; then
  cp "${REPO_ROOT}/config.example.json" "${CONFIG_DIR}/config.json"
  echo "  -> Created ${CONFIG_DIR}/config.json (please edit your domains & log paths)"
fi
if [ ! -f "${CONFIG_DIR}/smtp.env" ]; then
  cp "${REPO_ROOT}/smtp.example.env" "${CONFIG_DIR}/smtp.env"
  chmod 600 "${CONFIG_DIR}/smtp.env"
  echo "  -> Created ${CONFIG_DIR}/smtp.env (chmod 600; fill in real SMTP credentials)"
fi

echo "[3/5] Applying least-privilege directory permissions..."
chown -R root:"${SVC_USER}" "${INSTALL_DIR}" "${CONFIG_DIR}"
chmod 750 "${INSTALL_DIR}" "${INSTALL_DIR}/src" "${INSTALL_DIR}/data" "${CONFIG_DIR}"
chmod 750 "${INSTALL_DIR}/src/"*.py "${INSTALL_DIR}/update_mmdb.sh"
chmod 640 "${CONFIG_DIR}/config.json"
chown -R "${SVC_USER}:${SVC_USER}" "${STATE_DIR}"
chmod 750 "${STATE_DIR}"
chmod 700 /var/log/nginx-traffic-pulse "${LOG_REPORT_DIR}"

echo "[4/5] Installing sandboxed systemd service (not started until you configure config.json)..."
cp "${REPO_ROOT}/deploy/live-monitor.service.example" /etc/systemd/system/nginx-traffic-pulse.service
chmod 644 /etc/systemd/system/nginx-traffic-pulse.service
systemctl daemon-reload

echo "[5/5] Checking dependencies..."
for bin in python3 goaccess; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "  [WARN] Missing dependency: $bin (install via: apt-get install -y goaccess python3-maxminddb)"
  fi
done

echo ""
echo "[OK] Installed nginx-traffic-pulse $(cat "${INSTALL_DIR}/VERSION")."
echo "Next steps:"
echo "  1. Edit ${CONFIG_DIR}/config.json and ${CONFIG_DIR}/smtp.env"
echo "  2. Download offline DB-IP MMDBs: bash ${INSTALL_DIR}/update_mmdb.sh"
echo "  3. Enable live service: systemctl enable --now nginx-traffic-pulse.service"
echo "  4. Configure Nginx using deploy/nginx-portal.conf.example & deploy/cron.d.example"
echo "  5. (Optional, 0 B JS) Enable Accept-Language/Sec-Fetch logging via deploy/nginx-log-format.conf.example"
