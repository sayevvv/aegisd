#!/usr/bin/env bash
set -euo pipefail

# One-line Linux VPS installer for aegisd (x86_64 / arm64).
# Usage:
#   AEGISD_BINARY=/path/to/aegisd ./deploy/install.sh
# Or build from source if cargo is installed.

BIN_DEST="/usr/local/bin/aegisd"
CONFIG_DIR="/etc/aegisd"
DATA_DIR="/var/lib/aegisd"
SERVICE_DEST="/etc/systemd/system/aegisd.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Please run as root (e.g. sudo $0)" >&2
  exit 1
fi

ARCH="$(uname -m)"
echo "Installing aegisd for architecture: ${ARCH}"

if [[ -n "${AEGISD_BINARY:-}" && -f "${AEGISD_BINARY}" ]]; then
  install -m 0755 "${AEGISD_BINARY}" "${BIN_DEST}"
elif [[ -f "${SCRIPT_DIR}/../target/release/aegisd" ]]; then
  install -m 0755 "${SCRIPT_DIR}/../target/release/aegisd" "${BIN_DEST}"
elif command -v cargo >/dev/null 2>&1 && [[ -f "${SCRIPT_DIR}/../Cargo.toml" ]]; then
  echo "Building release binary from source..."
  (cd "${SCRIPT_DIR}/.." && cargo build --release -p aegisd)
  install -m 0755 "${SCRIPT_DIR}/../target/release/aegisd" "${BIN_DEST}"
else
  echo "No aegisd binary found. Set AEGISD_BINARY=/path/to/aegisd or build with cargo build --release -p aegisd." >&2
  exit 1
fi

mkdir -p "${CONFIG_DIR}" "${DATA_DIR}"
chmod 0750 "${CONFIG_DIR}" "${DATA_DIR}"

if [[ ! -f "${CONFIG_DIR}/aegisd.env" ]]; then
  cat >"${CONFIG_DIR}/aegisd.env" <<'EOF'
# Set secrets here (chmod 0600)
# AEGIS_TELEGRAM_BOT_TOKEN=123456789:your-bot-token
# AEGIS_HEARTBEAT_URL=https://hc-ping.com/your-uuid
# AEGIS_LLM_API_KEY=
RUST_LOG=info
EOF
  chmod 0600 "${CONFIG_DIR}/aegisd.env"
fi

if [[ ! -f "${CONFIG_DIR}/config.toml" ]]; then
  "${BIN_DEST}" init --output "${CONFIG_DIR}/config.toml" --non-interactive
fi

install -m 0644 "${SCRIPT_DIR}/aegisd.service" "${SERVICE_DEST}"
systemctl daemon-reload
systemctl enable aegisd.service

echo ""
echo "aegisd installed successfully!"
echo "  1. Review ${CONFIG_DIR}/config.toml and ${CONFIG_DIR}/aegisd.env"
echo "  2. Validate: aegisd check-config ${CONFIG_DIR}/config.toml --check-live"
echo "  3. Start:    systemctl start aegisd && journalctl -u aegisd -f"
