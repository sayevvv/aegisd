#!/usr/bin/env bash
set -euo pipefail

# 1-command interactive Chaos Lab live simulation for aegisd.
# Modes:
#   ./chaos-lab/demo-live.sh web    (default: opens embedded Web Dashboard on http://127.0.0.1:3000)
#   ./chaos-lab/demo-live.sh tui    (opens live Ratatui Terminal Dashboard directly)
#   ./chaos-lab/demo-live.sh both   (runs Web Dashboard on :3000 AND opens Terminal TUI together!)

MODE="${1:-web}"
WEB_BIND="${AEGIS_WEB_BIND:-127.0.0.1:3000}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORK_DIR="/tmp/aegisd-chaos-lab"
TG_STATE="${WORK_DIR}/mock_telegram_state.json"
AEGIS_LOG="${WORK_DIR}/aegisd.log"
BIN="${ROOT_DIR}/target/release/aegisd"

AEGIS_PID=""
TG_PID=""

cleanup() {
  echo ""
  echo "Stopping live Chaos Lab simulation and cleaning up containers..."
  [[ -n "${AEGIS_PID}" ]] && kill -TERM "${AEGIS_PID}" 2>/dev/null || true
  [[ -n "${TG_PID}" ]] && kill -TERM "${TG_PID}" 2>/dev/null || true
  wait "${AEGIS_PID}" 2>/dev/null || true
  wait "${TG_PID}" 2>/dev/null || true
  (cd "${SCRIPT_DIR}" && docker compose down -v --remove-orphans >/dev/null 2>&1 || true)
}
trap cleanup EXIT

if [[ ! -x "${BIN}" ]]; then
  echo "Building release binary of aegisd..."
  (cd "${ROOT_DIR}" && cargo build --release -p aegisd)
fi

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}"

echo "Starting mock Telegram server and 4 Chaos Lab Docker containers..."
python3 "${SCRIPT_DIR}/mock_telegram.py" "${TG_STATE}" 18099 >"${WORK_DIR}/mock_tg.log" 2>&1 &
TG_PID=$!

(cd "${SCRIPT_DIR}" && docker compose down -v --remove-orphans >/dev/null 2>&1 || true)
(cd "${SCRIPT_DIR}" && docker compose up -d --build)

case "${MODE}" in
  web)
    echo ""
    echo "================================================================="
    echo "  aegisd LIVE Chaos Lab + Embedded Web Dashboard"
    echo "  Web UI:  http://${WEB_BIND}"
    echo "  TUI alt: ${BIN} tui --config ${SCRIPT_DIR}/aegisd-chaos.toml"
    echo "  Press Ctrl+C to stop and clean up all containers."
    echo "================================================================="
    echo ""
    AEGIS_TELEGRAM_BOT_TOKEN="chaos_mock_token" RUST_LOG="info" \
      "${BIN}" run --config "${SCRIPT_DIR}/aegisd-chaos.toml" --web-bind "${WEB_BIND}"
    ;;
  tui)
    AEGIS_TELEGRAM_BOT_TOKEN="chaos_mock_token" RUST_LOG="info" \
      "${BIN}" run --config "${SCRIPT_DIR}/aegisd-chaos.toml" >"${AEGIS_LOG}" 2>&1 &
    AEGIS_PID=$!
    sleep 1
    "${BIN}" tui --config "${SCRIPT_DIR}/aegisd-chaos.toml"
    ;;
  both)
    AEGIS_TELEGRAM_BOT_TOKEN="chaos_mock_token" RUST_LOG="info" \
      "${BIN}" run --config "${SCRIPT_DIR}/aegisd-chaos.toml" --web-bind "${WEB_BIND}" >"${AEGIS_LOG}" 2>&1 &
    AEGIS_PID=$!
    sleep 1
    echo "Web Dashboard active on http://${WEB_BIND} — launching Terminal TUI (press q to quit)..."
    sleep 1
    "${BIN}" tui --config "${SCRIPT_DIR}/aegisd-chaos.toml"
    ;;
  *)
    echo "Usage: $0 [web|tui|both]" >&2
    exit 1
    ;;
esac
