#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORK_DIR="/tmp/aegisd-chaos-lab"
DB_PATH="${WORK_DIR}/aegisd.db"
TG_STATE="${WORK_DIR}/mock_telegram_state.json"
AEGIS_LOG="${WORK_DIR}/aegisd.log"
BIN="${ROOT_DIR}/target/release/aegisd"

AEGIS_PID=""
TG_PID=""

cleanup() {
  echo ""
  echo "Cleaning up Chaos Lab processes and containers..."
  [[ -n "${AEGIS_PID}" ]] && kill -TERM "${AEGIS_PID}" 2>/dev/null || true
  [[ -n "${TG_PID}" ]] && kill -TERM "${TG_PID}" 2>/dev/null || true
  wait "${AEGIS_PID}" 2>/dev/null || true
  wait "${TG_PID}" 2>/dev/null || true
  (cd "${SCRIPT_DIR}" && docker compose down -v --remove-orphans >/dev/null 2>&1 || true)
}
trap cleanup EXIT

echo "=== [0/5] Building release binary of aegisd ==="
(cd "${ROOT_DIR}" && cargo build --release -p aegisd)

echo "=== [1/5] Measuring binary size and cold-start latency ==="
ls -lh "${BIN}"
python3 - <<PY
import subprocess, time
# Warm OS code-signature cache once (avoids one-time macOS Gatekeeper scan skew), then time 5 runs.
subprocess.run(["${BIN}", "check-config", "${SCRIPT_DIR}/aegisd-chaos.toml"], check=True, capture_output=True)
times = []
for _ in range(5):
    t0 = time.perf_counter()
    res = subprocess.run(["${BIN}", "check-config", "${SCRIPT_DIR}/aegisd-chaos.toml"], capture_output=True, text=True)
    times.append((time.perf_counter() - t0) * 1000.0)
    assert res.returncode == 0, res.stderr
median_ms = sorted(times)[len(times) // 2]
print(f"Cold start median (5 runs, check-config): {median_ms:.1f} ms (SLO: < 100 ms)")
assert median_ms < 100.0, f"Cold start exceeded 100ms SLO: {median_ms:.1f} ms"
PY

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}"

echo "=== [2/5] Starting mock Telegram Bot API and Chaos Lab Docker containers ==="
python3 "${SCRIPT_DIR}/mock_telegram.py" "${TG_STATE}" 18099 >"${WORK_DIR}/mock_tg.log" 2>&1 &
TG_PID=$!
sleep 1

(cd "${SCRIPT_DIR}" && docker compose down -v --remove-orphans >/dev/null 2>&1 || true)
(cd "${SCRIPT_DIR}" && docker compose up -d --build)

echo "=== [3/5] Launching aegisd daemon against live Docker Chaos Lab ==="
AEGIS_TELEGRAM_BOT_TOKEN="chaos_mock_token" RUST_LOG="info" \
  "${BIN}" run --config "${SCRIPT_DIR}/aegisd-chaos.toml" >"${AEGIS_LOG}" 2>&1 &
AEGIS_PID=$!

echo "Monitoring RSS and waiting up to 65s for all 4 chaos scenarios to resolve..."
PEAK_RSS_KB=0
ALL_PASSED=0

for i in $(seq 1 32); do
  sleep 2
  if ! kill -0 "${AEGIS_PID}" 2>/dev/null; then
    echo "ERROR: aegisd exited prematurely! Log tail:" >&2
    tail -n 40 "${AEGIS_LOG}" >&2
    exit 1
  fi
  RSS_KB="$(ps -o rss= -p "${AEGIS_PID}" 2>/dev/null | tr -d ' ' || echo 0)"
  if [[ "${RSS_KB:-0}" -gt "${PEAK_RSS_KB}" ]]; then
    PEAK_RSS_KB="${RSS_KB}"
  fi

  # Check whether all 4 scenarios have completed in SQLite WAL.
  if [[ -f "${DB_PATH}" ]]; then
    DONE_FLAG="$(python3 - "${DB_PATH}" "${TG_STATE}" <<'PY'
import json, sqlite3, sys
db, tg_file = sys.argv[1], sys.argv[2]
conn = sqlite3.connect(db)
cur = conn.cursor()

s1 = cur.execute("""
    SELECT COUNT(*) FROM incidents i
    JOIN healing_audit_log h ON h.incident_id = i.id
    WHERE i.target='chaos-memleak' AND i.detector='memory_leak_eta' AND h.outcome='success'
""").fetchone()[0]

s2 = cur.execute("""
    SELECT COUNT(*) FROM incidents i
    JOIN forensic_snapshots f ON f.incident_id = i.id
    WHERE i.target='chaos-logflood' AND i.detector='log_novelty'
      AND f.recent_logs_json LIKE '%[REDACTED]%'
      AND f.recent_logs_json NOT LIKE '%secret_flood_token_999%'
""").fetchone()[0]

s3 = cur.execute("""
    SELECT COUNT(*) FROM incidents i
    JOIN healing_audit_log h ON h.incident_id = i.id
    WHERE i.target='chaos-crashloop' AND i.state='escalated' AND h.outcome='blocked_circuit'
""").fetchone()[0]

s4 = cur.execute("""
    SELECT COUNT(*) FROM incidents i
    JOIN healing_audit_log h ON h.incident_id = i.id
    WHERE i.target='chaos-deadlock' AND i.detector='http_probe_failed'
      AND h.approved_by='telegram:123456789' AND h.outcome='success'
""").fetchone()[0]

print(f"{s1},{s2},{s3},{s4}")
PY
)"
    IFS=',' read -r s1 s2 s3 s4 <<<"${DONE_FLAG}"
    RSS_MB="$(awk -v kb="${RSS_KB:-0}" 'BEGIN { printf "%.1f", kb / 1024 }')"
    PEAK_MB="$(awk -v kb="${PEAK_RSS_KB:-0}" 'BEGIN { printf "%.1f", kb / 1024 }')"
    printf "  [t=%02ds] RSS=%sMB (peak=%sMB) | memleak=%s logflood=%s crashloop=%s deadlock=%s\n" \
      "$((i * 2))" "${RSS_MB}" "${PEAK_MB}" "${s1}" "${s2}" "${s3}" "${s4}"
    if [[ "${s1}" -ge 1 && "${s2}" -ge 1 && "${s3}" -ge 1 && "${s4}" -ge 1 ]]; then
      ALL_PASSED=1
      break
    fi
  fi
done

echo "=== [4/5] Verifying concurrent CLI status & SQLite WAL integrity ==="
"${BIN}" status --config "${SCRIPT_DIR}/aegisd-chaos.toml"
"${BIN}" incidents list --config "${SCRIPT_DIR}/aegisd-chaos.toml" --limit 15

echo "=== [5/5] Final Chaos Lab Assertions ==="
python3 - "${DB_PATH}" "${TG_STATE}" "${PEAK_RSS_KB}" <<'PY'
import json, sqlite3, sys

db, tg_file, peak_rss_kb = sys.argv[1], sys.argv[2], int(sys.argv[3])
peak_rss_mb = peak_rss_kb / 1024.0
conn = sqlite3.connect(db)
cur = conn.cursor()

# 1. Predictive OOM + Forensic + Auto-Restart + Verification
s1 = cur.execute("""
    SELECT i.id, i.state, h.outcome, h.action_type, f.id
    FROM incidents i
    JOIN healing_audit_log h ON h.incident_id = i.id
    JOIN forensic_snapshots f ON f.incident_id = i.id
    WHERE i.target='chaos-memleak' AND i.detector='memory_leak_eta' AND h.outcome='success'
    LIMIT 1
""").fetchone()
assert s1 is not None, "Scenario 1 (chaos-memleak) FAILED"
print(f"PASS [Scenario 1 - chaos-memleak]: incident={s1[0]} state={s1[1]} action={s1[3]} outcome={s1[2]} forensic_id={s1[4]}")

# 2. 50k/s Log Flood Backpressure + FATAL Novelty + Secret Redaction + RSS < 60MB
s2 = cur.execute("""
    SELECT i.id, i.summary, f.recent_logs_json
    FROM incidents i
    JOIN forensic_snapshots f ON f.incident_id = i.id
    WHERE i.target='chaos-logflood' AND i.detector='log_novelty'
    LIMIT 1
""").fetchone()
assert s2 is not None, "Scenario 2 (chaos-logflood) FAILED: FATAL novelty not captured"
assert "[REDACTED]" in s2[2] and "secret_flood_token_999" not in s2[2], "Scenario 2 FAILED: secret leaked"
assert peak_rss_mb < 60.0, f"Scenario 2 FAILED: peak RSS {peak_rss_mb:.1f} MB exceeded 60 MB SLO"
print(f"PASS [Scenario 2 - chaos-logflood]: incident={s2[0]} peak_rss={peak_rss_mb:.1f}MB (<60MB) secret_redacted=true")

# 3. Crashloop Circuit Breaker trips on retry #3 -> ESCALATED
s3_blocked = cur.execute("""
    SELECT i.id, i.state, h.outcome, h.details
    FROM incidents i
    JOIN healing_audit_log h ON h.incident_id = i.id
    WHERE i.target='chaos-crashloop' AND i.state='escalated' AND h.outcome='blocked_circuit'
    LIMIT 1
""").fetchone()
s3_attempts = cur.execute("""
    SELECT COUNT(*) FROM incidents i
    JOIN healing_audit_log h ON h.incident_id = i.id
    WHERE i.target='chaos-crashloop' AND h.outcome != 'blocked_circuit'
""").fetchone()[0]
assert s3_blocked is not None, "Scenario 3 (chaos-crashloop) FAILED: circuit breaker did not trip"
assert s3_attempts == 2, f"Scenario 3 FAILED: expected 2 heal attempts before circuit trip, got {s3_attempts}"
print(f"PASS [Scenario 3 - chaos-crashloop]: attempts_before_trip={s3_attempts} escalated_incident={s3_blocked[0]} reason={s3_blocked[3]}")

# 4. Deadlock HTTP Probe + Telegram [Approve Fix] + Restart + HTTP 200 Verification
s4 = cur.execute("""
    SELECT i.id, i.state, h.approved_by, h.outcome
    FROM incidents i
    JOIN healing_audit_log h ON h.incident_id = i.id
    WHERE i.target='chaos-deadlock' AND i.detector='http_probe_failed'
      AND h.approved_by='telegram:123456789' AND h.outcome='success'
    LIMIT 1
""").fetchone()
assert s4 is not None, "Scenario 4 (chaos-deadlock) FAILED: Telegram approval heal not recorded"
with open(tg_file) as f:
    tg = json.load(f)
assert any("[PULIH]" in m.get("text", "") for m in tg["edited_messages"]), "Scenario 4 FAILED: Telegram message not edited to [PULIH]"
print(f"PASS [Scenario 4 - chaos-deadlock]: incident={s4[0]} approved_by={s4[2]} outcome={s4[3]} tg_edited_pulih=true")

print("\nALL 4 CHAOS LAB SCENARIOS PASSED END-TO-END!")
PY

if [[ "${ALL_PASSED}" -ne 1 ]]; then
  echo "Chaos Lab did not pass all 4 scenarios within timeout." >&2
  exit 1
fi
