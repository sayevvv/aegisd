# `aegisd` — Self-Healing Server & Log Anomaly Monitor

A single-binary Rust daemon (**13 MB**, **<25 MB steady-state RSS**, **0 `unsafe` code**) for single-node Linux VPS, Docker hosts, and homelabs. Runs alongside your existing services with zero application code changes.

## What It Does

1. **Always-On Ingestion:** Tails log files (inode + copytruncate safe), streams Docker container logs/stats/die events via Bollard, collects host CPU/RAM/disk/load telemetry, probes HTTP `/health` endpoints, and pings an optional external dead-man heartbeat.
2. **Layer 1 Real-Time Detection (CPU-Only, Zero Cost):**
   - Pure-Rust **Drain** online log template miner (**2.2M lines/sec** single-core) with O(1) arena-backed LRU cluster eviction.
   - Streaming **EWMA + Modified Z-Score + CUSUM** rate burst detector and novelty guard (`>= WARN` by default).
   - Sliding-window **Theil-Sen median slope + OLS $R^2$** resource forecaster for predictive OOM and disk-full ETA.
   - Anti-alert-fatigue controls: silent warm-up period, cron maintenance windows, `aegisd snooze`, and one-click `[Tandai Normal]` suppression stored in SQLite WAL.
   - Opt-in Layer 1 ML extensions (`markov` sequence anomaly and range-aware `isolation_forest`), disabled by default until enabled in config.
3. **Layer 2 On-Demand Root-Cause Analysis (BYO-AI, Optional):**
   - Read-only **MCP Server** (`aegisd mcp-serve` via `rmcp`) exposing 4 forensic tools directly to Antigravity (AGY) or Claude Code.
   - Optional Ollama / OpenAI-compatible plain-English explainer reading compact redacted forensic bundles (~2 KB).
4. **Layer 3 Guarded Self-Healing (100% Deterministic):**
   - **Type-enforced Capture-Before-Heal:** Remediation executors require a sealed `ForensicReceipt` that can only be produced after persisting redacted logs/metrics/process snapshots to SQLite.
   - Progressive trust modes: `observe` (default from `aegisd init`) -> `approve` (Telegram inline buttons `[Approve Fix]` | `[Snooze 1h]` | `[Tandai Normal]`, outbound long-polling with zero open inbound ports) -> `auto`.
   - Per-target circuit breaker, cooldowns, global blast-radius concurrency lock, static allowlisted actions (zero shell interpolation), and post-heal verification.

## Measured Performance & SLO Verification

Measured on Apple Silicon (single-core Criterion benchmark + live Docker 29.7 Chaos Lab release build):

| Metric | Target SLO | Measured Result | Verification |
| :--- | :--- | :--- | :--- |
| **Drain Mining Throughput (zero-copy `ingest_ref`)** | `>= 200,000` lines/s | **`2,196,800` lines/s** | `cargo bench -p aegis-drain` |
| **Drain Mining Throughput (owned `ingest`)** | `>= 200,000` lines/s | **`1,890,000` lines/s** | `cargo bench -p aegis-drain` |
| **Release Binary Size (stripped thin-LTO)** | `~15 MB` | **`13 MB`** | `target/release/aegisd` |
| **Steady-State Daemon RSS (4 Docker streams + HTTP + TG)** | `< 25 MB` | **`21.6–23.2 MB`** | Live Chaos Lab `ps -o rss` |
| **Peak RSS Under 50k lines/s Log Flood** | `< 60 MB`, 0 OOM | **`28.3 MB`**, 0 OOM, `FATAL` captured | `chaos-lab/run-scenarios.sh` |
| **Cold Start Latency (`check-config`, 5-run median)** | `< 100 ms` | **`8.6 ms`** | CLI timing |
| **Unsafe Code** | `0` | **`0`** (`#![forbid(unsafe_code)]`) | Compiler enforced |

## Architecture Overview

```mermaid
flowchart TD
    S1["File Logs (inode + copytruncate safe)"] --> ING["Priority Backpressure Channel (4096 slots, shed INFO >80%)"]
    S2["Docker Logs, Stats & Die Events (bollard)"] --> ING
    S3["Host Metrics (sysinfo) & HTTP Probes"] --> ING

    ING --> RED["Secret Redactor (aho-corasick + 12 regex rules)"]
    RED --> DRAIN["Drain Log Miner (2.2M lines/s, O(1) LRU)"]
    RED --> FORE["Theil-Sen Forecaster (OOM / Disk ETA)"]

    DRAIN --> LDET["Warm-up, Suppression, Novelty & EWMA/CUSUM"]
    FORE --> CORR["Incident Correlator & Maintenance Filter"]
    LDET --> CORR

    CORR --> SNAP["Forensic Collector -> Sealed ForensicReceipt"]
    SNAP --> DB["SQLite WAL + FTS5"]
    SNAP --> HEAL["Guarded Heal State Machine (Circuit Breaker + Lock)"]

    HEAL -->|"mode = auto"| ACT["Static Allowlisted Executor"]
    HEAL -->|"mode = approve"| TG["Telegram Bot (Long Polling, Chat ID + Single-Use Nonce)"]
    TG -->|"Approve / Snooze / Mark Normal"| HEAL
    ACT --> VER["Post-Heal Verification"]
    VER --> DB
    VER --> TG

    HB["Outbound Dead-Man Heartbeat"] --> EXT["Healthchecks.io / Uptime Kuma"]
    DB --> TUI["Live Ratatui TUI (aegisd tui)"]
    DB --> MCP["Read-Only MCP Server (aegisd mcp-serve)"]
```

## Quick Start

### 1. Build & Initialize

```bash
cargo build --release -p aegisd
./target/release/aegisd init --output config.toml
./target/release/aegisd check-config config.toml --check-live
```

### 2. Run in Safe Dry-Run or Live Mode

```bash
./target/release/aegisd run --config config.toml --dry-run
./target/release/aegisd run --config config.toml
```

### 3. Operational CLI Commands

```bash
# Suppress alerts during a deployment
aegisd snooze 20m --target my-api --reason "deploy v1.4" --config config.toml

# Check learned templates, active incidents, and RSS
aegisd status --config config.toml

# List, inspect, or export a Forensic Bundle for AI investigation
aegisd incidents list --config config.toml
aegisd incidents show <incident-id> --config config.toml
aegisd incidents export <incident-id> --format md --config config.toml

# Run daemon + embedded real-time Web Dashboard on localhost:3000
./target/release/aegisd run --config config.toml --web-bind 127.0.0.1:3000

# Or run the Web Dashboard standalone against an existing SQLite WAL database
./target/release/aegisd web --config config.toml --bind 127.0.0.1:3000

# Open live terminal dashboard (concurrently safe with SQLite WAL)
./target/release/aegisd tui --config config.toml
```

### 4. Connect Read-Only MCP Server (Antigravity / Claude Code)

Add `aegisd mcp-serve` to your MCP client configuration:

```json
{
  "mcpServers": {
    "aegisd": {
      "command": "/usr/local/bin/aegisd",
      "args": ["mcp-serve", "--config", "/etc/aegisd/config.toml"]
    }
  }
}
```

Exposed read-only tools:
- `list_incidents` — filter recorded incidents by state or target
- `get_forensic_bundle` — inspect redacted logs, process snapshot, metrics, and healing audit trail
- `search_log_templates` — FTS5 full-text search across Drain templates
- `get_metric_trends` — retrieve time-series metrics with Theil-Sen trend slope

### 5. Deploy on a Linux VPS (`systemd`)

```bash
# Cross-compile static Linux binary (using cargo-zigbuild or Linux CI runner)
cargo zigbuild --release --target x86_64-unknown-linux-musl -p aegisd

# Install on target VPS (sets up /etc/aegisd, /var/lib/aegisd, and hardened systemd unit)
sudo AEGISD_BINARY=./aegisd ./deploy/install.sh
```

The unit file at `deploy/aegisd.service` enforces `MemoryMax=64M`, `CPUQuota=15%`, `NoNewPrivileges=true`, `ProtectSystem=strict`, and `PrivateTmp=true`.

## Chaos Engineering Lab

Run all 4 live Docker chaos scenarios automatically:

```bash
./chaos-lab/run-scenarios.sh
```

Or launch an interactive live simulation with the **Embedded Web Dashboard** and/or **Terminal TUI**:

```bash
./chaos-lab/demo-live.sh web   # Opens Web Dashboard at http://127.0.0.1:3000
./chaos-lab/demo-live.sh tui   # Opens upgraded 4-tab Terminal TUI directly
./chaos-lab/demo-live.sh both  # Runs Web Dashboard (:3000) + Terminal TUI together
```

| Scenario | Fault Injected | Verified Outcome |
| :--- | :--- | :--- |
| `chaos-memleak` | Leaks +2 MB/s dirty RAM under 128 MB cgroup limit | Predicts OOM (`R²=1.00`), captures forensics, auto-restarts container, verifies recovery |
| `chaos-logflood` | 50,000 `INFO` lines/s + 1 novel `FATAL` containing a Bearer token | Peak RSS stays `28.3 MB` (<60 MB), `FATAL` captured, Bearer secret scrubbed to `[REDACTED]` |
| `chaos-crashloop` | Exits with code `1` every 4.5s | Auto-heals 2 times, trips circuit breaker on attempt #3 -> `ESCALATED` (`blocked_circuit`) |
| `chaos-deadlock` | 0% CPU, HTTP `/health` hangs 8s | Fails HTTP probe, sends Telegram inline buttons, approves valid nonce, restarts & verifies HTTP 200 (`[PULIH]`) |

## Workspace Crates

- `crates/aegis-core` — Domain types, `Clock` / `MockClock`, TOML config schema, strict validator, cron maintenance matcher
- `crates/aegis-store` — SQLite WAL persistence, FTS5 triggers, atomic single-use approval nonces, retention pruner
- `crates/aegis-ingest` — Secret redactor (Aho-Corasick + 12 regex rules), log parser, priority backpressure channel, inode/copytruncate file tailer, Bollard Docker streamer, sysinfo host metrics, HTTP prober, dead-man heartbeat
- `crates/aegis-drain` — Zero-regex Drain log template miner, O(1) arena LRU, SQLite snapshot persistence, Criterion benchmarks
- `crates/aegis-detect` — Streaming EWMA/Z-Score/CUSUM burst detector, Theil-Sen OOM/Disk forecaster, opt-in Markov & Range-Aware Isolation Forest
- `crates/aegis-heal` — Alert-storm correlator, sealed `ForensicReceipt` capture-before-heal, circuit breaker, static allowlisted executor, guarded state machine
- `crates/aegis-notify` — Interactive Telegram long-polling bot, Discord/Slack/generic webhooks, optional Layer 2 Ollama/BYOK explainer
- `crates/aegis-tui` — Upgraded 4-tab `ratatui` terminal dashboard (CPU/RAM/Disk gauges, container OOM sparklines, HTTP probes, live healing timeline, FTS5 search, incident actions)
- `crates/aegis-web` — Single-binary embedded Axum + SSE real-time Web Dashboard (zero CDN deps, interactive charts, Forensic Inspector, Approve/Snooze/Mark Normal/Resolve controls)
- `crates/aegis-mcp` — Read-only `rmcp` stdio MCP server
- `crates/aegisd` — Unified CLI binary, daemon runtime, and interactive `init` wizard

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for detailed design trade-offs, security invariants, and ML evaluation benchmarks.
