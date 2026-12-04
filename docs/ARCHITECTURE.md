# `aegisd` Architecture & Design Trade-offs

## 1. Three-Layer Intelligence Separation

`aegisd` deliberately separates detection, explanation, and execution so that nondeterministic AI models never sit on the 24/7 hot path and never execute commands directly:

| Layer | Role | Mechanism | Determinism |
| :--- | :--- | :--- | :--- |
| **Layer 1 (Hot Path)** | 24/7 log & telemetry anomaly detection | Pure-Rust Drain + EWMA/Z-Score/CUSUM + Theil-Sen slope (+ opt-in Markov & Isolation Forest) | 100% local CPU, zero API cost |
| **Layer 2 (Cold Path)** | On-demand incident root-cause synthesis | Read-only MCP Server (`aegis-mcp`) or optional Ollama/BYOK explainer reading redacted ~2 KB Forensic Bundles | Advisory text only; never blocks healing |
| **Layer 3 (Execution)** | Safe self-healing & human approvals | Guarded Rust state machine (sealed `ForensicReceipt`, circuit breaker, cooldown, blast-radius semaphore, static config enum) | 100% deterministic, zero shell interpolation |

## 2. Core Safety & Engineering Invariants

1. **Zero `unsafe` Code:** `[workspace.lints.rust] unsafe_code = "forbid"` plus crate-level `#![forbid(unsafe_code)]` across every crate.
2. **Type-Enforced Capture-Before-Heal:** `ActionExecutor::execute_guarded` requires `&ForensicReceipt`. `ForensicReceipt` carries a private `_sealed: ()` field inside `aegis-heal::forensics`, making it impossible at compile time to run any healing action without first capturing and committing redacted forensic evidence to SQLite.
3. **Zero Command Injection:** Remediation actions are parsed exclusively as a closed enum (`DockerRestart`, `DockerPruneBuildCache`, `AllowlistedCommand { binary, static_args, timeout_secs }`) from `config.toml`. Validation rejects relative binary paths, shell metacharacters, and shell interpreters (`/bin/sh`, `/bin/bash`, `env`, etc.). Log strings are never interpolated into commands.
4. **Defense-in-Depth Secret Redaction:** `SecretRedactor` runs an Aho-Corasick case-insensitive prefilter so clean log lines take a zero-copy `Cow::Borrowed` fast path, while candidate lines pass through 12 precompiled regex rules (Bearer, Basic, OpenAI/Anthropic `sk-*`, GitHub PATs, AWS `AKIA`/`ASIA`, URI passwords, JWTs, PEM private keys, Slack, Stripe, Telegram bot tokens, and generic `password=`/`api_key=`/`secret=` fields). Redaction runs both at log parsing and defensively inside `forensics::capture_and_persist` (including Docker container inspect JSON).
5. **Deterministic Time (`Clock` Trait):** All timers (warm-up, EWMA buckets, correlation windows, cooldowns, circuit breaker windows, approval TTLs, snoozes, and retention pruning) depend on `Arc<dyn Clock>`. Unit tests inject `MockClock` and execute deterministically in milliseconds with zero sleeps.
6. **Atomic Single-Use Approval Nonces:** Telegram and TUI approvals execute a transactional conditional `UPDATE approval_requests SET status = ? WHERE nonce = ? AND status = 'pending' AND expires_at > ?` inside SQLite WAL, guaranteeing each nonce can be claimed at most once and only before expiry. Telegram callbacks additionally verify `chat_id` against `allowed_chat_ids` before touching the heal engine.
7. **Self-Restart Exit Suppression:** When `aegisd` executes `DockerRestart`, it temporarily suppresses Docker `die` events carrying `exitCode` 137 (SIGKILL) or 143 (SIGTERM) for that target during the restart window so self-initiated restarts do not generate false `container_exit` alerts while genuine `exitCode=1` crashloops remain immediately visible.

## 3. High-Throughput Drain Design (`aegis-drain`)

Achieving **2.2M lines/sec** single-core in 100% safe Rust relies on three key choices:

- **Zero-Regex Byte Masking:** `mask_token` inspects ASCII bytes directly. Pure alphabetic tokens return `Cow::Borrowed` in a single pass with zero heap allocations. Dynamic tokens (`<IP>`, `<UUID>`, `<HEX>`, `<NUM>`, `<TS>`, `<PATH>`, and `key=<MASK>`) are classified using hand-written byte checks.
- **Read-Only Prefix Traversal on Cache Hits:** `DrainMiner` first performs an immutable lookup through the fixed-depth prefix tree (`depth = 4`, level 1 = token length, levels 2..`depth-1` = static tokens or wildcard `<*>`). Only misses enter the mutable insertion path.
- **Arena-Backed O(1) LRU Eviction:** Clusters live in `Vec<Option<ClusterSlot>>` with a `free_slots` freelist and doubly-linked `prev`/`next` indices. Hit promotion and tail eviction run in strict O(1) time and bound memory strictly to `max_clusters` (default `2000`).

### Criterion Benchmark Results

```text
aegis_drain_throughput/ingest_ref_10k_lines
  time:   [4.5200 ms 4.5521 ms 4.5904 ms]
  thrpt:  [2.1785 Melem/s 2.1968 Melem/s 2.2124 Melem/s]

aegis_drain_throughput/ingest_owned_10k_lines
  time:   [5.1306 ms 5.2911 ms 5.5246 ms]
  thrpt:  [1.8101 Melem/s 1.8900 Melem/s 1.9491 Melem/s]
```

## 4. Priority Backpressure Math (`aegis-ingest`)

The ingestion channel is bounded to `4096` slots. When occupancy reaches **80%** (`3276` in-flight items), `PrioritySender` immediately sheds `TRACE`, `DEBUG`, and `INFO` log events (`dropped_low_priority_total++`), reserving the remaining ~820 slots exclusively for `WARN`/`ERROR`/`FATAL` logs and all `MetricSample` points.

Under the live `chaos-logflood` stress test (50,000 `INFO` lines/sec + 1 novel `FATAL` line), `aegisd` peaked at **28.3 MB RSS** (well below the 60 MB SLO) while capturing the single `FATAL` event and scrubbing its Bearer token.

## 5. SQLite WAL Concurrency & FTS5 Indexing (`aegis-store`)

- `PRAGMA journal_mode = WAL`, `synchronous = NORMAL`, `foreign_keys = ON`, and `busy_timeout = 5000` allow `aegisd run` (writer) to run concurrently with `aegisd tui`, `aegisd status`, `aegisd incidents`, and `aegisd mcp-serve` (readers) without SQLite lock errors.
- `log_templates_fts` (external-content FTS5 virtual table) is synchronized automatically via SQLite `AFTER INSERT`, `AFTER UPDATE`, and `AFTER DELETE` triggers so full-text search results are always consistent with `log_templates`.

## 6. Opt-In ML Evaluation (`markov.rs` & `isolation.rs`)

Both v0.2 ML detectors are disabled by default (`enable_markov_sequence = false`, `enable_isolation_forest = false`) and were evaluated against synthetic normal + recurring daily cron workloads vs. injected anomalies (`cargo test -p aegis-detect`):

| Detector | Dataset Workload | Precision | Recall | Cron + Normal FPR | Design Note |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **`MarkovSequenceDetector`** | Request lifecycle + recurring daily cron backup sequences vs. 10 unexpected sequence jumps (`req_start -> unexpected_crash_dump`) | **1.000** | **1.000** | **0.0000** | Learns baseline transitions during warm-up without poisoning on anomalies |
| **Vanilla `IsolationForest`** *(before fix)* | 4D `[cpu%, mem%, load_1m, latency_ms]` bimodal normal (90%) + daily cron (10%) vs. 10 deadlocks + 10 storms | 0.667 | 1.000 | 0.100 | Bimodal masking: rare 10% cron cluster had scores up to `0.699`, overlapping deadlock score `0.657` |
| **Range-Aware `IsolationForest`** *(implemented)* | Same bimodal normal + daily cron workload vs. 10 deadlocks (0% CPU + 8s hang) + 10 storms (`threshold = 0.75`) | **1.000** | **1.000** | **0.000** | Stores node `(min_v, max_v)` support bounds with 25% margin; out-of-range anomalies isolate immediately (`min_anom=0.947` vs `max_normal=0.724`) |

Because real production workloads vary in cron periodicity and warm-up coverage, both detectors remain explicitly opt-in via `[detectors]` in `config.toml`.
