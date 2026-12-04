#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use aegis_core::config::{AiProvider, WebhookKind, parse_duration_secs};
use aegis_core::{
    AegisConfig, AegisError, Clock, ForensicBundle, HealingAuditEntry, HealingOutcome, Incident,
    IncidentState, Result as AegisResult, SystemClock,
};
use aegis_detect::ResourceForecaster;
use aegis_heal::{ApprovalActionResult, ApprovalDecision, HealEngine, LiveActionExecutor};
use aegis_ingest::docker::connect_docker_negotiated;
use aegis_ingest::{current_process_rss_bytes, host_uptime_secs};
use aegis_store::{
    ActiveSnooze, AegisStore, LogTemplateRecord, RecentHealingAudit, StoreStats, SuppressedPattern,
};
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use futures_util::stream::Stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::IntervalStream;
use tracing::{info, warn};

const DASHBOARD_HTML: &str = include_str!("../assets/index.html");

pub struct WebAppState {
    pub config: AegisConfig,
    pub store: AegisStore,
    pub clock: Arc<dyn Clock>,
    pub heal_engine: Arc<HealEngine>,
    pub auth_token: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct HostTelemetrySummary {
    pub cpu_percent: f64,
    pub memory_percent: f64,
    pub memory_used_mb: f64,
    pub memory_total_mb: f64,
    pub load_1m: f64,
    pub disk_mount: String,
    pub disk_percent: f64,
    pub disk_eta_hours: Option<f64>,
    pub uptime_secs: Option<u64>,
    pub cpu_series: Vec<(i64, f64)>,
    pub memory_series: Vec<(i64, f64)>,
    pub disk_series: Vec<(i64, f64)>,
}

#[derive(Debug, Serialize)]
pub struct ContainerHealthCard {
    pub name: String,
    pub mem_mb: f64,
    pub mem_limit_mb: f64,
    pub mem_percent: f64,
    pub cpu_percent: f64,
    pub oom_slope_mb_per_sec: Option<f64>,
    pub oom_eta_hours: Option<f64>,
    pub oom_r_squared: Option<f64>,
    pub oom_risk: bool,
    pub circuit_open: bool,
    pub recent_heals: usize,
    pub latest_incident_id: Option<String>,
    pub mem_series_mb: Vec<(i64, f64)>,
    pub active_incidents: usize,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct FleetLiveHealth {
    pub healthy_units: usize,
    pub warning_units: usize,
    pub critical_units: usize,
    pub total_units: usize,
    pub live_health_percent: u8,
    pub open_circuits: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct PendingApprovalBanner {
    pub incident_id: String,
    pub target: String,
    pub detector: String,
    pub summary: String,
    pub playbook_id: Option<String>,
    pub expires_at: i64,
    pub remaining_secs: i64,
}

#[derive(Debug, Serialize)]
pub struct WebhookStatus {
    pub name: String,
    pub kind: String,
    pub env_set: bool,
}

#[derive(Debug, Serialize)]
pub struct IntegrationsStatus {
    pub telegram_enabled: bool,
    pub telegram_token_set: bool,
    pub telegram_chats: usize,
    pub webhooks: Vec<WebhookStatus>,
    pub heartbeat_enabled: bool,
    pub heartbeat_env_set: bool,
    pub heartbeat_interval_secs: u64,
    pub ai_provider: String,
    pub ai_model: String,
    pub docker_enabled: bool,
    pub http_checks_count: usize,
}

#[derive(Debug, Serialize)]
pub struct HttpProbeCard {
    pub check_name: String,
    pub target: String,
    pub url: String,
    pub ok: Option<bool>,
    pub latency_ms: Option<f64>,
    pub latency_series: Vec<(i64, f64)>,
}

#[derive(Debug, Serialize)]
pub struct PlaybookSummary {
    pub id: String,
    pub trigger_detector: String,
    pub target_pattern: String,
    pub mode: String,
    pub action_type: String,
}

#[derive(Debug, Serialize)]
pub struct DetectorBucket {
    pub key: String,
    pub label: String,
    pub total: usize,
    pub active: usize,
}

#[derive(Debug, Serialize)]
pub struct OverviewPayload {
    pub node_name: String,
    pub dry_run: bool,
    pub db_path: String,
    pub now_unix_secs: i64,
    pub window_secs: u64,
    pub drain_max_clusters: usize,
    pub process_rss_mb: Option<f64>,
    pub stats: StoreStats,
    pub fleet_live: FleetLiveHealth,
    pub host: HostTelemetrySummary,
    pub containers: Vec<ContainerHealthCard>,
    pub http_probes: Vec<HttpProbeCard>,
    pub pending_approvals: Vec<PendingApprovalBanner>,
    pub integrations: IntegrationsStatus,
    pub recent_incidents: Vec<Incident>,
    pub healing_timeline: Vec<RecentHealingAudit>,
    pub detector_counts: Vec<DetectorBucket>,
    pub active_snoozes: Vec<ActiveSnooze>,
    pub playbooks: Vec<PlaybookSummary>,
}

#[derive(Debug, Deserialize)]
struct ResolveAllBody {
    state: Option<String>,
    target: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OverviewQuery {
    window_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct IncidentsQuery {
    state: Option<String>,
    target: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct TemplatesQuery {
    q: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct MetricsQuery {
    target: String,
    metric: String,
    window_hours: Option<u64>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct SnoozeBody {
    target: Option<String>,
    duration: String,
    reason: Option<String>,
}

/// Starts the embedded Axum dashboard server reading SQLite WAL concurrently with `aegisd run`.
pub async fn serve_web(
    config: AegisConfig,
    bind: SocketAddr,
    auth_token: Option<String>,
) -> AegisResult<()> {
    if !bind.ip().is_loopback() && auth_token.is_none() {
        warn!(
            bind = %bind,
            "binding aegisd web to a non-loopback address without --auth-token-env; prefer 127.0.0.1 + SSH tunnel or set an auth token"
        );
    }

    let store = AegisStore::open(&config.general.db_path)?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let docker = if config.sources.docker.enabled {
        connect_docker_negotiated(&config.sources.docker.socket)
            .await
            .ok()
    } else {
        None
    };
    let executor = Arc::new(LiveActionExecutor::new(docker.clone()));
    let heal_engine = Arc::new(HealEngine::new(
        config.clone(),
        store.clone(),
        Arc::clone(&clock),
        executor,
        docker,
        config.general.dry_run,
    ));

    let state = Arc::new(WebAppState {
        config,
        store,
        clock,
        heal_engine,
        auth_token,
    });

    let app = build_router(state);
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| AegisError::Config(format!("failed to bind {bind}: {e}")))?;

    info!(url = %format!("http://{bind}"), "aegisd embedded web dashboard listening");
    println!("aegisd Web Dashboard listening on http://{bind}");
    if bind.ip().is_loopback() {
        println!(
            "  Remote VPS tip: ssh -L {}:127.0.0.1:{} user@your-vps",
            bind.port(),
            bind.port()
        );
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| AegisError::Config(format!("web server error: {e}")))?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to register SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

pub fn build_router(state: Arc<WebAppState>) -> Router {
    let api_routes = Router::new()
        .route("/overview", get(api_overview))
        .route("/stream", get(api_stream))
        .route("/metrics", get(api_metrics))
        .route("/incidents", get(api_incidents_list))
        .route("/incidents/resolve-all", post(api_incidents_resolve_all))
        .route("/incidents/{id}", get(api_incident_detail))
        .route("/incidents/{id}/approve", post(api_incident_approve))
        .route("/incidents/{id}/resolve", post(api_incident_resolve))
        .route(
            "/incidents/{id}/mark-normal",
            post(api_incident_mark_normal),
        )
        .route("/incidents/{id}/snooze", post(api_incident_snooze))
        .route("/templates", get(api_templates))
        .route("/snoozes", get(api_snoozes_list).post(api_snoozes_create))
        .route("/snoozes/{id}", delete(api_snoozes_delete))
        .route("/suppressions", get(api_suppressions_list))
        .route("/suppressions/{id}", delete(api_suppressions_delete))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth_guard,
        ));

    Router::new()
        .route("/", get(index_page))
        .nest("/api", api_routes)
        .with_state(state)
}

async fn auth_guard(State(state): State<Arc<WebAppState>>, req: Request, next: Next) -> Response {
    let Some(expected) = state.auth_token.as_deref() else {
        return next.run(req).await;
    };

    let header_ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|tok| tok == expected);

    let query_ok = req.uri().query().is_some_and(|q| {
        q.split('&').any(|pair| {
            pair.strip_prefix("token=")
                .is_some_and(|tok| tok == expected)
        })
    });

    if header_ok || query_ok {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized: valid bearer token required" })),
        )
            .into_response()
    }
}

async fn index_page() -> Response {
    let mut resp = Html(DASHBOARD_HTML).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn api_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn build_overview(state: &WebAppState, window_secs: u64) -> AegisResult<OverviewPayload> {
    let clamped_window = window_secs.clamp(60, 86_400);
    let now = state.clock.now_unix_secs();
    let since_window = now.saturating_sub(clamped_window as i64);
    let since_recent = now.saturating_sub(clamped_window.min(900) as i64);

    let stats = state.store.summary_stats(now)?;
    let recent_incidents = state.store.list_incidents(None, None, 60)?;
    let healing_timeline = state.store.list_recent_healing_audits(30)?;
    let active_snoozes = state.store.list_active_snoozes(now)?;
    let latest_samples = state.store.latest_metrics_snapshot(since_window)?;

    let mut latest_map: BTreeMap<(String, String), f64> = BTreeMap::new();
    for s in &latest_samples {
        latest_map.insert((s.target.clone(), s.metric_name.clone()), s.value);
    }

    let node = &state.config.general.node_name;
    let cpu_series = series_pairs(&state.store, node, "host_cpu_percent", since_window, 60)?;
    let memory_series = series_pairs(&state.store, node, "host_memory_percent", since_window, 60)?;
    let disk_mount = state
        .config
        .sources
        .host_metrics
        .disk_mounts
        .first()
        .map(String::as_str)
        .unwrap_or("/");
    let disk_series = series_pairs(
        &state.store,
        disk_mount,
        "disk_used_percent",
        since_window,
        60,
    )?;

    let disk_forecast = ResourceForecaster::forecast_points(&disk_series, 100.0);
    let host = HostTelemetrySummary {
        cpu_percent: latest_map
            .get(&(node.clone(), "host_cpu_percent".into()))
            .copied()
            .unwrap_or(0.0),
        memory_percent: latest_map
            .get(&(node.clone(), "host_memory_percent".into()))
            .copied()
            .unwrap_or(0.0),
        memory_used_mb: latest_map
            .get(&(node.clone(), "host_memory_used_bytes".into()))
            .copied()
            .unwrap_or(0.0)
            / (1024.0 * 1024.0),
        memory_total_mb: latest_map
            .get(&(node.clone(), "host_memory_total_bytes".into()))
            .copied()
            .unwrap_or(0.0)
            / (1024.0 * 1024.0),
        load_1m: latest_map
            .get(&(node.clone(), "host_load_1m".into()))
            .copied()
            .unwrap_or(0.0),
        disk_mount: disk_mount.to_string(),
        disk_percent: latest_map
            .get(&(disk_mount.to_string(), "disk_used_percent".into()))
            .copied()
            .unwrap_or(0.0),
        disk_eta_hours: disk_forecast.map(|f| f.eta_hours),
        uptime_secs: host_uptime_secs(),
        cpu_series,
        memory_series,
        disk_series,
    };

    // Identify targets with an unresolved escalated incident whose audit shows BlockedCircuit.
    let escalated_ids: BTreeSet<&str> = recent_incidents
        .iter()
        .filter(|i| i.state == IncidentState::Escalated)
        .map(|i| i.id.as_str())
        .collect();
    let mut open_circuit_targets: BTreeSet<String> = BTreeSet::new();
    for audit in &healing_timeline {
        if audit.outcome == HealingOutcome::BlockedCircuit
            && escalated_ids.contains(audit.incident_id.as_str())
        {
            open_circuit_targets.insert(audit.target.clone());
        }
    }

    // Discover container targets from both metric telemetry and config include_containers.
    let mut container_names: BTreeSet<String> = BTreeSet::new();
    for c in &state.config.sources.docker.include_containers {
        if !c.contains('*') {
            container_names.insert(c.clone());
        }
    }
    for s in &latest_samples {
        if s.metric_name.starts_with("container_") {
            container_names.insert(s.target.clone());
        }
    }

    let oom_warn_h = state.config.detectors.oom_eta_warn_hours;
    let mut containers = Vec::with_capacity(container_names.len());
    for cname in container_names {
        let mem_bytes = latest_map
            .get(&(cname.clone(), "container_memory_bytes".into()))
            .copied()
            .unwrap_or(0.0);
        let limit_bytes = latest_map
            .get(&(cname.clone(), "container_memory_limit_bytes".into()))
            .copied()
            .unwrap_or(0.0);
        let mem_pct = latest_map
            .get(&(cname.clone(), "container_memory_percent".into()))
            .copied()
            .unwrap_or_else(|| {
                if limit_bytes > 0.0 {
                    (mem_bytes / limit_bytes) * 100.0
                } else {
                    0.0
                }
            });
        let cpu_pct = latest_map
            .get(&(cname.clone(), "container_cpu_percent".into()))
            .copied()
            .unwrap_or(0.0);

        let raw_mem_series = series_pairs(
            &state.store,
            &cname,
            "container_memory_bytes",
            since_recent,
            60,
        )?;
        let forecast = if limit_bytes > 0.0 {
            ResourceForecaster::forecast_points(&raw_mem_series, limit_bytes)
        } else {
            None
        };
        let mem_series_mb: Vec<(i64, f64)> = raw_mem_series
            .into_iter()
            .map(|(t, b)| (t, (b / (1024.0 * 1024.0) * 100.0).round() / 100.0))
            .collect();

        let active_inc = recent_incidents
            .iter()
            .filter(|i| i.target == cname && i.state.is_active())
            .count();
        let latest_inc = recent_incidents.iter().find(|i| i.target == cname);
        let circuit_open = open_circuit_targets.contains(&cname);
        let oom_risk = forecast
            .map(|f| f.eta_hours.is_finite() && f.eta_hours <= oom_warn_h)
            .unwrap_or(false)
            || mem_pct >= 85.0;
        let recent_heals = healing_timeline
            .iter()
            .filter(|h| h.target == cname && h.outcome == HealingOutcome::Success)
            .count();

        let has_awaiting = recent_incidents
            .iter()
            .any(|i| i.target == cname && i.state == IncidentState::AwaitingApproval);
        let has_escalated_exit = recent_incidents.iter().any(|i| {
            i.target == cname
                && i.state == IncidentState::Escalated
                && i.detector == aegis_core::DetectorKind::ContainerExit
        });
        let has_escalated = recent_incidents
            .iter()
            .any(|i| i.target == cname && i.state == IncidentState::Escalated);
        let has_healed = recent_incidents
            .iter()
            .any(|i| i.target == cname && i.state == IncidentState::Cooldown);

        let status = if circuit_open {
            "circuit_open".to_string()
        } else if has_awaiting {
            "awaiting_approval".to_string()
        } else if has_escalated_exit && mem_bytes == 0.0 {
            "crashing".to_string()
        } else if has_escalated {
            "escalated".to_string()
        } else if oom_risk {
            "oom_watch".to_string()
        } else if has_healed {
            "healed".to_string()
        } else if mem_bytes > 0.0 || cpu_pct > 0.0 {
            "healthy".to_string()
        } else {
            "idle".to_string()
        };

        containers.push(ContainerHealthCard {
            name: cname,
            mem_mb: mem_bytes / (1024.0 * 1024.0),
            mem_limit_mb: limit_bytes / (1024.0 * 1024.0),
            mem_percent: mem_pct,
            cpu_percent: cpu_pct,
            oom_slope_mb_per_sec: forecast.map(|f| f.slope_per_sec / (1024.0 * 1024.0)),
            oom_eta_hours: forecast.map(|f| f.eta_hours),
            oom_r_squared: forecast.map(|f| f.r_squared),
            oom_risk,
            circuit_open,
            recent_heals,
            latest_incident_id: latest_inc.map(|i| i.id.clone()),
            mem_series_mb,
            active_incidents: active_inc,
            status,
        });
    }

    // Sort containers Worst-First so crashloops & open circuits are NEVER hidden below healthy apps.
    containers.sort_by(|a, b| {
        container_severity_rank(&a.status)
            .cmp(&container_severity_rank(&b.status))
            .then_with(|| {
                b.mem_percent
                    .partial_cmp(&a.mem_percent)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| {
                b.mem_mb
                    .partial_cmp(&a.mem_mb)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut http_probes = Vec::with_capacity(state.config.sources.http_checks.len());
    for check in &state.config.sources.http_checks {
        let target = check.target.clone().unwrap_or_else(|| check.name.clone());
        let ok_key = format!("http_probe_ok:{}", check.name);
        let lat_key = format!("http_probe_latency_ms:{}", check.name);
        let ok = latest_map.get(&(target.clone(), ok_key)).map(|&v| v >= 0.5);
        let latency_ms = latest_map.get(&(target.clone(), lat_key.clone())).copied();
        let latency_series = series_pairs(&state.store, &target, &lat_key, since_window, 40)?;
        http_probes.push(HttpProbeCard {
            check_name: check.name.clone(),
            target,
            url: check.url.clone(),
            ok,
            latency_ms,
            latency_series,
        });
    }

    // Compute LIVE fleet health from monitored units (containers + HTTP probes), not historical rows.
    let mut healthy_units = 0usize;
    let mut warning_units = 0usize;
    let mut critical_units = 0usize;
    for c in &containers {
        match c.status.as_str() {
            "circuit_open" | "crashing" | "escalated" => critical_units += 1,
            "awaiting_approval" | "oom_watch" => warning_units += 1,
            _ => healthy_units += 1,
        }
    }
    for p in &http_probes {
        match p.ok {
            Some(true) => healthy_units += 1,
            Some(false) => critical_units += 1,
            None => warning_units += 1,
        }
    }
    let total_units = healthy_units + warning_units + critical_units;
    let live_health_percent = (healthy_units * 100)
        .checked_div(total_units)
        .unwrap_or(100) as u8;
    let fleet_live = FleetLiveHealth {
        healthy_units,
        warning_units,
        critical_units,
        total_units,
        live_health_percent,
        open_circuits: open_circuit_targets.into_iter().collect(),
    };

    // Active approval requests for 1-click Overview banner triage.
    let mut pending_approvals = Vec::new();
    for inc in &recent_incidents {
        if inc.state == IncidentState::AwaitingApproval
            && let Ok(Some(req)) = state.store.get_pending_approval_for_incident(&inc.id)
        {
            pending_approvals.push(PendingApprovalBanner {
                incident_id: inc.id.clone(),
                target: inc.target.clone(),
                detector: inc.detector.as_str().to_string(),
                summary: inc.summary.clone(),
                playbook_id: inc.playbook_id.clone(),
                expires_at: req.expires_at,
                remaining_secs: req.expires_at.saturating_sub(now).max(0),
            });
        }
    }

    let webhooks = state
        .config
        .webhooks
        .iter()
        .map(|w| WebhookStatus {
            name: w.name.clone(),
            kind: match w.kind {
                WebhookKind::Discord => "discord".into(),
                WebhookKind::Slack => "slack".into(),
                WebhookKind::Generic => "generic".into(),
            },
            env_set: std::env::var(&w.url_env)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false),
        })
        .collect();
    let ai_provider = match state.config.ai_explainer.provider {
        AiProvider::None => "none",
        AiProvider::Ollama => "ollama",
        AiProvider::OpenaiCompatible => "openai_compatible",
    }
    .to_string();
    let integrations = IntegrationsStatus {
        telegram_enabled: state.config.telegram.enabled,
        telegram_token_set: std::env::var(&state.config.telegram.bot_token_env)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false),
        telegram_chats: state.config.telegram.allowed_chat_ids.len(),
        webhooks,
        heartbeat_enabled: state.config.heartbeat.enabled,
        heartbeat_env_set: state.config.heartbeat.enabled
            && std::env::var(&state.config.heartbeat.url_env)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false),
        heartbeat_interval_secs: state.config.heartbeat.interval_secs,
        ai_provider,
        ai_model: state.config.ai_explainer.model.clone(),
        docker_enabled: state.config.sources.docker.enabled,
        http_checks_count: state.config.sources.http_checks.len(),
    };

    let playbooks = state
        .config
        .playbooks
        .iter()
        .map(|pb| PlaybookSummary {
            id: pb.id.clone(),
            trigger_detector: pb.trigger_detector.clone(),
            target_pattern: pb.target_pattern.clone(),
            mode: pb.mode.as_str().to_string(),
            action_type: pb.action.action_type_name().to_string(),
        })
        .collect();

    let detector_specs: &[(&str, &str)] = &[
        ("memory_leak_eta", "OOM"),
        ("http_probe_failed", "HTTP"),
        ("container_exit", "EXIT"),
        ("log_novelty", "NOV"),
        ("log_burst", "BRST"),
    ];
    let detector_counts = detector_specs
        .iter()
        .map(|(det_key, short)| {
            let matching: Vec<&Incident> = recent_incidents
                .iter()
                .filter(|inc| inc.detector.as_str() == *det_key)
                .collect();
            let active = matching.iter().filter(|inc| inc.state.is_active()).count();
            DetectorBucket {
                key: (*det_key).to_string(),
                label: (*short).to_string(),
                total: matching.len(),
                active,
            }
        })
        .collect();

    Ok(OverviewPayload {
        node_name: state.config.general.node_name.clone(),
        dry_run: state.heal_engine.is_dry_run(),
        db_path: state.config.general.db_path.display().to_string(),
        now_unix_secs: now,
        window_secs: clamped_window,
        drain_max_clusters: state.config.drain.max_clusters,
        process_rss_mb: current_process_rss_bytes().map(|b| b as f64 / (1024.0 * 1024.0)),
        stats,
        fleet_live,
        host,
        containers,
        http_probes,
        pending_approvals,
        integrations,
        recent_incidents,
        healing_timeline,
        detector_counts,
        active_snoozes,
        playbooks,
    })
}

fn container_severity_rank(status: &str) -> u8 {
    match status {
        "circuit_open" => 0,
        "crashing" => 1,
        "awaiting_approval" => 2,
        "escalated" => 3,
        "oom_watch" => 4,
        "healed" => 5,
        "healthy" => 6,
        _ => 7,
    }
}

fn series_pairs(
    store: &AegisStore,
    target: &str,
    metric: &str,
    since_secs: i64,
    limit: usize,
) -> AegisResult<Vec<(i64, f64)>> {
    Ok(store
        .get_metric_series(target, metric, since_secs, limit)?
        .into_iter()
        .map(|s| (s.timestamp_secs, s.value))
        .collect())
}

async fn api_overview(
    State(state): State<Arc<WebAppState>>,
    Query(q): Query<OverviewQuery>,
) -> Response {
    let win = q.window_secs.unwrap_or(900);
    match build_overview(&state, win) {
        Ok(payload) => Json(payload).into_response(),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn api_stream(
    State(state): State<Arc<WebAppState>>,
    Query(q): Query<OverviewQuery>,
) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let win = q.window_secs.unwrap_or(900);
    let interval = tokio::time::interval(Duration::from_secs(2));
    let stream = IntervalStream::new(interval).map(move |_| {
        let data = match build_overview(&state, win) {
            Ok(payload) => serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into()),
            Err(err) => json!({ "error": err.to_string() }).to_string(),
        };
        Ok(SseEvent::default().event("overview").data(data))
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

async fn api_metrics(
    State(state): State<Arc<WebAppState>>,
    Query(q): Query<MetricsQuery>,
) -> Response {
    let now = state.clock.now_unix_secs();
    let window_hours = q.window_hours.unwrap_or(1).clamp(1, 168);
    let since = now.saturating_sub((window_hours as i64) * 3_600);
    let limit = q.limit.unwrap_or(120).clamp(1, 500);

    match state
        .store
        .get_metric_series(&q.target, &q.metric, since, limit)
    {
        Ok(samples) => {
            let pts: Vec<(i64, f64)> = samples
                .iter()
                .map(|s| (s.timestamp_secs, s.value))
                .collect();
            let max_v = samples.iter().map(|s| s.value).reduce(f64::max);
            let min_v = samples.iter().map(|s| s.value).reduce(f64::min);
            let cap_hint = if q.metric.ends_with("_percent") {
                100.0
            } else {
                max_v.unwrap_or(1.0) * 1.25
            };
            let forecast = ResourceForecaster::forecast_points(&pts, cap_hint);
            Json(json!({
                "target": q.target,
                "metric": q.metric,
                "min": min_v,
                "max": max_v,
                "samples": samples,
                "forecast": forecast.map(|f| json!({
                    "slope_per_sec": f.slope_per_sec,
                    "r_squared": f.r_squared,
                    "eta_hours": f.eta_hours,
                })),
            }))
            .into_response()
        }
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn api_incidents_list(
    State(state): State<Arc<WebAppState>>,
    Query(q): Query<IncidentsQuery>,
) -> Response {
    let state_filter = match q.state.as_deref() {
        Some(s) if !s.trim().is_empty() && s != "all" => match IncidentState::from_str(s) {
            Ok(parsed) => Some(parsed),
            Err(e) => return api_error(StatusCode::BAD_REQUEST, e.to_string()),
        },
        _ => None,
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 200);
    match state
        .store
        .list_incidents(state_filter, q.target.as_deref(), limit)
    {
        Ok(incidents) => Json(json!({ "incidents": incidents })).into_response(),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn api_incident_detail(
    State(state): State<Arc<WebAppState>>,
    Path(id): Path<String>,
) -> Response {
    let inc = match state.store.get_incident(&id) {
        Ok(Some(i)) => i,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, format!("incident '{id}' not found")),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let bundle = match state.store.get_forensic_snapshot(&id) {
        Ok(b) => b,
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let audits = match state.store.list_healing_audit(&id) {
        Ok(a) => a,
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let pending_approval = state
        .store
        .get_pending_approval_for_incident(&id)
        .ok()
        .flatten();
    let export_markdown = render_markdown_bundle(
        &state.config.general.node_name,
        &inc,
        bundle.as_ref(),
        &audits,
    );

    Json(json!({
        "incident": inc,
        "forensic_bundle": bundle,
        "healing_audit_log": audits,
        "pending_approval": pending_approval,
        "export_markdown": export_markdown,
    }))
    .into_response()
}

async fn api_incident_approve(
    State(state): State<Arc<WebAppState>>,
    Path(id): Path<String>,
) -> Response {
    let req = match state.store.get_pending_approval_for_incident(&id) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return api_error(
                StatusCode::CONFLICT,
                format!("no pending approval token found for incident '{id}'"),
            );
        }
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };

    match state
        .heal_engine
        .handle_approval_decision(&req.nonce, ApprovalDecision::Approve, "web")
        .await
    {
        Ok(ApprovalActionResult::Healed { incident, details }) => Json(json!({
            "status": "healed",
            "message": format!("Fix executed and verified: {details}"),
            "incident": incident,
        }))
        .into_response(),
        Ok(ApprovalActionResult::Escalated { incident, reason }) => Json(json!({
            "status": "escalated",
            "message": format!("Action escalated: {reason}"),
            "incident": incident,
        }))
        .into_response(),
        Ok(ApprovalActionResult::Rejected { reason }) => api_error(StatusCode::CONFLICT, reason),
        Ok(_) => Json(json!({ "status": "ok" })).into_response(),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn api_incident_resolve(
    State(state): State<Arc<WebAppState>>,
    Path(id): Path<String>,
) -> Response {
    match state.heal_engine.resolve_incident(&id).await {
        Ok(Some(inc)) => Json(json!({
            "status": "resolved",
            "message": format!("Incident '{}' resolved and circuit breaker reset", inc.id),
            "incident": inc,
        }))
        .into_response(),
        Ok(None) => api_error(StatusCode::NOT_FOUND, format!("incident '{id}' not found")),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn api_incidents_resolve_all(
    State(state): State<Arc<WebAppState>>,
    body: Option<Json<ResolveAllBody>>,
) -> Response {
    let target_filter = body
        .as_ref()
        .and_then(|b| b.target.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let state_mode = body
        .as_ref()
        .and_then(|b| b.state.as_deref())
        .unwrap_or("escalated");

    let list = match state.store.list_incidents(None, target_filter, 200) {
        Ok(l) => l,
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };

    let mut resolved_count = 0usize;
    for inc in list {
        let should_resolve = match state_mode {
            "all" | "active" => inc.state.is_active(),
            _ => inc.state == IncidentState::Escalated,
        };
        if should_resolve
            && state
                .heal_engine
                .resolve_incident(&inc.id)
                .await
                .ok()
                .flatten()
                .is_some()
        {
            resolved_count += 1;
        }
    }

    Json(json!({
        "status": "resolved",
        "resolved_count": resolved_count,
        "message": format!("Resolved {resolved_count} incident(s) and reset circuit breakers"),
    }))
    .into_response()
}

async fn api_incident_mark_normal(
    State(state): State<Arc<WebAppState>>,
    Path(id): Path<String>,
) -> Response {
    let inc = match state.store.get_incident(&id) {
        Ok(Some(i)) => i,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, format!("incident '{id}' not found")),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };

    // If a pending approval exists, claim it via HealEngine; otherwise suppress & resolve directly.
    if let Ok(Some(req)) = state.store.get_pending_approval_for_incident(&id) {
        match state
            .heal_engine
            .handle_approval_decision(&req.nonce, ApprovalDecision::MarkNormal, "web")
            .await
        {
            Ok(ApprovalActionResult::MarkedNormal { incident }) => {
                return Json(json!({
                    "status": "marked_normal",
                    "message": format!("Pattern {} on '{}' marked normal", incident.pattern_hash, incident.target),
                    "incident": incident,
                }))
                .into_response();
            }
            Ok(ApprovalActionResult::Rejected { reason }) => {
                return api_error(StatusCode::CONFLICT, reason);
            }
            Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
            _ => {}
        }
    }

    let now = state.clock.now_unix_secs();
    if let Err(err) = state.store.add_suppressed_pattern(
        &inc.target,
        inc.detector.as_str(),
        &inc.pattern_hash,
        Some("marked normal via web dashboard"),
        now,
        None,
    ) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
    }
    let _ = state.heal_engine.resolve_incident(&inc.id).await;
    Json(json!({
        "status": "marked_normal",
        "message": format!("Pattern {} on '{}' suppressed and incident resolved", inc.pattern_hash, inc.target),
    }))
    .into_response()
}

async fn api_incident_snooze(
    State(state): State<Arc<WebAppState>>,
    Path(id): Path<String>,
    body: Option<Json<SnoozeBody>>,
) -> Response {
    let inc = match state.store.get_incident(&id) {
        Ok(Some(i)) => i,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, format!("incident '{id}' not found")),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let duration_str = body.as_ref().map(|b| b.duration.as_str()).unwrap_or("1h");
    let secs = match parse_duration_secs(duration_str) {
        Ok(s) => s,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let now = state.clock.now_unix_secs();
    let expires_at = now.saturating_add(secs as i64);
    if let Err(err) = state.store.add_snooze(
        &inc.target,
        Some("snoozed via web dashboard"),
        now,
        expires_at,
    ) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
    }
    let _ = state.heal_engine.resolve_incident(&inc.id).await;
    Json(json!({
        "status": "snoozed",
        "message": format!("Target '{}' snoozed for {duration_str}", inc.target),
        "expires_at": expires_at,
    }))
    .into_response()
}

async fn api_templates(
    State(state): State<Arc<WebAppState>>,
    Query(q): Query<TemplatesQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 250);
    let query = q.q.unwrap_or_default();
    let res: AegisResult<Vec<LogTemplateRecord>> = if query.trim().is_empty() {
        state.store.list_log_templates(limit)
    } else {
        state.store.search_log_templates_fts(&query, limit)
    };
    match res {
        Ok(templates) => Json(json!({ "templates": templates })).into_response(),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn api_snoozes_list(State(state): State<Arc<WebAppState>>) -> Response {
    let now = state.clock.now_unix_secs();
    match state.store.list_active_snoozes(now) {
        Ok(snoozes) => Json(json!({ "snoozes": snoozes })).into_response(),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn api_snoozes_create(
    State(state): State<Arc<WebAppState>>,
    Json(body): Json<SnoozeBody>,
) -> Response {
    let secs = match parse_duration_secs(&body.duration) {
        Ok(s) => s,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err.to_string()),
    };
    let target = body
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("*");
    let now = state.clock.now_unix_secs();
    let expires_at = now.saturating_add(secs as i64);
    match state
        .store
        .add_snooze(target, body.reason.as_deref(), now, expires_at)
    {
        Ok(id) => Json(json!({
            "id": id,
            "target": target,
            "expires_at": expires_at,
            "message": format!("Snooze active for '{target}' ({})", body.duration),
        }))
        .into_response(),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn api_snoozes_delete(
    State(state): State<Arc<WebAppState>>,
    Path(id): Path<i64>,
) -> Response {
    match state.store.delete_snooze(id) {
        Ok(deleted) => Json(json!({ "deleted": deleted })).into_response(),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn api_suppressions_list(State(state): State<Arc<WebAppState>>) -> Response {
    let now = state.clock.now_unix_secs();
    let res: AegisResult<Vec<SuppressedPattern>> = state.store.list_suppressed_patterns(now);
    match res {
        Ok(suppressions) => Json(json!({ "suppressions": suppressions })).into_response(),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn api_suppressions_delete(
    State(state): State<Arc<WebAppState>>,
    Path(id): Path<i64>,
) -> Response {
    match state.store.delete_suppressed_pattern(id) {
        Ok(deleted) => Json(json!({ "deleted": deleted })).into_response(),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

fn render_markdown_bundle(
    node_name: &str,
    inc: &Incident,
    bundle: Option<&ForensicBundle>,
    audits: &[HealingAuditEntry],
) -> String {
    let mut md = format!(
        "# Forensic Incident Bundle — `{id}`\n\n\
         - **Node:** `{node}`\n\
         - **Target:** `{target}`\n\
         - **Detector:** `{detector}` ({severity})\n\
         - **State:** `{state}` (retries={retries})\n\
         - **Playbook:** `{playbook}`\n\
         - **Created:** `{created}`\n\
         - **Summary:** {summary}\n",
        id = inc.id,
        node = node_name,
        target = inc.target,
        detector = inc.detector.as_str(),
        severity = inc.severity.as_str(),
        state = inc.state.as_str(),
        retries = inc.retry_count,
        playbook = inc.playbook_id.as_deref().unwrap_or("none"),
        created = fmt_ts(inc.created_at),
        summary = inc.summary,
    );

    if let Some(b) = bundle {
        md.push_str("\n## Recent Logs (Redacted)\n\n```text\n");
        for l in &b.recent_logs {
            md.push_str(l);
            md.push('\n');
        }
        md.push_str("```\n");
        if let Ok(ctx) = serde_json::to_string_pretty(&b.metric_context) {
            md.push_str("\n## Metric Context\n\n```json\n");
            md.push_str(&ctx);
            md.push_str("\n```\n");
        }
        if let Some(ref ai) = b.ai_explanation {
            md.push_str("\n## AI Root-Cause Hint\n\n");
            md.push_str(ai);
            md.push('\n');
        }
    }

    if !audits.is_empty() {
        md.push_str("\n## Healing Audit Trail\n\n");
        for a in audits {
            md.push_str(&format!(
                "- `{}` | playbook=`{}` | action=`{}` | outcome=`{}` | by=`{}` | {}\n",
                fmt_ts(a.executed_at),
                a.playbook_id,
                a.action_type,
                a.outcome.as_str(),
                a.approved_by.as_deref().unwrap_or("-"),
                a.details.as_deref().unwrap_or(""),
            ));
        }
    }

    md
}

fn fmt_ts(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|d| d.to_rfc3339())
        .unwrap_or_else(|| ts.to_string())
}

#[cfg(test)]
mod tests {
    use aegis_core::{AnomalySignal, DetectorKind, IncidentSeverity, MetricSample, MockClock};
    use aegis_heal::MockActionExecutor;
    use axum::body::Body;
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;

    fn test_state(auth_token: Option<String>) -> (Arc<WebAppState>, Arc<MockActionExecutor>) {
        let cfg = AegisConfig::from_toml_str(
            r#"
[general]
node_name = "vps-web-test"
db_path = ":memory:"

[sources.docker]
enabled = false
include_containers = ["api", "postgres"]

[[sources.http_checks]]
name = "api-health"
url = "http://127.0.0.1:8080/health"
target = "postgres"

[[playbooks]]
id = "approve-pg"
trigger_detector = "http_probe_failed"
target_pattern = "postgres"
mode = "approve"
action = { type = "docker_restart", timeout_secs = 15 }
verify_delay_secs = 0
"#,
        )
        .unwrap();

        let store = AegisStore::open_in_memory().unwrap();
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let exec = Arc::new(MockActionExecutor::new(true, true));
        let engine = Arc::new(HealEngine::new(
            cfg.clone(),
            store.clone(),
            clock.clone(),
            exec.clone(),
            None,
            false,
        ));
        (
            Arc::new(WebAppState {
                config: cfg,
                store,
                clock,
                heal_engine: engine,
                auth_token,
            }),
            exec,
        )
    }

    #[tokio::test]
    async fn web_dashboard_api_serves_overview_incidents_approval_and_snooze() {
        let (state, exec) = test_state(None);
        state
            .store
            .upsert_log_template(&LogTemplateRecord {
                id: 0,
                source: "docker:api".into(),
                template_hash: "th1".into(),
                template_text: "connection timeout to <IP>".into(),
                first_seen: 1_700_000_000,
                last_seen: 1_700_000_000,
                total_count: 12,
                ewma_rate: 1.2,
                ewma_var: 0.1,
            })
            .unwrap();
        state
            .store
            .insert_metric_sample(&MetricSample {
                timestamp_secs: 1_700_000_000,
                target: "vps-web-test".into(),
                metric_name: "host_cpu_percent".into(),
                value: 24.5,
            })
            .unwrap();

        // Create a real awaiting_approval incident via HealEngine.
        let ev = state
            .heal_engine
            .handle_signal(
                AnomalySignal {
                    timestamp_secs: 1_700_000_000,
                    target: "postgres".into(),
                    detector: DetectorKind::HttpProbeFailed,
                    severity: IncidentSeverity::High,
                    score: 8.0,
                    pattern_hash: "ph-pg".into(),
                    summary: "HTTP health check failed".into(),
                    evidence: vec![],
                },
                vec!["ERROR timeout Bearer secret_web_tok".into()],
                json!({"http_probe_ok": 0.0}),
            )
            .await
            .unwrap()
            .unwrap();
        let inc_id = match ev {
            aegis_heal::HealEvent::AwaitingApproval { incident, .. } => incident.id,
            other => panic!("expected AwaitingApproval, got {other:?}"),
        };

        let app = build_router(Arc::clone(&state));

        // 1. Index HTML serves cleanly.
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 2. Overview returns stats & containers.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/overview")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let overview: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(overview["node_name"], "vps-web-test");
        assert_eq!(overview["stats"]["active_incidents_count"], 1);
        assert_eq!(overview["pending_approvals"].as_array().unwrap().len(), 1);
        assert_eq!(overview["containers"][0]["name"], "postgres");
        assert_eq!(overview["containers"][0]["status"], "awaiting_approval");
        assert!(overview["fleet_live"]["total_units"].as_u64().unwrap() >= 2);
        assert_eq!(overview["integrations"]["http_checks_count"], 1);

        // 3. Detail includes redacted logs and Markdown export.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/incidents/{inc_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let detail: Value = serde_json::from_slice(&bytes).unwrap();
        let md = detail["export_markdown"].as_str().unwrap();
        assert!(md.contains("[REDACTED]"));
        assert!(!md.contains("secret_web_tok"));

        // 4. Approve via Web API executes the guarded playbook!
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/incidents/{inc_id}/approve"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(exec.recorded_calls().len(), 1);

        // 5. FTS5 templates search works via Web API.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/templates?q=timeout")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let tmpls: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(tmpls["templates"].as_array().unwrap().len(), 1);

        // 6. Create snooze via Web API.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/snoozes")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"target":"api","duration":"15m","reason":"deploy"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(state.store.is_snoozed("api", 1_700_000_005).unwrap());

        // 7. Bulk resolve endpoint cleans up active incidents cleanly.
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/incidents/resolve-all")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"state":"all"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn web_api_enforces_optional_bearer_token() {
        let (state, _) = test_state(Some("super-secret-token".into()));
        let app = build_router(state);

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/overview")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let auth = app
            .oneshot(
                Request::builder()
                    .uri("/api/overview")
                    .header(header::AUTHORIZATION, "Bearer super-secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth.status(), StatusCode::OK);
    }
}
