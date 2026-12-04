use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aegis_core::{AegisConfig, Clock, IngestEvent, MetricSample, Result, SystemClock};
use aegis_detect::{LogAnomalyDetector, MetricAnomalyDetector};
use aegis_heal::{HealEngine, HealEvent, LiveActionExecutor, LogRingBuffer};
use aegis_ingest::docker::connect_docker_negotiated;
use aegis_ingest::{
    DEFAULT_CHANNEL_CAPACITY, DockerIngestor, FileTailer, HeartbeatRunner, HostMetricsCollector,
    HttpHealthProber, priority_channel,
};
use aegis_notify::{AiExplainer, TelegramBot, WebhookDispatcher};
use aegis_store::AegisStore;
use serde_json::{Map, Value, json};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

/// Runs the complete `aegisd` monitoring, anomaly detection, forensic capture,
/// guarded self-healing, optional embedded web UI, and notification daemon until SIGINT/SIGTERM.
pub async fn run_daemon(
    config: AegisConfig,
    dry_run_flag: bool,
    web_bind: Option<SocketAddr>,
) -> Result<()> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let store = AegisStore::open(&config.general.db_path)?;
    let effective_dry_run = dry_run_flag || config.general.dry_run;

    info!(
        node = %config.general.node_name,
        db = %config.general.db_path.display(),
        dry_run = effective_dry_run,
        warmup_secs = config.general.warmup_secs,
        "starting aegisd daemon"
    );

    let docker_client = if config.sources.docker.enabled {
        match connect_docker_negotiated(&config.sources.docker.socket).await {
            Ok(client) => match client.ping().await {
                Ok(_) => {
                    info!(socket = %config.sources.docker.socket, "connected to Docker daemon");
                    Some(client)
                }
                Err(err) => {
                    warn!(
                        socket = %config.sources.docker.socket,
                        error = %err,
                        "Docker daemon unreachable; continuing without Docker ingestion/actions"
                    );
                    None
                }
            },
            Err(err) => {
                warn!(error = %err, "failed to configure Docker client; continuing without Docker");
                None
            }
        }
    } else {
        None
    };

    let (tx, mut rx) = priority_channel(DEFAULT_CHANNEL_CAPACITY);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut bg_tasks: Vec<JoinHandle<()>> = Vec::new();

    // 1. Spawn host metrics collector.
    if config.sources.host_metrics.enabled {
        let collector = HostMetricsCollector::new(
            config.general.node_name.clone(),
            &config.sources.host_metrics,
            Arc::clone(&clock),
        );
        let interval = Duration::from_secs(config.sources.host_metrics.interval_secs);
        let tx_clone = tx.clone();
        let sd = shutdown_rx.clone();
        bg_tasks.push(tokio::spawn(async move {
            collector.run_loop(interval, tx_clone, sd).await;
        }));
    }

    // 2. Spawn log file tailers.
    for file_cfg in &config.sources.files {
        match FileTailer::new(file_cfg, store.clone(), tx.clone(), Arc::clone(&clock)) {
            Ok(tailer) => {
                let sd = shutdown_rx.clone();
                bg_tasks.push(tokio::spawn(async move {
                    tailer.run_loop(Duration::from_millis(200), sd).await;
                }));
            }
            Err(err) => {
                warn!(source = %file_cfg.name, error = %err, "failed to initialize file tailer");
            }
        }
    }

    // 3. Spawn HTTP health probers.
    let prober = HttpHealthProber::new();
    for check in &config.sources.http_checks {
        let p = prober.clone();
        let c = check.clone();
        let tx_clone = tx.clone();
        let clk = Arc::clone(&clock);
        let sd = shutdown_rx.clone();
        bg_tasks.push(tokio::spawn(async move {
            p.run_check_loop(c, tx_clone, clk, sd).await;
        }));
    }

    // 4. Spawn Docker ingestor.
    if config.sources.docker.enabled
        && let Some(ref client) = docker_client
    {
        let ingestor = DockerIngestor::with_client(
            client.clone(),
            config.sources.docker.clone(),
            tx.clone(),
            Arc::clone(&clock),
        );
        let sd = shutdown_rx.clone();
        bg_tasks.push(tokio::spawn(async move {
            ingestor.run_loop(sd).await;
        }));
    }

    // 5. Spawn outbound dead-man heartbeat.
    match HeartbeatRunner::from_config(&config.heartbeat) {
        Ok(Some(hb)) => {
            let sd = shutdown_rx.clone();
            bg_tasks.push(tokio::spawn(async move {
                hb.run_loop(sd).await;
            }));
        }
        Ok(None) => {}
        Err(err) => warn!(error = %err, "outbound heartbeat disabled due to config error"),
    }

    // 6. Initialize Detectors, Forensics Ring Buffer, Heal Engine, and Notifiers.
    let mut log_detector =
        LogAnomalyDetector::new(config.clone(), store.clone(), Arc::clone(&clock));
    let mut metric_detector =
        MetricAnomalyDetector::new(config.clone(), store.clone(), Arc::clone(&clock));
    let mut log_ring = LogRingBuffer::new(100);
    let mut latest_metrics: HashMap<String, HashMap<String, f64>> = HashMap::new();
    let mut metric_batch: Vec<MetricSample> = Vec::with_capacity(64);

    let executor = Arc::new(LiveActionExecutor::new(docker_client.clone()));
    let heal_engine = Arc::new(HealEngine::new(
        config.clone(),
        store.clone(),
        Arc::clone(&clock),
        executor,
        docker_client,
        effective_dry_run,
    ));

    let telegram_bot = match TelegramBot::from_config(
        config.general.node_name.clone(),
        &config.telegram,
        config.healing.approval_ttl_secs,
    ) {
        Ok(bot) => bot,
        Err(err) => {
            warn!(error = %err, "Telegram notifications inactive");
            None
        }
    };

    if let Some(bot) = telegram_bot.clone() {
        let eng = Arc::clone(&heal_engine);
        let sd = shutdown_rx.clone();
        bg_tasks.push(tokio::spawn(async move {
            bot.run_polling_loop(eng, sd).await;
        }));
    }

    if let Some(bind_addr) = web_bind {
        let web_cfg = config.clone();
        bg_tasks.push(tokio::spawn(async move {
            if let Err(err) = aegis_web::serve_web(web_cfg, bind_addr, None).await {
                warn!(error = %err, "embedded web dashboard exited with error");
            }
        }));
    }

    let webhooks = WebhookDispatcher::from_config(&config.general.node_name, &config.webhooks)?;
    let explainer = match AiExplainer::from_config(&config.ai_explainer) {
        Ok(exp) => exp,
        Err(err) => {
            warn!(error = %err, "Layer 2 AI explainer disabled");
            None
        }
    };

    let mut maintenance_tick = tokio::time::interval(Duration::from_secs(5));
    let mut retention_tick = tokio::time::interval(Duration::from_secs(900));

    let shutdown_signal = async {
        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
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
    };
    tokio::pin!(shutdown_signal);

    loop {
        tokio::select! {
            _ = &mut shutdown_signal => {
                info!("shutdown signal received; flushing state and stopping tasks");
                let _ = shutdown_tx.send(true);
                break;
            }
            maybe_event = rx.recv() => {
                let Some(event) = maybe_event else {
                    break;
                };
                match event {
                    IngestEvent::Log(log_ev) => {
                        log_ring.push(
                            &log_ev.target,
                            format!("[{}] {}", log_ev.severity.as_str().to_uppercase(), log_ev.message),
                        );
                        match log_detector.process_log(&log_ev) {
                            Ok((_matched, signals)) => {
                                for sig in signals {
                                    let logs = log_ring.recent(&sig.target, 40);
                                    let ctx = build_metric_context(&latest_metrics, &sig.target, &sig.evidence);
                                    match heal_engine.handle_signal(sig, logs, ctx).await {
                                        Ok(Some(mut heal_ev)) => {
                                            enrich_with_ai(&explainer, &store, &mut heal_ev).await;
                                            dispatch_notifications(&telegram_bot, &webhooks, &heal_ev).await;
                                        }
                                        Ok(None) => {}
                                        Err(err) => error!(error = %err, "heal engine signal handling failed"),
                                    }
                                }
                            }
                            Err(err) => warn!(error = %err, "log anomaly detector error"),
                        }
                    }
                    IngestEvent::Metric(sample) => {
                        latest_metrics
                            .entry(sample.target.clone())
                            .or_default()
                            .insert(sample.metric_name.clone(), sample.value);
                        metric_batch.push(sample.clone());
                        if metric_batch.len() >= 50 {
                            if let Err(err) = store.insert_metric_batch(&metric_batch) {
                                warn!(error = %err, "failed to flush metric batch");
                            }
                            metric_batch.clear();
                        }

                        match metric_detector.process_metric(&sample) {
                            Ok(Some(sig)) => {
                                let logs = log_ring.recent(&sig.target, 40);
                                let ctx = build_metric_context(&latest_metrics, &sig.target, &sig.evidence);
                                match heal_engine.handle_signal(sig, logs, ctx).await {
                                    Ok(Some(mut heal_ev)) => {
                                        enrich_with_ai(&explainer, &store, &mut heal_ev).await;
                                        dispatch_notifications(&telegram_bot, &webhooks, &heal_ev).await;
                                    }
                                    Ok(None) => {}
                                    Err(err) => error!(error = %err, "heal engine metric handling failed"),
                                }
                            }
                            Ok(None) => {}
                            Err(err) => warn!(error = %err, "metric anomaly detector error"),
                        }
                    }
                }
            }
            _ = maintenance_tick.tick() => {
                if !metric_batch.is_empty() {
                    if let Err(err) = store.insert_metric_batch(&metric_batch) {
                        warn!(error = %err, "periodic metric batch flush failed");
                    }
                    metric_batch.clear();
                }
                match heal_engine.tick_timers().await {
                    Ok(events) => {
                        for ev in events {
                            dispatch_notifications(&telegram_bot, &webhooks, &ev).await;
                        }
                    }
                    Err(err) => warn!(error = %err, "heal engine timer tick error"),
                }
            }
            _ = retention_tick.tick() => {
                if let Err(err) = log_detector.persist_all_templates() {
                    warn!(error = %err, "template persistence failed");
                }
                match store.prune_old_data(
                    clock.now_unix_secs(),
                    config.storage.metric_retention_hours,
                    config.storage.incident_retention_days,
                ) {
                    Ok(stats) => info!(?stats, "completed SQLite retention pruning"),
                    Err(err) => warn!(error = %err, "retention pruning failed"),
                }
            }
        }
    }

    // Final clean flush on exit.
    if !metric_batch.is_empty() {
        let _ = store.insert_metric_batch(&metric_batch);
    }
    let _ = log_detector.persist_all_templates();

    for handle in bg_tasks {
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }
    info!("aegisd daemon stopped cleanly");
    Ok(())
}

fn build_metric_context(
    latest_metrics: &HashMap<String, HashMap<String, f64>>,
    target: &str,
    evidence: &[String],
) -> Value {
    let mut metrics_obj = Map::new();
    if let Some(m) = latest_metrics.get(target) {
        for (k, v) in m {
            metrics_obj.insert(k.clone(), json!(v));
        }
    }
    json!({
        "target": target,
        "latest_metrics": metrics_obj,
        "detector_evidence": evidence,
    })
}

async fn enrich_with_ai(
    explainer: &Option<AiExplainer>,
    store: &AegisStore,
    event: &mut HealEvent,
) {
    let Some(exp) = explainer else {
        return;
    };
    let (incident, bundle_slot) = match event {
        HealEvent::AwaitingApproval {
            incident, bundle, ..
        }
        | HealEvent::Healed {
            incident, bundle, ..
        } => (incident, Some(bundle)),
        HealEvent::Escalated {
            incident, bundle, ..
        } => (incident, bundle.as_mut()),
    };

    if let Some(bundle) = bundle_slot
        && let Some(explanation) = exp.explain_best_effort(incident, bundle).await
    {
        bundle.ai_explanation = Some(explanation.clone());
        let _ = store.update_forensic_ai_explanation(&incident.id, &explanation);
    }
}

async fn dispatch_notifications(
    telegram: &Option<TelegramBot>,
    webhooks: &WebhookDispatcher,
    event: &HealEvent,
) {
    if let Some(bot) = telegram
        && let Err(err) = bot.notify_heal_event(event).await
    {
        warn!(error = %err, "Telegram notification dispatch failed");
    }
    webhooks.notify_heal_event(event).await;
}
