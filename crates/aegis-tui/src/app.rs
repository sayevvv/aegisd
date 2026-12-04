use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use aegis_core::{AegisConfig, Clock, ForensicBundle, HealingAuditEntry, Incident, Result};
use aegis_detect::ResourceForecaster;
use aegis_heal::{ApprovalActionResult, ApprovalDecision, HealEngine};
use aegis_ingest::current_process_rss_bytes;
use aegis_store::{ActiveSnooze, AegisStore, LogTemplateRecord, RecentHealingAudit, StoreStats};
use crossterm::event::KeyCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Overview,
    Containers,
    Templates,
    Incidents,
}

impl ActiveTab {
    pub fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::Containers => 1,
            Self::Templates => 2,
            Self::Incidents => 3,
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Overview => Self::Containers,
            Self::Containers => Self::Templates,
            Self::Templates => Self::Incidents,
            Self::Incidents => Self::Overview,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ContainerTelemetryRow {
    pub name: String,
    pub mem_mb: f64,
    pub limit_mb: f64,
    pub mem_pct: f64,
    pub cpu_pct: f64,
    pub oom_slope_mb_s: Option<f64>,
    pub oom_eta_hours: Option<f64>,
    pub mem_spark: Vec<u64>,
}

#[derive(Debug, Clone)]
pub struct ProbeTelemetryRow {
    pub check_name: String,
    pub target: String,
    pub url: String,
    pub ok: Option<bool>,
    pub latency_ms: Option<f64>,
}

/// Application state backing the upgraded live `ratatui` dashboard.
pub struct TuiApp {
    pub node_name: String,
    pub dry_run: bool,
    pub active_tab: ActiveTab,
    pub stats: StoreStats,
    pub rss_mb: f64,
    pub last_refresh_secs: i64,
    pub snoozes: Vec<ActiveSnooze>,
    pub healing_timeline: Vec<RecentHealingAudit>,
    pub containers: Vec<ContainerTelemetryRow>,
    pub selected_container: usize,
    pub probes: Vec<ProbeTelemetryRow>,
    pub templates: Vec<LogTemplateRecord>,
    pub template_query: String,
    pub search_mode: bool,
    pub selected_template: usize,
    pub incidents: Vec<Incident>,
    pub selected_incident: usize,
    pub selected_forensic: Option<ForensicBundle>,
    pub selected_audits: Vec<HealingAuditEntry>,
    pub forensic_scroll: u16,
    pub cpu_series: Vec<u64>,
    pub mem_series: Vec<u64>,
    pub disk_series: Vec<u64>,
    pub host_load_1m: f64,
    pub status_message: String,
    config: AegisConfig,
    store: AegisStore,
    clock: Arc<dyn Clock>,
    heal_engine: Arc<HealEngine>,
}

impl TuiApp {
    pub fn new(
        config: AegisConfig,
        store: AegisStore,
        clock: Arc<dyn Clock>,
        heal_engine: Arc<HealEngine>,
    ) -> Self {
        let node_name = config.general.node_name.clone();
        let dry_run = heal_engine.is_dry_run();
        Self {
            node_name,
            dry_run,
            active_tab: ActiveTab::Overview,
            stats: StoreStats::default(),
            rss_mb: 0.0,
            last_refresh_secs: clock.now_unix_secs(),
            snoozes: Vec::new(),
            healing_timeline: Vec::new(),
            containers: Vec::new(),
            selected_container: 0,
            probes: Vec::new(),
            templates: Vec::new(),
            template_query: String::new(),
            search_mode: false,
            selected_template: 0,
            incidents: Vec::new(),
            selected_incident: 0,
            selected_forensic: None,
            selected_audits: Vec::new(),
            forensic_scroll: 0,
            cpu_series: Vec::new(),
            mem_series: Vec::new(),
            disk_series: Vec::new(),
            host_load_1m: 0.0,
            status_message: "Ready | [1-4/Tab] switch tabs | [j/k] navigate | [q] quit".into(),
            config,
            store,
            clock,
            heal_engine,
        }
    }

    pub fn refresh(&mut self) -> Result<()> {
        let now = self.clock.now_unix_secs();
        self.last_refresh_secs = now;
        self.rss_mb = current_process_rss_bytes()
            .map(|b| b as f64 / (1024.0 * 1024.0))
            .unwrap_or(0.0);

        self.stats = self.store.summary_stats(now)?;
        self.snoozes = self.store.list_active_snoozes(now)?;
        self.healing_timeline = self.store.list_recent_healing_audits(15)?;

        self.templates = if self.template_query.trim().is_empty() {
            self.store.list_log_templates(100)?
        } else {
            self.store
                .search_log_templates_fts(&self.template_query, 100)?
        };
        if !self.templates.is_empty() && self.selected_template >= self.templates.len() {
            self.selected_template = self.templates.len() - 1;
        }

        self.incidents = self.store.list_incidents(None, None, 100)?;
        if !self.incidents.is_empty() && self.selected_incident >= self.incidents.len() {
            self.selected_incident = self.incidents.len() - 1;
        }
        self.load_selected_incident_details()?;

        // Host series & latest snapshot
        let since_1h = now.saturating_sub(3_600);
        let since_recent = now.saturating_sub(600);
        let latest = self.store.latest_metrics_snapshot(since_1h)?;
        let mut latest_map: BTreeMap<(String, String), f64> = BTreeMap::new();
        for s in &latest {
            latest_map.insert((s.target.clone(), s.metric_name.clone()), s.value);
        }

        self.host_load_1m = latest_map
            .get(&(self.node_name.clone(), "host_load_1m".into()))
            .copied()
            .unwrap_or(0.0);

        self.cpu_series = self
            .store
            .get_metric_series(&self.node_name, "host_cpu_percent", since_1h, 60)?
            .into_iter()
            .map(|s| s.value.clamp(0.0, 100.0).round() as u64)
            .collect();
        self.mem_series = self
            .store
            .get_metric_series(&self.node_name, "host_memory_percent", since_1h, 60)?
            .into_iter()
            .map(|s| s.value.clamp(0.0, 100.0).round() as u64)
            .collect();
        let disk_mount = self
            .config
            .sources
            .host_metrics
            .disk_mounts
            .first()
            .map(String::as_str)
            .unwrap_or("/");
        self.disk_series = self
            .store
            .get_metric_series(disk_mount, "disk_used_percent", since_1h, 60)?
            .into_iter()
            .map(|s| s.value.clamp(0.0, 100.0).round() as u64)
            .collect();

        // Containers telemetry + Theil-Sen OOM ETA
        let mut cnames: BTreeSet<String> = BTreeSet::new();
        for c in &self.config.sources.docker.include_containers {
            if !c.contains('*') {
                cnames.insert(c.clone());
            }
        }
        for s in &latest {
            if s.metric_name.starts_with("container_") {
                cnames.insert(s.target.clone());
            }
        }
        let mut containers = Vec::with_capacity(cnames.len());
        for cname in cnames {
            let mem_b = latest_map
                .get(&(cname.clone(), "container_memory_bytes".into()))
                .copied()
                .unwrap_or(0.0);
            let lim_b = latest_map
                .get(&(cname.clone(), "container_memory_limit_bytes".into()))
                .copied()
                .unwrap_or(0.0);
            let mem_pct = latest_map
                .get(&(cname.clone(), "container_memory_percent".into()))
                .copied()
                .unwrap_or_else(|| {
                    if lim_b > 0.0 {
                        (mem_b / lim_b) * 100.0
                    } else {
                        0.0
                    }
                });
            let cpu_pct = latest_map
                .get(&(cname.clone(), "container_cpu_percent".into()))
                .copied()
                .unwrap_or(0.0);

            let series =
                self.store
                    .get_metric_series(&cname, "container_memory_bytes", since_recent, 60)?;
            let pts: Vec<(i64, f64)> = series.iter().map(|s| (s.timestamp_secs, s.value)).collect();
            let forecast = if lim_b > 0.0 {
                ResourceForecaster::forecast_points(&pts, lim_b)
            } else {
                None
            };
            let mem_spark: Vec<u64> = series
                .into_iter()
                .map(|s| (s.value / (1024.0 * 1024.0)).round().max(0.0) as u64)
                .collect();

            containers.push(ContainerTelemetryRow {
                name: cname,
                mem_mb: mem_b / (1024.0 * 1024.0),
                limit_mb: lim_b / (1024.0 * 1024.0),
                mem_pct,
                cpu_pct,
                oom_slope_mb_s: forecast.map(|f| f.slope_per_sec / (1024.0 * 1024.0)),
                oom_eta_hours: forecast.map(|f| f.eta_hours),
                mem_spark,
            });
        }
        self.containers = containers;
        if !self.containers.is_empty() && self.selected_container >= self.containers.len() {
            self.selected_container = self.containers.len() - 1;
        }

        // HTTP probes telemetry
        self.probes = self
            .config
            .sources
            .http_checks
            .iter()
            .map(|c| {
                let target = c.target.clone().unwrap_or_else(|| c.name.clone());
                let ok = latest_map
                    .get(&(target.clone(), format!("http_probe_ok:{}", c.name)))
                    .map(|&v| v >= 0.5);
                let latency_ms = latest_map
                    .get(&(target.clone(), format!("http_probe_latency_ms:{}", c.name)))
                    .copied();
                ProbeTelemetryRow {
                    check_name: c.name.clone(),
                    target,
                    url: c.url.clone(),
                    ok,
                    latency_ms,
                }
            })
            .collect();

        Ok(())
    }

    fn load_selected_incident_details(&mut self) -> Result<()> {
        if let Some(inc) = self.incidents.get(self.selected_incident) {
            self.selected_forensic = self.store.get_forensic_snapshot(&inc.id)?;
            self.selected_audits = self.store.list_healing_audit(&inc.id)?;
        } else {
            self.selected_forensic = None;
            self.selected_audits.clear();
        }
        Ok(())
    }

    /// Handles a key event. Returns `Ok(true)` when the user requests exit.
    pub async fn handle_key(&mut self, code: KeyCode) -> Result<bool> {
        if self.search_mode {
            match code {
                KeyCode::Esc | KeyCode::Enter => {
                    self.search_mode = false;
                    self.refresh()?;
                }
                KeyCode::Backspace => {
                    self.template_query.pop();
                    self.refresh()?;
                }
                KeyCode::Char(c) => {
                    self.template_query.push(c);
                    self.refresh()?;
                }
                _ => {}
            }
            return Ok(false);
        }

        match code {
            KeyCode::Char('q') => return Ok(true),
            KeyCode::Char('1') => self.active_tab = ActiveTab::Overview,
            KeyCode::Char('2') => self.active_tab = ActiveTab::Containers,
            KeyCode::Char('3') => self.active_tab = ActiveTab::Templates,
            KeyCode::Char('4') => self.active_tab = ActiveTab::Incidents,
            KeyCode::Tab => self.active_tab = self.active_tab.next(),
            KeyCode::Char('/') if self.active_tab == ActiveTab::Templates => {
                self.search_mode = true;
                self.status_message = "Search FTS5 templates (Enter/Esc to finish)".into();
            }
            KeyCode::Down | KeyCode::Char('j') => match self.active_tab {
                ActiveTab::Containers => {
                    if self.selected_container + 1 < self.containers.len() {
                        self.selected_container += 1;
                    }
                }
                ActiveTab::Templates => {
                    if self.selected_template + 1 < self.templates.len() {
                        self.selected_template += 1;
                    }
                }
                ActiveTab::Incidents => {
                    if self.selected_incident + 1 < self.incidents.len() {
                        self.selected_incident += 1;
                        self.forensic_scroll = 0;
                        self.load_selected_incident_details()?;
                    }
                }
                ActiveTab::Overview => {}
            },
            KeyCode::Up | KeyCode::Char('k') => match self.active_tab {
                ActiveTab::Containers => {
                    self.selected_container = self.selected_container.saturating_sub(1);
                }
                ActiveTab::Templates => {
                    self.selected_template = self.selected_template.saturating_sub(1);
                }
                ActiveTab::Incidents => {
                    self.selected_incident = self.selected_incident.saturating_sub(1);
                    self.forensic_scroll = 0;
                    self.load_selected_incident_details()?;
                }
                ActiveTab::Overview => {}
            },
            KeyCode::Char('J') | KeyCode::PageDown if self.active_tab == ActiveTab::Incidents => {
                self.forensic_scroll = self.forensic_scroll.saturating_add(4);
            }
            KeyCode::Char('K') | KeyCode::PageUp if self.active_tab == ActiveTab::Incidents => {
                self.forensic_scroll = self.forensic_scroll.saturating_sub(4);
            }
            KeyCode::Char('a') if self.active_tab == ActiveTab::Incidents => {
                self.action_approve_selected().await?;
            }
            KeyCode::Char('r') if self.active_tab == ActiveTab::Incidents => {
                self.action_resolve_selected().await?;
            }
            KeyCode::Char('n') if self.active_tab == ActiveTab::Incidents => {
                self.action_mark_normal_selected()?;
            }
            KeyCode::Char('s') if self.active_tab == ActiveTab::Incidents => {
                self.action_snooze_selected()?;
            }
            _ => {}
        }
        Ok(false)
    }

    async fn action_approve_selected(&mut self) -> Result<()> {
        let Some(inc) = self.incidents.get(self.selected_incident).cloned() else {
            return Ok(());
        };
        match self.store.get_pending_approval_for_incident(&inc.id)? {
            Some(req) => {
                let res = self
                    .heal_engine
                    .handle_approval_decision(&req.nonce, ApprovalDecision::Approve, "tui")
                    .await?;
                self.status_message = match res {
                    ApprovalActionResult::Healed { details, .. } => format!("PULIH: {details}"),
                    ApprovalActionResult::Escalated { reason, .. } => {
                        format!("ESCALATED: {reason}")
                    }
                    ApprovalActionResult::Rejected { reason } => format!("Rejected: {reason}"),
                    _ => "Approval updated".into(),
                };
                self.refresh()?;
            }
            None => {
                self.status_message = format!("No pending approval token for incident {}", inc.id);
            }
        }
        Ok(())
    }

    async fn action_resolve_selected(&mut self) -> Result<()> {
        let Some(inc) = self.incidents.get(self.selected_incident).cloned() else {
            return Ok(());
        };
        let _ = self.heal_engine.resolve_incident(&inc.id).await?;
        self.status_message = format!("Resolved incident {} and reset circuit breaker", inc.id);
        self.refresh()?;
        Ok(())
    }

    fn action_mark_normal_selected(&mut self) -> Result<()> {
        let Some(inc) = self.incidents.get(self.selected_incident).cloned() else {
            return Ok(());
        };
        let now = self.clock.now_unix_secs();
        self.store.add_suppressed_pattern(
            &inc.target,
            inc.detector.as_str(),
            &inc.pattern_hash,
            Some("marked normal via TUI"),
            now,
            None,
        )?;
        self.store.update_incident_state(
            &inc.id,
            aegis_core::IncidentState::Resolved,
            now,
            inc.retry_count,
            inc.playbook_id.as_deref(),
        )?;
        self.status_message = format!(
            "Pattern {} on {} marked normal (suppressed)",
            inc.pattern_hash, inc.target
        );
        self.refresh()?;
        Ok(())
    }

    fn action_snooze_selected(&mut self) -> Result<()> {
        let Some(inc) = self.incidents.get(self.selected_incident).cloned() else {
            return Ok(());
        };
        let now = self.clock.now_unix_secs();
        self.store
            .add_snooze(&inc.target, Some("snoozed 1h via TUI"), now, now + 3_600)?;
        self.status_message = format!("Snoozed target '{}' for 1 hour", inc.target);
        self.refresh()?;
        Ok(())
    }
}
