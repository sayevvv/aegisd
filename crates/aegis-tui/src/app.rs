use std::sync::Arc;

use aegis_core::{Clock, ForensicBundle, HealingAuditEntry, Incident, Result};
use aegis_heal::{ApprovalActionResult, ApprovalDecision, HealEngine};
use aegis_store::{ActiveSnooze, AegisStore, LogTemplateRecord, StoreStats};
use crossterm::event::KeyCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Overview,
    Templates,
    Incidents,
}

impl ActiveTab {
    pub fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::Templates => 1,
            Self::Incidents => 2,
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Overview => Self::Templates,
            Self::Templates => Self::Incidents,
            Self::Incidents => Self::Overview,
        }
    }
}

/// Application state backing the live `ratatui` dashboard.
pub struct TuiApp {
    pub node_name: String,
    pub active_tab: ActiveTab,
    pub stats: StoreStats,
    pub snoozes: Vec<ActiveSnooze>,
    pub templates: Vec<LogTemplateRecord>,
    pub template_query: String,
    pub search_mode: bool,
    pub selected_template: usize,
    pub incidents: Vec<Incident>,
    pub selected_incident: usize,
    pub selected_forensic: Option<ForensicBundle>,
    pub selected_audits: Vec<HealingAuditEntry>,
    pub cpu_series: Vec<u64>,
    pub mem_series: Vec<u64>,
    pub disk_series: Vec<u64>,
    pub status_message: String,
    store: AegisStore,
    clock: Arc<dyn Clock>,
    heal_engine: Arc<HealEngine>,
}

impl TuiApp {
    pub fn new(
        node_name: String,
        store: AegisStore,
        clock: Arc<dyn Clock>,
        heal_engine: Arc<HealEngine>,
    ) -> Self {
        Self {
            node_name,
            active_tab: ActiveTab::Overview,
            stats: StoreStats::default(),
            snoozes: Vec::new(),
            templates: Vec::new(),
            template_query: String::new(),
            search_mode: false,
            selected_template: 0,
            incidents: Vec::new(),
            selected_incident: 0,
            selected_forensic: None,
            selected_audits: Vec::new(),
            cpu_series: Vec::new(),
            mem_series: Vec::new(),
            disk_series: Vec::new(),
            status_message: "Ready (press 1/2/3 or Tab to switch views, q to quit)".into(),
            store,
            clock,
            heal_engine,
        }
    }

    pub fn refresh(&mut self) -> Result<()> {
        let now = self.clock.now_unix_secs();
        self.stats = self.store.summary_stats(now)?;
        self.snoozes = self.store.list_active_snoozes(now)?;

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

        // Load recent 60 samples for host CPU, RAM, and root disk sparklines.
        let since = now.saturating_sub(3_600);
        self.cpu_series = self
            .store
            .get_metric_series(&self.node_name, "host_cpu_percent", since, 60)?
            .into_iter()
            .map(|s| s.value.clamp(0.0, 100.0).round() as u64)
            .collect();
        self.mem_series = self
            .store
            .get_metric_series(&self.node_name, "host_memory_percent", since, 60)?
            .into_iter()
            .map(|s| s.value.clamp(0.0, 100.0).round() as u64)
            .collect();
        self.disk_series = self
            .store
            .get_metric_series("/", "disk_used_percent", since, 60)?
            .into_iter()
            .map(|s| s.value.clamp(0.0, 100.0).round() as u64)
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
            KeyCode::Char('2') => self.active_tab = ActiveTab::Templates,
            KeyCode::Char('3') => self.active_tab = ActiveTab::Incidents,
            KeyCode::Tab => self.active_tab = self.active_tab.next(),
            KeyCode::Char('/') if self.active_tab == ActiveTab::Templates => {
                self.search_mode = true;
                self.status_message = "Search FTS5 templates (Enter/Esc to finish)".into();
            }
            KeyCode::Down | KeyCode::Char('j') => match self.active_tab {
                ActiveTab::Templates => {
                    if self.selected_template + 1 < self.templates.len() {
                        self.selected_template += 1;
                    }
                }
                ActiveTab::Incidents => {
                    if self.selected_incident + 1 < self.incidents.len() {
                        self.selected_incident += 1;
                        self.load_selected_incident_details()?;
                    }
                }
                ActiveTab::Overview => {}
            },
            KeyCode::Up | KeyCode::Char('k') => match self.active_tab {
                ActiveTab::Templates => {
                    self.selected_template = self.selected_template.saturating_sub(1);
                }
                ActiveTab::Incidents => {
                    self.selected_incident = self.selected_incident.saturating_sub(1);
                    self.load_selected_incident_details()?;
                }
                ActiveTab::Overview => {}
            },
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
                    ApprovalActionResult::Healed { details, .. } => format!("Healed: {details}"),
                    ApprovalActionResult::Escalated { reason, .. } => {
                        format!("Escalated: {reason}")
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
