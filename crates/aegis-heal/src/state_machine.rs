use std::collections::HashMap;
use std::sync::Arc;

use aegis_core::config::PlaybookConfig;
use aegis_core::{
    ActionMode, AegisConfig, AegisError, AnomalySignal, ApprovalRequest, ApprovalStatus, Clock,
    ForensicBundle, HealingAuditEntry, HealingOutcome, Incident, IncidentState, Result,
};
use aegis_store::{AegisStore, ClaimOutcome};
use bollard::Docker;
use serde_json::{Value, json};
use tokio::sync::{Mutex, Semaphore};
use tracing::{info, warn};
use uuid::Uuid;

use crate::circuit::{CircuitBreaker, CircuitDecision};
use crate::correlator::{CorrelatorOutcome, IncidentCorrelator};
use crate::executor::ActionExecutor;
use crate::forensics::{ForensicReceipt, capture_and_persist};

#[derive(Debug, Clone)]
pub enum HealEvent {
    Escalated {
        incident: Incident,
        bundle: Option<ForensicBundle>,
        reason: String,
    },
    AwaitingApproval {
        incident: Incident,
        bundle: ForensicBundle,
        approval: ApprovalRequest,
        playbook_id: String,
    },
    Healed {
        incident: Incident,
        bundle: ForensicBundle,
        playbook_id: String,
        dry_run: bool,
        details: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    Approve,
    Snooze { duration_secs: u64 },
    MarkNormal,
}

#[derive(Debug, Clone)]
pub enum ApprovalActionResult {
    Healed {
        incident: Incident,
        details: String,
    },
    Escalated {
        incident: Incident,
        reason: String,
    },
    Snoozed {
        incident: Incident,
        duration_secs: u64,
    },
    MarkedNormal {
        incident: Incident,
    },
    Rejected {
        reason: String,
    },
}

/// Guarded self-healing state machine enforcing:
/// - correlation & debounce
/// - type-enforced capture-before-heal forensics
/// - progressive trust (`observe` -> `approve` -> `auto`)
/// - per-target circuit breaker & cooldown
/// - global blast-radius concurrency semaphore
/// - single-use TTL approval nonces
/// - complete SQLite audit logging
pub struct HealEngine {
    config: AegisConfig,
    store: AegisStore,
    clock: Arc<dyn Clock>,
    executor: Arc<dyn ActionExecutor>,
    docker: Option<Docker>,
    correlator: Mutex<IncidentCorrelator>,
    circuit: Mutex<CircuitBreaker>,
    /// Tracks `(restart_started, exec_finished, grace_until)` per target for self-initiated `DockerRestart`.
    self_restart_windows: Mutex<HashMap<String, (i64, i64, i64)>>,
    blast_radius_sem: Arc<Semaphore>,
    dry_run_override: bool,
}

impl HealEngine {
    pub fn new(
        config: AegisConfig,
        store: AegisStore,
        clock: Arc<dyn Clock>,
        executor: Arc<dyn ActionExecutor>,
        docker: Option<Docker>,
        dry_run_override: bool,
    ) -> Self {
        let max_concurrent = config.healing.max_concurrent_actions.max(1);
        let correlator = IncidentCorrelator::new(config.clone(), store.clone(), Arc::clone(&clock));
        let circuit = CircuitBreaker::new(Arc::clone(&clock));

        Self {
            config,
            store,
            clock,
            executor,
            docker,
            correlator: Mutex::new(correlator),
            circuit: Mutex::new(circuit),
            self_restart_windows: Mutex::new(HashMap::new()),
            blast_radius_sem: Arc::new(Semaphore::new(max_concurrent)),
            dry_run_override,
        }
    }

    pub fn is_dry_run(&self) -> bool {
        self.dry_run_override || self.config.general.dry_run
    }

    pub fn store(&self) -> &AegisStore {
        &self.store
    }

    pub fn config(&self) -> &AegisConfig {
        &self.config
    }

    /// Processes a Layer 1 `AnomalySignal` through correlation, forensic capture,
    /// policy evaluation, and guarded execution.
    pub async fn handle_signal(
        &self,
        signal: AnomalySignal,
        recent_logs: Vec<String>,
        metric_context: Value,
    ) -> Result<Option<HealEvent>> {
        // Ignore container_exit signals caused by aegisd's own DockerRestart (even if dequeued
        // after `verify_post_heal` finishes or triggered from a separate `aegisd web` process).
        if signal.detector == aegis_core::DetectorKind::ContainerExit {
            let now = self.clock.now_unix_secs();
            let is_stop_signal = signal
                .evidence
                .iter()
                .any(|e| e == "exit_code=137" || e == "exit_code=143");
            let guard = self.self_restart_windows.lock().await;
            if let Some(&(started, exec_done, grace_until)) = guard.get(&signal.target) {
                let died_during_restart = signal.timestamp_secs >= started
                    && signal.timestamp_secs <= exec_done.saturating_add(1);
                let stop_in_grace =
                    is_stop_signal && (signal.timestamp_secs <= grace_until || now <= grace_until);
                if died_during_restart || stop_in_grace {
                    tracing::debug!(
                        target = %signal.target,
                        signal_ts = signal.timestamp_secs,
                        "suppressing container_exit caused by aegisd's own DockerRestart"
                    );
                    return Ok(None);
                }
            }
            drop(guard);

            if is_stop_signal
                && let Ok(recent_audits) = self.store.list_recent_healing_audits(8)
                && recent_audits.iter().any(|a| {
                    a.target == signal.target
                        && a.action_type == "docker_restart"
                        && ((now - a.executed_at).abs() <= 15
                            || (signal.timestamp_secs - a.executed_at).abs() <= 15)
                })
            {
                tracing::debug!(
                    target = %signal.target,
                    "suppressing SIGKILL/SIGTERM container_exit matching recent docker_restart audit"
                );
                return Ok(None);
            }
        }

        // 1. Correlate / debounce / maintenance & suppression filter.
        let outcome = {
            let mut corr = self.correlator.lock().await;
            corr.evaluate(&signal)?
        };
        match outcome {
            CorrelatorOutcome::Suppressed(_)
            | CorrelatorOutcome::Deduplicated { .. }
            | CorrelatorOutcome::Debouncing => return Ok(None),
            CorrelatorOutcome::Confirmed => {}
        }

        // Prevent duplicate approval prompts or overlapping heals while an identical
        // incident on this target is already awaiting human approval or actively healing.
        let in_flight = self
            .store
            .list_incidents(None, Some(&signal.target), 20)?
            .into_iter()
            .any(|inc| {
                inc.detector == signal.detector
                    && inc.pattern_hash == signal.pattern_hash
                    && matches!(
                        inc.state,
                        IncidentState::AwaitingApproval | IncidentState::Healing
                    )
            });
        if in_flight {
            return Ok(None);
        }

        let now = self.clock.now_unix_secs();
        let matched_playbook = self
            .config
            .match_playbook(signal.detector, &signal.target)
            .cloned();

        // Pre-check cooldown / already-escalated circuit breaker before opening a duplicate
        // incident so post-heal cooldowns and tripped circuits never flood SQLite or Telegram.
        if let Some(playbook) = matched_playbook
            .as_ref()
            .filter(|p| p.mode != ActionMode::Observe)
        {
            let max_retries = playbook
                .circuit_max_retries
                .unwrap_or(self.config.healing.default_circuit_max_retries);
            let window_secs = playbook
                .circuit_window_secs
                .unwrap_or(self.config.healing.default_circuit_window_secs);
            let decision = {
                let mut cb = self.circuit.lock().await;
                cb.check_allowed(&signal.target, max_retries, window_secs)
            };
            match decision {
                CircuitDecision::InCooldown { remaining_secs } => {
                    tracing::debug!(
                        target = %signal.target,
                        detector = %signal.detector,
                        remaining_secs,
                        "suppressing duplicate signal while target is in post-heal cooldown"
                    );
                    return Ok(None);
                }
                CircuitDecision::CircuitOpen { .. } => {
                    let already_escalated = self
                        .store
                        .list_incidents(Some(IncidentState::Escalated), Some(&signal.target), 10)?
                        .into_iter()
                        .any(|inc| {
                            inc.detector == signal.detector
                                && inc.pattern_hash == signal.pattern_hash
                        });
                    if already_escalated {
                        tracing::debug!(
                            target = %signal.target,
                            detector = %signal.detector,
                            "circuit breaker already escalated; suppressing duplicate incident"
                        );
                        return Ok(None);
                    }
                }
                CircuitDecision::Allowed => {}
            }
        }

        // 2. Open Incident in SQLite.
        let mut incident = Incident {
            id: Incident::new_id(),
            created_at: now,
            updated_at: now,
            target: signal.target.clone(),
            detector: signal.detector,
            severity: signal.severity,
            state: IncidentState::Opened,
            summary: signal.summary.clone(),
            pattern_hash: signal.pattern_hash.clone(),
            anomaly_score: signal.score,
            playbook_id: matched_playbook.as_ref().map(|p| p.id.clone()),
            retry_count: 0,
        };
        self.store.insert_incident(&incident)?;
        {
            let mut corr = self.correlator.lock().await;
            corr.attach_incident_id(&signal, incident.id.clone());
        }

        // 3. CapturingForensics -> produce sealed ForensicReceipt BEFORE any action!
        let (bundle, receipt) = capture_and_persist(
            &incident.id,
            &incident.target,
            recent_logs,
            metric_context,
            self.docker.as_ref(),
            &self.store,
            &self.clock,
        )
        .await?;

        // 4. EvaluatingPolicy.
        let Some(playbook) = matched_playbook else {
            incident.state = IncidentState::Escalated;
            incident.updated_at = self.clock.now_unix_secs();
            self.store.update_incident_state(
                &incident.id,
                incident.state,
                incident.updated_at,
                incident.retry_count,
                None,
            )?;
            return Ok(Some(HealEvent::Escalated {
                incident,
                bundle: Some(bundle),
                reason: "no matching playbook configured (observe-only alert)".into(),
            }));
        };

        if playbook.mode == ActionMode::Observe {
            incident.state = IncidentState::Escalated;
            incident.updated_at = self.clock.now_unix_secs();
            self.store.update_incident_state(
                &incident.id,
                incident.state,
                incident.updated_at,
                incident.retry_count,
                Some(&playbook.id),
            )?;
            return Ok(Some(HealEvent::Escalated {
                incident,
                bundle: Some(bundle),
                reason: format!("playbook '{}' is in observe mode", playbook.id),
            }));
        }

        // Check circuit breaker & cooldown BEFORE queuing approval or executing auto-heal.
        let max_retries = playbook
            .circuit_max_retries
            .unwrap_or(self.config.healing.default_circuit_max_retries);
        let window_secs = playbook
            .circuit_window_secs
            .unwrap_or(self.config.healing.default_circuit_window_secs);

        let cb_decision = {
            let mut cb = self.circuit.lock().await;
            cb.check_allowed(&incident.target, max_retries, window_secs)
        };

        match cb_decision {
            CircuitDecision::CircuitOpen {
                attempts_in_window,
                max_retries,
            } => {
                let reason = format!(
                    "circuit breaker open for '{}' ({attempts_in_window}/{max_retries} heals within {window_secs}s)",
                    incident.target
                );
                self.record_blocked_circuit(&mut incident, &playbook, &reason)?;
                return Ok(Some(HealEvent::Escalated {
                    incident,
                    bundle: Some(bundle),
                    reason,
                }));
            }
            CircuitDecision::InCooldown { remaining_secs } => {
                let reason = format!(
                    "target '{}' is in cooldown ({remaining_secs}s remaining)",
                    incident.target
                );
                self.record_blocked_circuit(&mut incident, &playbook, &reason)?;
                return Ok(Some(HealEvent::Escalated {
                    incident,
                    bundle: Some(bundle),
                    reason,
                }));
            }
            CircuitDecision::Allowed => {}
        }

        match playbook.mode {
            ActionMode::Observe => unreachable!(),
            ActionMode::Approve => {
                let created_at = self.clock.now_unix_secs();
                let expires_at =
                    created_at.saturating_add(self.config.healing.approval_ttl_secs as i64);
                let approval = ApprovalRequest {
                    nonce: Uuid::new_v4().simple().to_string(),
                    incident_id: incident.id.clone(),
                    playbook_id: playbook.id.clone(),
                    pattern_hash: incident.pattern_hash.clone(),
                    created_at,
                    expires_at,
                    status: ApprovalStatus::Pending,
                };
                self.store.create_approval_request(&approval)?;
                incident.state = IncidentState::AwaitingApproval;
                incident.updated_at = created_at;
                self.store.update_incident_state(
                    &incident.id,
                    incident.state,
                    incident.updated_at,
                    incident.retry_count,
                    Some(&playbook.id),
                )?;
                Ok(Some(HealEvent::AwaitingApproval {
                    incident,
                    bundle,
                    approval,
                    playbook_id: playbook.id,
                }))
            }
            ActionMode::Auto => {
                let event = self
                    .execute_and_verify(&mut incident, &playbook, &receipt, bundle, "auto")
                    .await?;
                Ok(Some(event))
            }
        }
    }

    /// Processes a human approval decision (from Telegram inline button or TUI).
    pub async fn handle_approval_decision(
        &self,
        nonce: &str,
        decision: ApprovalDecision,
        actor: &str,
    ) -> Result<ApprovalActionResult> {
        let now = self.clock.now_unix_secs();
        let target_status = match decision {
            ApprovalDecision::Approve => ApprovalStatus::Approved,
            ApprovalDecision::Snooze { .. } => ApprovalStatus::Snoozed,
            ApprovalDecision::MarkNormal => ApprovalStatus::MarkedNormal,
        };

        let claimed = match self
            .store
            .claim_approval_request(nonce, target_status, now)?
        {
            ClaimOutcome::Claimed(req) => req,
            ClaimOutcome::NotFound => {
                return Ok(ApprovalActionResult::Rejected {
                    reason: "approval token not found".into(),
                });
            }
            ClaimOutcome::Expired => {
                return Ok(ApprovalActionResult::Rejected {
                    reason: "approval token expired".into(),
                });
            }
            ClaimOutcome::AlreadyUsed(prev) => {
                return Ok(ApprovalActionResult::Rejected {
                    reason: format!("approval token already used ({})", prev.as_str()),
                });
            }
        };

        let Some(mut incident) = self.store.get_incident(&claimed.incident_id)? else {
            return Err(AegisError::Healing(format!(
                "incident '{}' referenced by approval nonce not found",
                claimed.incident_id
            )));
        };

        match decision {
            ApprovalDecision::Snooze { duration_secs } => {
                let expires_at = now.saturating_add(duration_secs as i64);
                self.store.add_snooze(
                    &incident.target,
                    Some(&format!("snoozed by {actor}")),
                    now,
                    expires_at,
                )?;
                incident.state = IncidentState::Resolved;
                incident.updated_at = now;
                self.store.update_incident_state(
                    &incident.id,
                    incident.state,
                    incident.updated_at,
                    incident.retry_count,
                    incident.playbook_id.as_deref(),
                )?;
                Ok(ApprovalActionResult::Snoozed {
                    incident,
                    duration_secs,
                })
            }
            ApprovalDecision::MarkNormal => {
                self.store.add_suppressed_pattern(
                    &incident.target,
                    incident.detector.as_str(),
                    &claimed.pattern_hash,
                    Some(&format!("marked normal by {actor}")),
                    now,
                    None,
                )?;
                incident.state = IncidentState::Resolved;
                incident.updated_at = now;
                self.store.update_incident_state(
                    &incident.id,
                    incident.state,
                    incident.updated_at,
                    incident.retry_count,
                    incident.playbook_id.as_deref(),
                )?;
                Ok(ApprovalActionResult::MarkedNormal { incident })
            }
            ApprovalDecision::Approve => {
                let Some(playbook) = self
                    .config
                    .playbooks
                    .iter()
                    .find(|p| p.id == claimed.playbook_id)
                    .cloned()
                else {
                    return Err(AegisError::Healing(format!(
                        "playbook '{}' not found in config",
                        claimed.playbook_id
                    )));
                };

                // Re-check circuit breaker at execution time.
                let max_retries = playbook
                    .circuit_max_retries
                    .unwrap_or(self.config.healing.default_circuit_max_retries);
                let window_secs = playbook
                    .circuit_window_secs
                    .unwrap_or(self.config.healing.default_circuit_window_secs);
                let cb_decision = {
                    let mut cb = self.circuit.lock().await;
                    cb.check_allowed(&incident.target, max_retries, window_secs)
                };
                if let CircuitDecision::CircuitOpen {
                    attempts_in_window,
                    max_retries,
                } = cb_decision
                {
                    let reason =
                        format!("circuit breaker open ({attempts_in_window}/{max_retries} heals)");
                    self.record_blocked_circuit(&mut incident, &playbook, &reason)?;
                    return Ok(ApprovalActionResult::Escalated { incident, reason });
                }

                // Capture fresh pre-action forensic receipt right before executing approved action.
                let existing_logs = self
                    .store
                    .get_forensic_snapshot(&incident.id)?
                    .map(|b| b.recent_logs)
                    .unwrap_or_default();
                let (bundle, receipt) = capture_and_persist(
                    &incident.id,
                    &incident.target,
                    existing_logs,
                    json!({"approved_by": actor}),
                    self.docker.as_ref(),
                    &self.store,
                    &self.clock,
                )
                .await?;

                match self
                    .execute_and_verify(&mut incident, &playbook, &receipt, bundle, actor)
                    .await?
                {
                    HealEvent::Healed {
                        incident, details, ..
                    } => Ok(ApprovalActionResult::Healed { incident, details }),
                    HealEvent::Escalated {
                        incident, reason, ..
                    } => Ok(ApprovalActionResult::Escalated { incident, reason }),
                    HealEvent::AwaitingApproval { .. } => unreachable!(),
                }
            }
        }
    }

    /// Expires timed-out approval requests and closes incidents whose cooldown elapsed.
    pub async fn tick_timers(&self) -> Result<Vec<HealEvent>> {
        let now = self.clock.now_unix_secs();
        let mut events = Vec::new();

        // 1. Escalate expired pending approval requests.
        let expired = self.store.expire_pending_approvals(now)?;
        for req in expired {
            if let Some(mut incident) = self.store.get_incident(&req.incident_id)?
                && incident.state == IncidentState::AwaitingApproval
            {
                incident.state = IncidentState::Escalated;
                incident.updated_at = now;
                self.store.update_incident_state(
                    &incident.id,
                    incident.state,
                    now,
                    incident.retry_count,
                    incident.playbook_id.as_deref(),
                )?;
                events.push(HealEvent::Escalated {
                    incident,
                    bundle: None,
                    reason: "approval request expired before human confirmation".into(),
                });
            }
        }

        // 2. Resolve incidents whose cooldown period has elapsed.
        let cooldown_incidents =
            self.store
                .list_incidents(Some(IncidentState::Cooldown), None, 100)?;
        let cb = self.circuit.lock().await;
        for mut inc in cooldown_incidents {
            if cb.is_cooldown_elapsed(&inc.target) {
                inc.state = IncidentState::Resolved;
                inc.updated_at = now;
                self.store.update_incident_state(
                    &inc.id,
                    inc.state,
                    now,
                    inc.retry_count,
                    inc.playbook_id.as_deref(),
                )?;
            }
        }

        Ok(events)
    }

    /// Manually acknowledges/resolves an escalated incident and resets its circuit breaker.
    pub async fn resolve_incident(&self, incident_id: &str) -> Result<Option<Incident>> {
        let Some(mut inc) = self.store.get_incident(incident_id)? else {
            return Ok(None);
        };
        let now = self.clock.now_unix_secs();
        inc.state = IncidentState::Resolved;
        inc.updated_at = now;
        self.store.update_incident_state(
            &inc.id,
            inc.state,
            now,
            inc.retry_count,
            inc.playbook_id.as_deref(),
        )?;
        self.circuit.lock().await.reset_target(&inc.target);
        self.correlator.lock().await.clear_target(&inc.target);
        Ok(Some(inc))
    }

    async fn execute_and_verify(
        &self,
        incident: &mut Incident,
        playbook: &PlaybookConfig,
        receipt: &ForensicReceipt,
        bundle: ForensicBundle,
        approved_by: &str,
    ) -> Result<HealEvent> {
        // Acquire global blast-radius concurrency lock.
        let _permit = self
            .blast_radius_sem
            .acquire()
            .await
            .map_err(|_| AegisError::Healing("blast-radius semaphore closed".into()))?;

        let window_secs = playbook
            .circuit_window_secs
            .unwrap_or(self.config.healing.default_circuit_window_secs);
        let cooldown_secs = playbook
            .cooldown_secs
            .unwrap_or(self.config.healing.default_cooldown_secs);

        let attempts = {
            let mut cb = self.circuit.lock().await;
            cb.record_attempt(&incident.target, window_secs)
        };

        let now = self.clock.now_unix_secs();
        incident.state = IncidentState::Healing;
        incident.retry_count = attempts;
        incident.updated_at = now;
        self.store.update_incident_state(
            &incident.id,
            incident.state,
            now,
            incident.retry_count,
            Some(&playbook.id),
        )?;

        let dry_run = self.is_dry_run();
        let restart_started_at = self.clock.now_unix_secs().saturating_sub(1);
        if !dry_run
            && let aegis_core::PlaybookAction::DockerRestart { timeout_secs } = playbook.action
        {
            let est_end = restart_started_at
                .saturating_add(timeout_secs as i64)
                .saturating_add(2);
            let grace_until = est_end
                .saturating_add(playbook.verify_delay_secs as i64)
                .saturating_add(12);
            self.self_restart_windows.lock().await.insert(
                incident.target.clone(),
                (restart_started_at, est_end, grace_until),
            );
        }

        let exec_res = self
            .executor
            .execute_guarded(receipt, &incident.target, &playbook.action, dry_run)
            .await;

        if !dry_run
            && matches!(
                playbook.action,
                aegis_core::PlaybookAction::DockerRestart { .. }
            )
        {
            let exec_done = self.clock.now_unix_secs();
            let grace_until = exec_done
                .saturating_add(playbook.verify_delay_secs as i64)
                .saturating_add(10);
            self.self_restart_windows.lock().await.insert(
                incident.target.clone(),
                (restart_started_at, exec_done, grace_until),
            );
        }

        match exec_res {
            Ok(res) if res.success => {
                let http_check = playbook.verify_http_check.as_deref().and_then(|name| {
                    self.config
                        .sources
                        .http_checks
                        .iter()
                        .find(|c| c.name == name)
                });
                let verified = self
                    .executor
                    .verify_post_heal(
                        &incident.target,
                        playbook.verify_delay_secs,
                        http_check,
                        dry_run,
                    )
                    .await
                    .unwrap_or(false);

                let ts = self.clock.now_unix_secs();
                if verified {
                    info!(
                        incident_id = %incident.id,
                        target = %incident.target,
                        playbook = %playbook.id,
                        "healing action succeeded and passed post-heal verification"
                    );
                    self.store.insert_healing_audit(&HealingAuditEntry {
                        id: 0,
                        incident_id: incident.id.clone(),
                        executed_at: ts,
                        playbook_id: playbook.id.clone(),
                        action_type: playbook.action.action_type_name().into(),
                        dry_run,
                        approved_by: Some(approved_by.to_string()),
                        outcome: HealingOutcome::Success,
                        details: Some(res.details.clone()),
                    })?;
                    self.circuit
                        .lock()
                        .await
                        .enter_cooldown(&incident.target, cooldown_secs);
                    incident.state = IncidentState::Cooldown;
                    incident.updated_at = ts;
                    self.store.update_incident_state(
                        &incident.id,
                        incident.state,
                        ts,
                        incident.retry_count,
                        Some(&playbook.id),
                    )?;
                    Ok(HealEvent::Healed {
                        incident: incident.clone(),
                        bundle,
                        playbook_id: playbook.id.clone(),
                        dry_run,
                        details: res.details,
                    })
                } else {
                    let reason = format!(
                        "post-heal verification failed for '{}' after {}",
                        incident.target,
                        playbook.action.action_type_name()
                    );
                    warn!(incident_id = %incident.id, reason = %reason);
                    self.store.insert_healing_audit(&HealingAuditEntry {
                        id: 0,
                        incident_id: incident.id.clone(),
                        executed_at: ts,
                        playbook_id: playbook.id.clone(),
                        action_type: playbook.action.action_type_name().into(),
                        dry_run,
                        approved_by: Some(approved_by.to_string()),
                        outcome: HealingOutcome::VerifyFailed,
                        details: Some(reason.clone()),
                    })?;
                    incident.state = IncidentState::Escalated;
                    incident.updated_at = ts;
                    self.store.update_incident_state(
                        &incident.id,
                        incident.state,
                        ts,
                        incident.retry_count,
                        Some(&playbook.id),
                    )?;
                    Ok(HealEvent::Escalated {
                        incident: incident.clone(),
                        bundle: Some(bundle),
                        reason,
                    })
                }
            }
            Ok(res) => {
                let ts = self.clock.now_unix_secs();
                self.store.insert_healing_audit(&HealingAuditEntry {
                    id: 0,
                    incident_id: incident.id.clone(),
                    executed_at: ts,
                    playbook_id: playbook.id.clone(),
                    action_type: playbook.action.action_type_name().into(),
                    dry_run,
                    approved_by: Some(approved_by.to_string()),
                    outcome: HealingOutcome::Failed,
                    details: Some(res.details.clone()),
                })?;
                incident.state = IncidentState::Escalated;
                incident.updated_at = ts;
                self.store.update_incident_state(
                    &incident.id,
                    incident.state,
                    ts,
                    incident.retry_count,
                    Some(&playbook.id),
                )?;
                Ok(HealEvent::Escalated {
                    incident: incident.clone(),
                    bundle: Some(bundle),
                    reason: res.details,
                })
            }
            Err(err) => {
                let ts = self.clock.now_unix_secs();
                let reason = err.to_string();
                self.store.insert_healing_audit(&HealingAuditEntry {
                    id: 0,
                    incident_id: incident.id.clone(),
                    executed_at: ts,
                    playbook_id: playbook.id.clone(),
                    action_type: playbook.action.action_type_name().into(),
                    dry_run,
                    approved_by: Some(approved_by.to_string()),
                    outcome: HealingOutcome::Failed,
                    details: Some(reason.clone()),
                })?;
                incident.state = IncidentState::Escalated;
                incident.updated_at = ts;
                self.store.update_incident_state(
                    &incident.id,
                    incident.state,
                    ts,
                    incident.retry_count,
                    Some(&playbook.id),
                )?;
                Ok(HealEvent::Escalated {
                    incident: incident.clone(),
                    bundle: Some(bundle),
                    reason,
                })
            }
        }
    }

    fn record_blocked_circuit(
        &self,
        incident: &mut Incident,
        playbook: &PlaybookConfig,
        reason: &str,
    ) -> Result<()> {
        let ts = self.clock.now_unix_secs();
        self.store.insert_healing_audit(&HealingAuditEntry {
            id: 0,
            incident_id: incident.id.clone(),
            executed_at: ts,
            playbook_id: playbook.id.clone(),
            action_type: playbook.action.action_type_name().into(),
            dry_run: self.is_dry_run(),
            approved_by: None,
            outcome: HealingOutcome::BlockedCircuit,
            details: Some(reason.to_string()),
        })?;
        incident.state = IncidentState::Escalated;
        incident.updated_at = ts;
        self.store.update_incident_state(
            &incident.id,
            incident.state,
            ts,
            incident.retry_count,
            Some(&playbook.id),
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use aegis_core::{DetectorKind, IncidentSeverity, MockClock};

    use crate::executor::MockActionExecutor;

    use super::*;

    fn test_config() -> AegisConfig {
        AegisConfig::from_toml_str(
            r#"
[general]
node_name = "vps-test"
db_path = ":memory:"

[detectors]
correlation_window_secs = 10

[healing]
max_concurrent_actions = 1
default_cooldown_secs = 60
default_circuit_max_retries = 2
default_circuit_window_secs = 900
approval_ttl_secs = 300

[[playbooks]]
id = "observe-api"
trigger_detector = "any"
target_pattern = "my-api"
mode = "observe"
action = { type = "docker_restart", timeout_secs = 15 }

[[playbooks]]
id = "auto-worker"
trigger_detector = "memory_leak_eta"
target_pattern = "my-worker"
mode = "auto"
action = { type = "docker_restart", timeout_secs = 15 }
verify_delay_secs = 0

[[playbooks]]
id = "approve-pg"
trigger_detector = "http_probe_failed"
target_pattern = "postgres"
mode = "approve"
action = { type = "docker_restart", timeout_secs = 15 }
verify_delay_secs = 0
"#,
        )
        .unwrap()
    }

    fn signal(target: &str, detector: DetectorKind, hash: &str) -> AnomalySignal {
        AnomalySignal {
            timestamp_secs: 1_700_000_000,
            target: target.into(),
            detector,
            severity: IncidentSeverity::High,
            score: 8.5,
            pattern_hash: hash.into(),
            summary: format!("{detector} on {target}"),
            evidence: vec!["ev=1".into()],
        }
    }

    #[tokio::test]
    async fn auto_heal_captures_forensics_then_heals_then_trips_circuit_breaker_on_third_try() {
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let store = AegisStore::open_in_memory().unwrap();
        let exec = Arc::new(MockActionExecutor::new(true, true));
        let engine = HealEngine::new(
            test_config(),
            store.clone(),
            clock.clone(),
            exec.clone(),
            None,
            false,
        );

        // Attempt #1 -> Healed + Cooldown.
        let ev1 = engine
            .handle_signal(
                signal("my-worker", DetectorKind::MemoryLeakEta, "leak1"),
                vec!["WARN rss rising".into()],
                json!({"rss_mb": 200}),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(ev1, HealEvent::Healed { .. }));
        assert_eq!(exec.recorded_calls().len(), 1);

        // Delayed SIGKILL (137) die event emitted during our own DockerRestart must be suppressed.
        clock.advance_secs(4);
        let self_exit = engine
            .handle_signal(
                AnomalySignal {
                    timestamp_secs: 1_700_000_000,
                    target: "my-worker".into(),
                    detector: DetectorKind::ContainerExit,
                    severity: IncidentSeverity::Critical,
                    score: 10.0,
                    pattern_hash: "exit137".into(),
                    summary: "Container my-worker exited with code 137".into(),
                    evidence: vec!["exit_code=137".into()],
                },
                vec![],
                json!({}),
            )
            .await
            .unwrap();
        assert!(
            self_exit.is_none(),
            "self-initiated DockerRestart exit_code=137 must be suppressed"
        );

        // Advance past cooldown (60s) and correlation window -> Attempt #2 -> Healed.
        clock.advance_secs(70);
        let ev2 = engine
            .handle_signal(
                signal("my-worker", DetectorKind::MemoryLeakEta, "leak1"),
                vec!["WARN rss rising again".into()],
                json!({"rss_mb": 210}),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(ev2, HealEvent::Healed { .. }));
        assert_eq!(exec.recorded_calls().len(), 2);

        // Advance past cooldown (still inside 900s circuit window) -> Attempt #3 MUST trip circuit breaker!
        clock.advance_secs(70);
        let ev3 = engine
            .handle_signal(
                signal("my-worker", DetectorKind::MemoryLeakEta, "leak1"),
                vec!["WARN rss rising third time".into()],
                json!({"rss_mb": 220}),
            )
            .await
            .unwrap()
            .unwrap();
        match ev3 {
            HealEvent::Escalated {
                incident, reason, ..
            } => {
                assert_eq!(incident.state, IncidentState::Escalated);
                assert!(reason.contains("circuit breaker open"));
                let audits = store.list_healing_audit(&incident.id).unwrap();
                assert_eq!(audits.len(), 1);
                assert_eq!(audits[0].outcome, HealingOutcome::BlockedCircuit);
            }
            other => panic!("expected Escalated on 3rd attempt, got {other:?}"),
        }
        // Executor must NOT have been called a 3rd time.
        assert_eq!(exec.recorded_calls().len(), 2);

        // Subsequent signals while already escalated must NOT spam duplicate Escalated incidents.
        clock.advance_secs(15);
        let ev4 = engine
            .handle_signal(
                signal("my-worker", DetectorKind::MemoryLeakEta, "leak1"),
                vec!["WARN rss still rising".into()],
                json!({"rss_mb": 225}),
            )
            .await
            .unwrap();
        assert!(
            ev4.is_none(),
            "already-escalated circuit breaker must deduplicate follow-up signals"
        );
    }

    #[tokio::test]
    async fn observe_mode_escalates_without_executing_actions() {
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let store = AegisStore::open_in_memory().unwrap();
        let exec = Arc::new(MockActionExecutor::new(true, true));
        let engine = HealEngine::new(test_config(), store, clock, exec.clone(), None, false);

        let ev = engine
            .handle_signal(
                signal("my-api", DetectorKind::LogNovelty, "nov1"),
                vec!["ERROR db down".into()],
                json!({}),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(ev, HealEvent::Escalated { .. }));
        assert!(exec.recorded_calls().is_empty());
    }

    #[tokio::test]
    async fn approve_mode_supports_approve_mark_normal_and_ttl_expiry() {
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let store = AegisStore::open_in_memory().unwrap();
        let exec = Arc::new(MockActionExecutor::new(true, true));
        let engine = HealEngine::new(
            test_config(),
            store.clone(),
            clock.clone(),
            exec.clone(),
            None,
            false,
        );

        // 1. Trigger approval request and approve it.
        let ev = engine
            .handle_signal(
                signal("postgres", DetectorKind::HttpProbeFailed, "probe1"),
                vec!["ERROR timeout".into()],
                json!({}),
            )
            .await
            .unwrap()
            .unwrap();
        let nonce = match ev {
            HealEvent::AwaitingApproval { approval, .. } => approval.nonce,
            other => panic!("expected AwaitingApproval, got {other:?}"),
        };

        let res = engine
            .handle_approval_decision(&nonce, ApprovalDecision::Approve, "telegram:12345")
            .await
            .unwrap();
        assert!(matches!(res, ApprovalActionResult::Healed { .. }));
        assert_eq!(exec.recorded_calls().len(), 1);

        // Replay of the same nonce must be rejected!
        let replay = engine
            .handle_approval_decision(&nonce, ApprovalDecision::Approve, "telegram:12345")
            .await
            .unwrap();
        assert!(matches!(replay, ApprovalActionResult::Rejected { .. }));

        // 2. Advance past cooldown & trigger another approval, then click [Mark Normal].
        clock.advance_secs(70);
        let ev2 = engine
            .handle_signal(
                signal("postgres", DetectorKind::HttpProbeFailed, "probe-normal"),
                vec![],
                json!({}),
            )
            .await
            .unwrap()
            .unwrap();
        let nonce2 = match ev2 {
            HealEvent::AwaitingApproval { approval, .. } => approval.nonce,
            other => panic!("expected AwaitingApproval, got {other:?}"),
        };
        let norm = engine
            .handle_approval_decision(&nonce2, ApprovalDecision::MarkNormal, "telegram:12345")
            .await
            .unwrap();
        assert!(matches!(norm, ApprovalActionResult::MarkedNormal { .. }));

        // Same pattern must now be suppressed forever!
        clock.advance_secs(70);
        let suppressed = engine
            .handle_signal(
                signal("postgres", DetectorKind::HttpProbeFailed, "probe-normal"),
                vec![],
                json!({}),
            )
            .await
            .unwrap();
        assert!(
            suppressed.is_none(),
            "MarkNormal pattern must suppress recurrence"
        );

        // 3. Trigger a third approval and let TTL (300s) expire -> tick_timers escalates it.
        let ev3 = engine
            .handle_signal(
                signal("postgres", DetectorKind::HttpProbeFailed, "probe-expire"),
                vec![],
                json!({}),
            )
            .await
            .unwrap()
            .unwrap();
        let (inc3_id, nonce3) = match ev3 {
            HealEvent::AwaitingApproval {
                incident, approval, ..
            } => (incident.id, approval.nonce),
            other => panic!("expected AwaitingApproval, got {other:?}"),
        };
        clock.advance_secs(301);
        let escalated = engine.tick_timers().await.unwrap();
        assert_eq!(escalated.len(), 1);
        assert_eq!(
            store.get_incident(&inc3_id).unwrap().unwrap().state,
            IncidentState::Escalated
        );
        let late_approve = engine
            .handle_approval_decision(&nonce3, ApprovalDecision::Approve, "telegram:12345")
            .await
            .unwrap();
        assert!(matches!(
            late_approve,
            ApprovalActionResult::Rejected { .. }
        ));
    }
}
