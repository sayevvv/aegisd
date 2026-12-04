use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aegis_core::config::HttpCheckConfig;
use aegis_core::{AegisError, PlaybookAction, Result};
use aegis_ingest::HttpHealthProber;
use bollard::Docker;
use bollard::query_parameters::{
    InspectContainerOptionsBuilder, PruneBuildOptionsBuilder, RestartContainerOptionsBuilder,
};
use tokio::process::Command;
use tracing::info;

use crate::forensics::ForensicReceipt;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionResult {
    pub success: bool,
    pub dry_run: bool,
    pub details: String,
}

/// Trait abstracting remediation execution and post-heal verification.
/// Every remediation method requires a `&ForensicReceipt` so healing cannot be
/// invoked without first capturing and persisting redacted forensics.
pub trait ActionExecutor: Send + Sync {
    fn execute_guarded<'a>(
        &'a self,
        receipt: &'a ForensicReceipt,
        target: &'a str,
        action: &'a PlaybookAction,
        dry_run: bool,
    ) -> BoxFuture<'a, Result<ExecutionResult>>;

    fn verify_post_heal<'a>(
        &'a self,
        target: &'a str,
        verify_delay_secs: u64,
        http_check: Option<&'a HttpCheckConfig>,
        dry_run: bool,
    ) -> BoxFuture<'a, Result<bool>>;
}

/// Production executor using Bollard (Docker API), `tokio::process::Command`
/// (direct binary exec with static args, never a shell), and `HttpHealthProber`.
pub struct LiveActionExecutor {
    docker: Option<Docker>,
    http_prober: HttpHealthProber,
}

impl LiveActionExecutor {
    pub fn new(docker: Option<Docker>) -> Self {
        Self {
            docker,
            http_prober: HttpHealthProber::new(),
        }
    }
}

impl ActionExecutor for LiveActionExecutor {
    fn execute_guarded<'a>(
        &'a self,
        receipt: &'a ForensicReceipt,
        target: &'a str,
        action: &'a PlaybookAction,
        dry_run: bool,
    ) -> BoxFuture<'a, Result<ExecutionResult>> {
        Box::pin(async move {
            info!(
                incident_id = receipt.incident_id(),
                snapshot_id = receipt.snapshot_id(),
                target = target,
                action = action.action_type_name(),
                dry_run = dry_run,
                "executing guarded healing action"
            );

            if dry_run {
                return Ok(ExecutionResult {
                    success: true,
                    dry_run: true,
                    details: format!(
                        "dry-run: would run {} on target '{}' (forensic snapshot #{})",
                        action.action_type_name(),
                        target,
                        receipt.snapshot_id()
                    ),
                });
            }

            match action {
                PlaybookAction::DockerRestart { timeout_secs } => {
                    let Some(docker) = &self.docker else {
                        return Err(AegisError::Healing(
                            "docker client unavailable for docker_restart".into(),
                        ));
                    };
                    let opts = RestartContainerOptionsBuilder::new()
                        .t(*timeout_secs as i32)
                        .build();
                    docker
                        .restart_container(target, Some(opts))
                        .await
                        .map_err(|e| {
                            AegisError::Healing(format!(
                                "docker restart failed for '{target}': {e}"
                            ))
                        })?;
                    Ok(ExecutionResult {
                        success: true,
                        dry_run: false,
                        details: format!("restarted docker container '{target}'"),
                    })
                }
                PlaybookAction::DockerPruneBuildCache => {
                    let Some(docker) = &self.docker else {
                        return Err(AegisError::Healing(
                            "docker client unavailable for docker_prune_build_cache".into(),
                        ));
                    };
                    let opts = PruneBuildOptionsBuilder::new().all(true).build();
                    let resp = docker.prune_build(Some(opts)).await.map_err(|e| {
                        AegisError::Healing(format!("docker build cache prune failed: {e}"))
                    })?;
                    let reclaimed = resp.space_reclaimed.unwrap_or(0);
                    Ok(ExecutionResult {
                        success: true,
                        dry_run: false,
                        details: format!("pruned docker build cache, reclaimed {reclaimed} bytes"),
                    })
                }
                PlaybookAction::AllowlistedCommand {
                    binary,
                    static_args,
                    timeout_secs,
                } => {
                    // Direct process execution without any shell; args come exclusively from config.toml.
                    let fut = Command::new(binary).args(static_args).output();
                    let output = tokio::time::timeout(Duration::from_secs(*timeout_secs), fut)
                        .await
                        .map_err(|_| {
                            AegisError::Healing(format!(
                                "allowlisted command '{binary}' timed out after {timeout_secs}s"
                            ))
                        })?
                        .map_err(|e| {
                            AegisError::Healing(format!(
                                "failed to spawn allowlisted command '{binary}': {e}"
                            ))
                        })?;

                    let code = output.status.code().unwrap_or(-1);
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if output.status.success() {
                        Ok(ExecutionResult {
                            success: true,
                            dry_run: false,
                            details: format!("command '{binary}' exited 0"),
                        })
                    } else {
                        Ok(ExecutionResult {
                            success: false,
                            dry_run: false,
                            details: format!("command '{binary}' exited {code}: {}", stderr.trim()),
                        })
                    }
                }
            }
        })
    }

    fn verify_post_heal<'a>(
        &'a self,
        target: &'a str,
        verify_delay_secs: u64,
        http_check: Option<&'a HttpCheckConfig>,
        dry_run: bool,
    ) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            if dry_run {
                return Ok(true);
            }
            if verify_delay_secs > 0 {
                tokio::time::sleep(Duration::from_secs(verify_delay_secs)).await;
            }

            if let Some(check) = http_check {
                let res = self.http_prober.probe_once(check).await;
                return Ok(res.ok);
            }

            if let Some(docker) = &self.docker {
                let opts = InspectContainerOptionsBuilder::new().size(false).build();
                if let Ok(info) = docker.inspect_container(target, Some(opts)).await {
                    let running = info.state.and_then(|s| s.running).unwrap_or(false);
                    return Ok(running);
                }
            }

            Ok(true)
        })
    }
}

/// Deterministic mock executor for unit and state-machine testing.
#[derive(Clone)]
pub struct MockActionExecutor {
    state: Arc<Mutex<MockExecutorState>>,
}

#[derive(Debug)]
struct MockExecutorState {
    execute_succeeds: bool,
    verify_succeeds: bool,
    calls: Vec<(String, String, i64)>,
}

impl Default for MockActionExecutor {
    fn default() -> Self {
        Self::new(true, true)
    }
}

impl MockActionExecutor {
    pub fn new(execute_succeeds: bool, verify_succeeds: bool) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockExecutorState {
                execute_succeeds,
                verify_succeeds,
                calls: Vec::new(),
            })),
        }
    }

    pub fn set_outcomes(&self, execute_succeeds: bool, verify_succeeds: bool) {
        let mut guard = self.state.lock().unwrap();
        guard.execute_succeeds = execute_succeeds;
        guard.verify_succeeds = verify_succeeds;
    }

    pub fn recorded_calls(&self) -> Vec<(String, String, i64)> {
        self.state.lock().unwrap().calls.clone()
    }
}

impl ActionExecutor for MockActionExecutor {
    fn execute_guarded<'a>(
        &'a self,
        receipt: &'a ForensicReceipt,
        target: &'a str,
        action: &'a PlaybookAction,
        dry_run: bool,
    ) -> BoxFuture<'a, Result<ExecutionResult>> {
        Box::pin(async move {
            let mut guard = self.state.lock().unwrap();
            guard.calls.push((
                target.to_string(),
                action.action_type_name().to_string(),
                receipt.snapshot_id(),
            ));
            let ok = guard.execute_succeeds;
            Ok(ExecutionResult {
                success: ok,
                dry_run,
                details: if ok {
                    format!("mock executed {} on {target}", action.action_type_name())
                } else {
                    format!("mock failed {} on {target}", action.action_type_name())
                },
            })
        })
    }

    fn verify_post_heal<'a>(
        &'a self,
        _target: &'a str,
        _verify_delay_secs: u64,
        _http_check: Option<&'a HttpCheckConfig>,
        _dry_run: bool,
    ) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move { Ok(self.state.lock().unwrap().verify_succeeds) })
    }
}
