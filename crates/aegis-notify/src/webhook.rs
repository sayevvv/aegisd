use std::time::Duration;

use aegis_core::config::{WebhookConfig, WebhookKind};
use aegis_core::{AegisError, Result};
use aegis_heal::HealEvent;
use serde_json::json;
use tracing::warn;

struct ResolvedWebhook {
    name: String,
    kind: WebhookKind,
    url: String,
}

/// Sends alert notifications to Discord, Slack, or generic JSON webhooks.
#[derive(Clone)]
pub struct WebhookDispatcher {
    node_name: String,
    hooks: Vec<(String, WebhookKind, String)>,
    client: reqwest::Client,
}

impl WebhookDispatcher {
    pub fn from_config(node_name: impl Into<String>, cfgs: &[WebhookConfig]) -> Result<Self> {
        let mut hooks = Vec::new();
        for cfg in cfgs {
            match std::env::var(&cfg.url_env) {
                Ok(url) if !url.trim().is_empty() => {
                    hooks.push((cfg.name.clone(), cfg.kind, url));
                }
                _ => {
                    warn!(
                        webhook = %cfg.name,
                        env = %cfg.url_env,
                        "skipping webhook because env var is unset or empty"
                    );
                }
            }
        }
        let client = reqwest::Client::builder()
            .user_agent("aegisd-webhook/0.1")
            .build()
            .map_err(|e| AegisError::Notification(format!("webhook HTTP client error: {e}")))?;
        Ok(Self {
            node_name: node_name.into(),
            hooks,
            client,
        })
    }

    pub fn with_resolved(
        node_name: impl Into<String>,
        hooks: Vec<(String, WebhookKind, String)>,
    ) -> Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent("aegisd-webhook/0.1")
            .build()
            .map_err(|e| AegisError::Notification(format!("webhook HTTP client error: {e}")))?;
        Ok(Self {
            node_name: node_name.into(),
            hooks,
            client,
        })
    }

    pub async fn notify_heal_event(&self, event: &HealEvent) {
        if self.hooks.is_empty() {
            return;
        }
        let (title, target, summary, incident_id) = match event {
            HealEvent::Healed {
                incident, details, ..
            } => (
                "PULIH",
                incident.target.as_str(),
                format!("{} | {}", incident.summary, details),
                incident.id.as_str(),
            ),
            HealEvent::Escalated {
                incident, reason, ..
            } => (
                "ESCALATED",
                incident.target.as_str(),
                format!("{} | Reason: {}", incident.summary, reason),
                incident.id.as_str(),
            ),
            HealEvent::AwaitingApproval {
                incident,
                playbook_id,
                ..
            } => (
                "APPROVAL REQUIRED",
                incident.target.as_str(),
                format!("{} | Playbook: {}", incident.summary, playbook_id),
                incident.id.as_str(),
            ),
        };

        let text = format!(
            "[{title}] aegisd @ {} | target={} | id={} | {}",
            self.node_name, target, incident_id, summary
        );

        for (name, kind, url) in &self.hooks {
            let hook = ResolvedWebhook {
                name: name.clone(),
                kind: *kind,
                url: url.clone(),
            };
            let payload = match hook.kind {
                WebhookKind::Discord => json!({ "content": text }),
                WebhookKind::Slack => json!({ "text": text }),
                WebhookKind::Generic => json!({
                    "node": self.node_name,
                    "status": title,
                    "target": target,
                    "incident_id": incident_id,
                    "summary": summary,
                }),
            };
            if let Err(err) = self.send_one(&hook, &payload).await {
                warn!(webhook = %hook.name, error = %err, "webhook delivery failed");
            }
        }
    }

    async fn send_one(&self, hook: &ResolvedWebhook, payload: &serde_json::Value) -> Result<()> {
        let resp = self
            .client
            .post(&hook.url)
            .timeout(Duration::from_secs(10))
            .json(payload)
            .send()
            .await
            .map_err(|e| {
                AegisError::Notification(format!("webhook '{}' failed: {e}", hook.name))
            })?;
        if !resp.status().is_success() {
            return Err(AegisError::Notification(format!(
                "webhook '{}' returned HTTP {}",
                hook.name,
                resp.status()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use aegis_core::{DetectorKind, Incident, IncidentSeverity, IncidentState};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[tokio::test]
    async fn dispatches_discord_slack_and_generic_webhooks() {
        let server = MockServer::start().await;
        for ep in ["/discord", "/slack", "/generic"] {
            Mock::given(method("POST"))
                .and(path(ep))
                .respond_with(ResponseTemplate::new(200))
                .expect(1)
                .mount(&server)
                .await;
        }

        let dispatcher = WebhookDispatcher::with_resolved(
            "vps-01",
            vec![
                (
                    "d".into(),
                    WebhookKind::Discord,
                    format!("{}/discord", server.uri()),
                ),
                (
                    "s".into(),
                    WebhookKind::Slack,
                    format!("{}/slack", server.uri()),
                ),
                (
                    "g".into(),
                    WebhookKind::Generic,
                    format!("{}/generic", server.uri()),
                ),
            ],
        )
        .unwrap();

        let event = HealEvent::Escalated {
            incident: Incident {
                id: "inc-1".into(),
                created_at: 1_700_000_000,
                updated_at: 1_700_000_000,
                target: "api".into(),
                detector: DetectorKind::LogNovelty,
                severity: IncidentSeverity::High,
                state: IncidentState::Escalated,
                summary: "panic".into(),
                pattern_hash: "h1".into(),
                anomaly_score: 9.0,
                playbook_id: None,
                retry_count: 0,
            },
            bundle: None,
            reason: "observe mode".into(),
        };

        dispatcher.notify_heal_event(&event).await;
    }
}
