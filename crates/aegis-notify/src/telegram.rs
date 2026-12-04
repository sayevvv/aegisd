use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use aegis_core::config::TelegramConfig;
use aegis_core::{AegisError, ApprovalRequest, ForensicBundle, Incident, Result};
use aegis_heal::{ApprovalActionResult, ApprovalDecision, HealEngine, HealEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::formatter::{
    build_approval_keyboard, format_approval_message, format_approval_outcome,
    format_escalated_message, format_healed_message,
};

const DEFAULT_TELEGRAM_API_BASE: &str = "https://api.telegram.org";
const DEFAULT_SNOOZE_SECS: u64 = 3_600;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TelegramUpdate {
    pub update_id: i64,
    #[serde(default)]
    pub callback_query: Option<CallbackQuery>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CallbackQuery {
    pub id: String,
    pub from: TelegramUser,
    #[serde(default)]
    pub message: Option<TelegramMessage>,
    #[serde(default)]
    pub data: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TelegramUser {
    pub id: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TelegramMessage {
    pub message_id: i64,
    pub chat: TelegramChat,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TelegramChat {
    pub id: i64,
}

#[derive(Debug, Deserialize)]
struct TelegramResponse<T> {
    ok: bool,
    result: Option<T>,
    description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallbackVerdict {
    UnauthorizedChat { chat_id: i64 },
    InvalidPayload,
    Processed(String),
    Rejected(String),
}

/// Interactive Telegram Bot client using outbound long polling (0 open inbound ports).
/// Enforces strict `allowed_chat_ids` whitelist and single-use nonce validation.
#[derive(Clone)]
pub struct TelegramBot {
    node_name: String,
    token: String,
    api_base_url: String,
    allowed_chat_ids: HashSet<i64>,
    approval_ttl_secs: u64,
    client: reqwest::Client,
}

impl TelegramBot {
    pub fn from_config(
        node_name: impl Into<String>,
        cfg: &TelegramConfig,
        approval_ttl_secs: u64,
    ) -> Result<Option<Self>> {
        if !cfg.enabled {
            return Ok(None);
        }
        let token = std::env::var(&cfg.bot_token_env).map_err(|_| {
            AegisError::Config(format!(
                "telegram is enabled but env var '{}' is not set",
                cfg.bot_token_env
            ))
        })?;
        Ok(Some(Self::new(
            node_name,
            token,
            cfg.allowed_chat_ids.clone(),
            approval_ttl_secs,
            cfg.api_base_url.clone(),
        )?))
    }

    pub fn new(
        node_name: impl Into<String>,
        token: String,
        allowed_chat_ids: Vec<i64>,
        approval_ttl_secs: u64,
        api_base_url: Option<String>,
    ) -> Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent("aegisd-telegram/0.1")
            .build()
            .map_err(|e| AegisError::Notification(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            node_name: node_name.into(),
            token,
            api_base_url: api_base_url
                .unwrap_or_else(|| DEFAULT_TELEGRAM_API_BASE.to_string())
                .trim_end_matches('/')
                .to_string(),
            allowed_chat_ids: allowed_chat_ids.into_iter().collect(),
            approval_ttl_secs,
            client,
        })
    }

    pub fn is_authorized_chat(&self, chat_id: i64) -> bool {
        self.allowed_chat_ids.contains(&chat_id)
    }

    fn endpoint(&self, method: &str) -> String {
        format!("{}/bot{}/{}", self.api_base_url, self.token, method)
    }

    /// Broadcasts a `HealEvent` to all authorized Telegram chats.
    pub async fn notify_heal_event(&self, event: &HealEvent) -> Result<()> {
        for &chat_id in &self.allowed_chat_ids {
            match event {
                HealEvent::AwaitingApproval {
                    incident,
                    bundle,
                    approval,
                    playbook_id,
                } => {
                    self.send_approval_prompt(chat_id, incident, bundle, approval, playbook_id)
                        .await?;
                }
                HealEvent::Healed {
                    incident,
                    bundle,
                    playbook_id,
                    dry_run,
                    details,
                } => {
                    let msg = format_healed_message(
                        &self.node_name,
                        incident,
                        bundle,
                        playbook_id,
                        *dry_run,
                        details,
                    );
                    self.send_message(chat_id, &msg, None).await?;
                }
                HealEvent::Escalated {
                    incident,
                    bundle,
                    reason,
                } => {
                    let msg = format_escalated_message(
                        &self.node_name,
                        incident,
                        bundle.as_ref(),
                        reason,
                    );
                    self.send_message(chat_id, &msg, None).await?;
                }
            }
        }
        Ok(())
    }

    pub async fn send_approval_prompt(
        &self,
        chat_id: i64,
        incident: &Incident,
        bundle: &ForensicBundle,
        approval: &ApprovalRequest,
        playbook_id: &str,
    ) -> Result<()> {
        let text = format_approval_message(
            &self.node_name,
            incident,
            bundle,
            playbook_id,
            self.approval_ttl_secs,
        );
        let kb = build_approval_keyboard(approval);
        self.send_message(chat_id, &text, Some(kb)).await
    }

    pub async fn send_message(
        &self,
        chat_id: i64,
        html_text: &str,
        reply_markup: Option<Value>,
    ) -> Result<()> {
        let mut body = json!({
            "chat_id": chat_id,
            "text": html_text,
            "parse_mode": "HTML",
            "disable_web_page_preview": true,
        });
        if let Some(markup) = reply_markup {
            body["reply_markup"] = markup;
        }
        let resp = self
            .client
            .post(self.endpoint("sendMessage"))
            .timeout(Duration::from_secs(15))
            .json(&body)
            .send()
            .await
            .map_err(|e| AegisError::Notification(format!("telegram sendMessage failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            return Err(AegisError::Notification(format!(
                "telegram sendMessage HTTP {status}: {err_body}"
            )));
        }
        Ok(())
    }

    pub async fn edit_message(&self, chat_id: i64, message_id: i64, html_text: &str) -> Result<()> {
        let body = json!({
            "chat_id": chat_id,
            "message_id": message_id,
            "text": html_text,
            "parse_mode": "HTML",
            "disable_web_page_preview": true,
        });
        let resp = self
            .client
            .post(self.endpoint("editMessageText"))
            .timeout(Duration::from_secs(15))
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                AegisError::Notification(format!("telegram editMessageText failed: {e}"))
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            return Err(AegisError::Notification(format!(
                "telegram editMessageText HTTP {status}: {err_body}"
            )));
        }
        Ok(())
    }

    pub async fn answer_callback_query(&self, callback_id: &str, text: &str) -> Result<()> {
        let body = json!({
            "callback_query_id": callback_id,
            "text": text,
        });
        let _ = self
            .client
            .post(self.endpoint("answerCallbackQuery"))
            .timeout(Duration::from_secs(10))
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                AegisError::Notification(format!("telegram answerCallbackQuery failed: {e}"))
            })?;
        Ok(())
    }

    pub async fn get_me_ok(&self) -> Result<bool> {
        let resp = self
            .client
            .get(self.endpoint("getMe"))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| AegisError::Notification(format!("telegram getMe failed: {e}")))?;
        Ok(resp.status().is_success())
    }

    pub async fn get_updates(&self, offset: i64, timeout_secs: u64) -> Result<Vec<TelegramUpdate>> {
        let body = json!({
            "offset": offset,
            "timeout": timeout_secs,
            "allowed_updates": ["callback_query"],
        });
        let resp = self
            .client
            .post(self.endpoint("getUpdates"))
            .timeout(Duration::from_secs(timeout_secs + 10))
            .json(&body)
            .send()
            .await
            .map_err(|e| AegisError::Notification(format!("telegram getUpdates failed: {e}")))?;

        let parsed: TelegramResponse<Vec<TelegramUpdate>> = resp.json().await.map_err(|e| {
            AegisError::Notification(format!("telegram getUpdates decode error: {e}"))
        })?;
        if !parsed.ok {
            return Err(AegisError::Notification(format!(
                "telegram getUpdates error: {}",
                parsed.description.unwrap_or_default()
            )));
        }
        Ok(parsed.result.unwrap_or_default())
    }

    /// Validates chat authorization, claims the single-use nonce via `HealEngine`,
    /// answers the callback query, and updates the original message.
    pub async fn process_callback_query(
        &self,
        query: &CallbackQuery,
        engine: &HealEngine,
    ) -> Result<CallbackVerdict> {
        let chat_id = query
            .message
            .as_ref()
            .map(|m| m.chat.id)
            .unwrap_or(query.from.id);

        if !self.is_authorized_chat(chat_id) {
            warn!(
                chat_id = chat_id,
                from_id = query.from.id,
                "rejected Telegram callback from unauthorized chat_id"
            );
            let _ = self
                .answer_callback_query(&query.id, "Unauthorized chat_id")
                .await;
            return Ok(CallbackVerdict::UnauthorizedChat { chat_id });
        }

        let Some(data) = query.data.as_deref() else {
            let _ = self
                .answer_callback_query(&query.id, "Empty callback payload")
                .await;
            return Ok(CallbackVerdict::InvalidPayload);
        };

        let Some((action, nonce)) = data.split_once(':') else {
            let _ = self
                .answer_callback_query(&query.id, "Malformed callback payload")
                .await;
            return Ok(CallbackVerdict::InvalidPayload);
        };

        let decision = match action {
            "approve" => ApprovalDecision::Approve,
            "snooze" => ApprovalDecision::Snooze {
                duration_secs: DEFAULT_SNOOZE_SECS,
            },
            "normal" => ApprovalDecision::MarkNormal,
            _ => {
                let _ = self
                    .answer_callback_query(&query.id, "Unknown action")
                    .await;
                return Ok(CallbackVerdict::InvalidPayload);
            }
        };

        let actor = format!("telegram:{chat_id}");
        let outcome = engine
            .handle_approval_decision(nonce, decision, &actor)
            .await?;

        let toast = match &outcome {
            ApprovalActionResult::Healed { .. } => "Fix executed & verified (PULIH)",
            ApprovalActionResult::Escalated { .. } => "Fix failed — incident ESCALATED",
            ApprovalActionResult::Snoozed { .. } => "Target snoozed for 1 hour",
            ApprovalActionResult::MarkedNormal { .. } => "Pattern marked normal",
            ApprovalActionResult::Rejected { reason } => reason.as_str(),
        };
        let _ = self.answer_callback_query(&query.id, toast).await;

        if let Some(msg) = &query.message {
            let updated_html = format_approval_outcome(&self.node_name, &outcome);
            let _ = self
                .edit_message(msg.chat.id, msg.message_id, &updated_html)
                .await;
        }

        match outcome {
            ApprovalActionResult::Rejected { reason } => Ok(CallbackVerdict::Rejected(reason)),
            _ => Ok(CallbackVerdict::Processed(toast.to_string())),
        }
    }

    pub async fn run_polling_loop(
        self,
        engine: Arc<HealEngine>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut offset: i64 = 0;
        info!("starting Telegram long-polling loop");
        loop {
            tokio::select! {
                res = self.get_updates(offset, 25) => {
                    match res {
                        Ok(updates) => {
                            for upd in updates {
                                offset = offset.max(upd.update_id + 1);
                                if let Some(query) = upd.callback_query {
                                    match self.process_callback_query(&query, &engine).await {
                                        Ok(verdict) => debug!(?verdict, "processed telegram callback"),
                                        Err(err) => warn!(error = %err, "telegram callback handling error"),
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            warn!(error = %err, "telegram getUpdates failed; backing off 5s");
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use aegis_core::{
        AegisConfig, AnomalySignal, Clock, DetectorKind, IncidentSeverity, MockClock,
    };
    use aegis_heal::MockActionExecutor;
    use aegis_store::AegisStore;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn test_config() -> AegisConfig {
        AegisConfig::from_toml_str(
            r#"
[general]
node_name = "vps-prod"
db_path = ":memory:"

[healing]
approval_ttl_secs = 600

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

    #[tokio::test]
    async fn wiremock_telegram_rejects_unknown_chat_and_expired_nonce_and_approves_valid_nonce() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(
                r"/botTEST_TOKEN/(sendMessage|editMessageText|answerCallbackQuery)",
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"ok": true, "result": {}})),
            )
            .mount(&server)
            .await;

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

        let bot = TelegramBot::new(
            "vps-prod",
            "TEST_TOKEN".into(),
            vec![123_456_789],
            600,
            Some(server.uri()),
        )
        .unwrap();

        // Trigger approval request #1.
        let ev = engine
            .handle_signal(
                AnomalySignal {
                    timestamp_secs: 1_700_000_000,
                    target: "postgres".into(),
                    detector: DetectorKind::HttpProbeFailed,
                    severity: IncidentSeverity::High,
                    score: 8.0,
                    pattern_hash: "p1".into(),
                    summary: "http hang".into(),
                    evidence: vec![],
                },
                vec!["ERROR query hang".into()],
                json!({}),
            )
            .await
            .unwrap()
            .unwrap();
        bot.notify_heal_event(&ev).await.unwrap();

        let nonce = match ev {
            HealEvent::AwaitingApproval { approval, .. } => approval.nonce,
            _ => unreachable!(),
        };

        // 1. Unknown chat_id MUST be rejected without executing anything!
        let unauthorized = CallbackQuery {
            id: "cb-unauth".into(),
            from: TelegramUser { id: 999_999 },
            message: Some(TelegramMessage {
                message_id: 10,
                chat: TelegramChat { id: 999_999 },
            }),
            data: Some(format!("approve:{nonce}")),
        };
        let v1 = bot
            .process_callback_query(&unauthorized, &engine)
            .await
            .unwrap();
        assert_eq!(v1, CallbackVerdict::UnauthorizedChat { chat_id: 999_999 });
        assert!(exec.recorded_calls().is_empty());

        // 2. Authorized chat_id approves valid nonce -> executes fix!
        let valid = CallbackQuery {
            id: "cb-ok".into(),
            from: TelegramUser { id: 123_456_789 },
            message: Some(TelegramMessage {
                message_id: 10,
                chat: TelegramChat { id: 123_456_789 },
            }),
            data: Some(format!("approve:{nonce}")),
        };
        let v2 = bot.process_callback_query(&valid, &engine).await.unwrap();
        assert!(matches!(v2, CallbackVerdict::Processed(_)));
        assert_eq!(exec.recorded_calls().len(), 1);

        // 3. Replaying same nonce from authorized chat MUST be rejected!
        let replay = bot.process_callback_query(&valid, &engine).await.unwrap();
        assert!(matches!(replay, CallbackVerdict::Rejected(_)));
        assert_eq!(exec.recorded_calls().len(), 1);

        // 4. Expired nonce MUST be rejected!
        clock.advance_secs(400);
        let ev2 = engine
            .handle_signal(
                AnomalySignal {
                    timestamp_secs: clock.now_unix_secs(),
                    target: "postgres".into(),
                    detector: DetectorKind::HttpProbeFailed,
                    severity: IncidentSeverity::High,
                    score: 8.0,
                    pattern_hash: "p2".into(),
                    summary: "http hang 2".into(),
                    evidence: vec![],
                },
                vec![],
                json!({}),
            )
            .await
            .unwrap()
            .unwrap();
        let nonce2 = match ev2 {
            HealEvent::AwaitingApproval { approval, .. } => approval.nonce,
            _ => unreachable!(),
        };
        clock.advance_secs(601); // past 600s TTL
        let expired_cb = CallbackQuery {
            id: "cb-exp".into(),
            from: TelegramUser { id: 123_456_789 },
            message: Some(TelegramMessage {
                message_id: 11,
                chat: TelegramChat { id: 123_456_789 },
            }),
            data: Some(format!("approve:{nonce2}")),
        };
        let v3 = bot
            .process_callback_query(&expired_cb, &engine)
            .await
            .unwrap();
        assert!(matches!(v3, CallbackVerdict::Rejected(ref r) if r.contains("expired")));
        assert_eq!(exec.recorded_calls().len(), 1);
    }
}
