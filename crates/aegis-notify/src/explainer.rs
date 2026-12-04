use std::time::Duration;

use aegis_core::config::{AiExplainerConfig, AiProvider};
use aegis_core::{AegisError, ForensicBundle, Incident, Result};
use serde_json::{Value, json};
use tracing::warn;

const MAX_PROMPT_BYTES: usize = 2_400;

/// Optional Layer 2 BYO-AI explainer supporting local Ollama or OpenAI-compatible endpoints.
/// Receives only already-redacted ForensicBundle summaries (~2 KB) and never executes commands.
#[derive(Clone)]
pub struct AiExplainer {
    provider: AiProvider,
    endpoint: String,
    model: String,
    api_key: Option<String>,
    timeout: Duration,
    client: reqwest::Client,
}

impl AiExplainer {
    pub fn from_config(cfg: &AiExplainerConfig) -> Result<Option<Self>> {
        if cfg.provider == AiProvider::None {
            return Ok(None);
        }
        let api_key = if cfg.api_key_env.trim().is_empty() {
            None
        } else {
            std::env::var(&cfg.api_key_env)
                .ok()
                .filter(|v| !v.trim().is_empty())
        };
        let client = reqwest::Client::builder()
            .user_agent("aegisd-ai-explainer/0.2")
            .build()
            .map_err(|e| AegisError::Notification(format!("failed to build AI client: {e}")))?;

        Ok(Some(Self {
            provider: cfg.provider,
            endpoint: cfg.endpoint.clone(),
            model: cfg.model.clone(),
            api_key,
            timeout: Duration::from_secs(cfg.timeout_secs.max(1)),
            client,
        }))
    }

    pub fn build_compact_prompt(incident: &Incident, bundle: &ForensicBundle) -> String {
        let logs = bundle
            .recent_logs
            .iter()
            .rev()
            .take(10)
            .rev()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");

        let mut prompt = format!(
            "You are a concise Linux SRE assistant. In 2-3 plain-English sentences, state the likely root cause and safest next check. Do not output shell commands.\n\
             Target: {target}\n\
             Detector: {detector} ({severity})\n\
             Summary: {summary}\n\
             Metrics: {metrics}\n\
             Recent Redacted Logs:\n{logs}",
            target = incident.target,
            detector = incident.detector.as_str(),
            severity = incident.severity.as_str(),
            summary = incident.summary,
            metrics = bundle.metric_context,
        );

        if prompt.len() > MAX_PROMPT_BYTES {
            let truncated: String = prompt.chars().take(MAX_PROMPT_BYTES).collect();
            prompt = format!("{truncated}\n...[truncated]");
        }
        prompt
    }

    /// Queries the configured LLM with a strict timeout. Returns `Ok(None)` if disabled
    /// or if the response is empty; errors are logged cleanly by callers without blocking healing.
    pub async fn explain(
        &self,
        incident: &Incident,
        bundle: &ForensicBundle,
    ) -> Result<Option<String>> {
        let prompt = Self::build_compact_prompt(incident, bundle);
        match self.provider {
            AiProvider::None => Ok(None),
            AiProvider::Ollama => self.call_ollama(&prompt).await,
            AiProvider::OpenaiCompatible => self.call_openai_compatible(&prompt).await,
        }
    }

    async fn call_ollama(&self, prompt: &str) -> Result<Option<String>> {
        let body = json!({
            "model": self.model,
            "prompt": prompt,
            "stream": false,
        });
        let resp = self
            .client
            .post(&self.endpoint)
            .timeout(self.timeout)
            .json(&body)
            .send()
            .await
            .map_err(|e| AegisError::Notification(format!("ollama request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(AegisError::Notification(format!(
                "ollama returned HTTP {}",
                resp.status()
            )));
        }
        let val: Value = resp
            .json()
            .await
            .map_err(|e| AegisError::Notification(format!("ollama decode failed: {e}")))?;
        Ok(val
            .get("response")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()))
    }

    async fn call_openai_compatible(&self, prompt: &str) -> Result<Option<String>> {
        let body = json!({
            "model": self.model,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a concise Linux SRE assistant. Explain incident root cause in 2-3 plain sentences."
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            "temperature": 0.2,
            "max_tokens": 200,
        });
        let mut req = self
            .client
            .post(&self.endpoint)
            .timeout(self.timeout)
            .json(&body);
        if let Some(ref key) = self.api_key {
            req = req.bearer_auth(key);
        }
        let resp = req.send().await.map_err(|e| {
            AegisError::Notification(format!("openai_compatible request failed: {e}"))
        })?;
        if !resp.status().is_success() {
            return Err(AegisError::Notification(format!(
                "openai_compatible returned HTTP {}",
                resp.status()
            )));
        }
        let val: Value = resp.json().await.map_err(|e| {
            AegisError::Notification(format!("openai_compatible decode failed: {e}"))
        })?;
        Ok(val
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()))
    }

    /// Best-effort explanation helper that logs warnings on timeout/network failure
    /// so Layer 2 AI never blocks Layer 3 deterministic healing or alerting.
    pub async fn explain_best_effort(
        &self,
        incident: &Incident,
        bundle: &ForensicBundle,
    ) -> Option<String> {
        match self.explain(incident, bundle).await {
            Ok(text) => text,
            Err(err) => {
                warn!(incident_id = %incident.id, error = %err, "Layer 2 AI explainer skipped");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use aegis_core::{DetectorKind, IncidentSeverity, IncidentState};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn sample_incident_and_bundle() -> (Incident, ForensicBundle) {
        let inc = Incident {
            id: "inc-ai-1".into(),
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            target: "worker".into(),
            detector: DetectorKind::MemoryLeakEta,
            severity: IncidentSeverity::High,
            state: IncidentState::Opened,
            summary: "Memory growing +2 MB/s".into(),
            pattern_hash: "p1".into(),
            anomaly_score: 9.0,
            playbook_id: None,
            retry_count: 0,
        };
        let bundle = ForensicBundle {
            incident_id: inc.id.clone(),
            captured_at: 1_700_000_000,
            recent_logs: vec!["WARN buffer cache growing unbounded".into()],
            process_snapshot: json!({"load_1m": 0.8}),
            metric_context: json!({"used_mb": 180, "limit_mb": 256}),
            docker_inspect: None,
            ai_explanation: None,
        };
        (inc, bundle)
    }

    #[tokio::test]
    async fn ollama_and_openai_compatible_explainers_work_via_wiremock() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/generate"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "response": "Unbounded cache growth is causing steady RSS leak in worker."
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "choices": [{
                    "message": {
                        "content": "Worker memory is climbing linearly toward its 256MB limit."
                    }
                }]
            })))
            .mount(&server)
            .await;

        let (inc, bundle) = sample_incident_and_bundle();

        let ollama = AiExplainer::from_config(&AiExplainerConfig {
            provider: AiProvider::Ollama,
            endpoint: format!("{}/api/generate", server.uri()),
            model: "qwen2.5:3b".into(),
            api_key_env: String::new(),
            timeout_secs: 5,
        })
        .unwrap()
        .unwrap();
        let text1 = ollama.explain(&inc, &bundle).await.unwrap().unwrap();
        assert!(text1.contains("RSS leak"));

        let openai = AiExplainer::from_config(&AiExplainerConfig {
            provider: AiProvider::OpenaiCompatible,
            endpoint: format!("{}/v1/chat/completions", server.uri()),
            model: "gpt-4o-mini".into(),
            api_key_env: String::new(),
            timeout_secs: 5,
        })
        .unwrap()
        .unwrap();
        let text2 = openai.explain(&inc, &bundle).await.unwrap().unwrap();
        assert!(text2.contains("256MB"));
    }
}
