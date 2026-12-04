use std::time::Duration;

use aegis_core::config::HeartbeatConfig;
use aegis_core::{AegisError, Result};
use tokio::sync::watch;
use tracing::{debug, warn};

/// Sends a single outbound dead-man heartbeat ping to an external monitor URL.
pub async fn send_heartbeat_once(client: &reqwest::Client, url: &str) -> Result<()> {
    let resp = client
        .get(url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| AegisError::Ingest(format!("heartbeat request failed: {e}")))?;

    if !resp.status().is_success() {
        return Err(AegisError::Ingest(format!(
            "heartbeat endpoint returned HTTP {}",
            resp.status()
        )));
    }
    Ok(())
}

/// Periodically sends outbound pings so an external monitor alerts if the host goes offline.
pub struct HeartbeatRunner {
    url: String,
    interval: Duration,
    client: reqwest::Client,
}

impl HeartbeatRunner {
    pub fn from_config(cfg: &HeartbeatConfig) -> Result<Option<Self>> {
        if !cfg.enabled {
            return Ok(None);
        }
        let url = std::env::var(&cfg.url_env).map_err(|_| {
            AegisError::Config(format!(
                "heartbeat is enabled but env var '{}' is not set",
                cfg.url_env
            ))
        })?;
        let client = reqwest::Client::builder()
            .user_agent("aegisd-heartbeat/0.1")
            .build()
            .map_err(|e| AegisError::Ingest(format!("failed to build heartbeat client: {e}")))?;
        Ok(Some(Self {
            url,
            interval: Duration::from_secs(cfg.interval_secs),
            client,
        }))
    }

    pub async fn run_loop(self, mut shutdown: watch::Receiver<bool>) {
        let mut ticker = tokio::time::interval(self.interval);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    match send_heartbeat_once(&self.client, &self.url).await {
                        Ok(()) => debug!("outbound heartbeat ping succeeded"),
                        Err(err) => warn!(error = %err, "outbound heartbeat ping failed"),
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
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[tokio::test]
    async fn heartbeat_ping_succeeds_and_reports_http_failure() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/ping"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/down"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        send_heartbeat_once(&client, &format!("{}/ping", server.uri()))
            .await
            .unwrap();
        assert!(
            send_heartbeat_once(&client, &format!("{}/down", server.uri()))
                .await
                .is_err()
        );
    }
}
