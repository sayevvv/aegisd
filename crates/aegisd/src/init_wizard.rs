use std::io::{self, Write};
use std::path::{Path, PathBuf};

use aegis_core::{AegisConfig, Result};
use aegis_ingest::docker::connect_docker_negotiated;
use bollard::query_parameters::ListContainersOptionsBuilder;

const COMMON_LOG_PATHS: &[(&str, &str)] = &[
    ("nginx-error", "/var/log/nginx/error.log"),
    ("syslog", "/var/log/syslog"),
    ("auth-log", "/var/log/auth.log"),
    ("postgres-log", "/var/log/postgresql/postgresql.log"),
];

pub const SYSTEMD_SERVICE_TEMPLATE: &str = r#"[Unit]
Description=aegisd - Self-Healing Server & Log Anomaly Monitor
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/aegisd/aegisd.env
ExecStart=/usr/local/bin/aegisd run --config /etc/aegisd/config.toml
Restart=on-failure
RestartSec=5s

# Hardening & Resource Guardrails
MemoryMax=64M
CPUQuota=15%
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/aegisd
PrivateTmp=true

[Install]
WantedBy=multi-user.target
"#;

/// Scans local Docker containers and common log files, optionally prompts the user,
/// validates the generated config, writes `config.toml`, and prints the systemd unit.
pub async fn run_init_wizard(output: &Path, non_interactive: bool) -> Result<()> {
    let default_node = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("USER").map(|u| format!("{u}-vps")))
        .unwrap_or_else(|_| "vps-prod-01".into());

    let discovered_containers = discover_docker_containers().await;
    let discovered_files = discover_log_files();

    println!("=== aegisd Setup Wizard ===");
    println!(
        "Detected Docker containers: {}",
        if discovered_containers.is_empty() {
            "(none)".into()
        } else {
            discovered_containers.join(", ")
        }
    );
    println!(
        "Detected log files: {}",
        if discovered_files.is_empty() {
            "(none)".into()
        } else {
            discovered_files
                .iter()
                .map(|(_, p)| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        }
    );

    let (node_name, db_path, enable_telegram, chat_id, enable_heartbeat) = if non_interactive {
        (
            default_node,
            "/var/lib/aegisd/aegisd.db".to_string(),
            false,
            None,
            false,
        )
    } else {
        let node = prompt_with_default("Node name", &default_node)?;
        let db = prompt_with_default("SQLite DB path", "/var/lib/aegisd/aegisd.db")?;
        let tg_yes = prompt_yes_no("Enable Telegram interactive notifications?", false)?;
        let cid = if tg_yes {
            let raw = prompt_with_default("Allowed Telegram chat_id (numeric)", "")?;
            raw.trim().parse::<i64>().ok()
        } else {
            None
        };
        let hb_yes = prompt_yes_no("Enable outbound dead-man heartbeat ping?", false)?;
        (node, db, tg_yes && cid.is_some(), cid, hb_yes)
    };

    let toml_text = render_config_toml(
        &node_name,
        &db_path,
        &discovered_containers,
        &discovered_files,
        enable_telegram,
        chat_id,
        enable_heartbeat,
    );

    // Validate generated TOML before writing to disk.
    AegisConfig::from_toml_str(&toml_text)?;

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output, &toml_text)?;
    println!("\nWrote validated configuration to {}", output.display());
    println!(
        "All auto-generated playbooks start in safe `mode = \"observe\"` (progressive trust)."
    );

    let service_path = output.with_file_name("aegisd.service");
    std::fs::write(&service_path, SYSTEMD_SERVICE_TEMPLATE)?;
    println!("Wrote hardened systemd unit to {}", service_path.display());

    println!("\nNext steps:");
    println!(
        "  1. Verify config:  aegisd check-config {}",
        output.display()
    );
    println!(
        "  2. Dry-run test:   aegisd run --config {} --dry-run",
        output.display()
    );
    if enable_telegram {
        println!("  3. Set AEGIS_TELEGRAM_BOT_TOKEN in /etc/aegisd/aegisd.env");
    }

    Ok(())
}

async fn discover_docker_containers() -> Vec<String> {
    let Ok(docker) = connect_docker_negotiated("/var/run/docker.sock").await else {
        return Vec::new();
    };
    let opts = ListContainersOptionsBuilder::new().all(false).build();
    let Ok(list) = docker.list_containers(Some(opts)).await else {
        return Vec::new();
    };
    list.into_iter()
        .filter_map(|c| {
            c.names
                .and_then(|ns| ns.into_iter().next())
                .map(|n| n.trim_start_matches('/').to_string())
        })
        .filter(|name| name != "aegisd")
        .collect()
}

fn discover_log_files() -> Vec<(String, PathBuf)> {
    COMMON_LOG_PATHS
        .iter()
        .filter_map(|(name, path)| {
            let pb = PathBuf::from(path);
            if pb.exists() {
                Some(((*name).to_string(), pb))
            } else {
                None
            }
        })
        .collect()
}

fn render_config_toml(
    node_name: &str,
    db_path: &str,
    containers: &[String],
    files: &[(String, PathBuf)],
    enable_telegram: bool,
    chat_id: Option<i64>,
    enable_heartbeat: bool,
) -> String {
    let docker_enabled = !containers.is_empty();
    let containers_toml = containers
        .iter()
        .map(|c| format!("\"{}\"", escape_toml(c)))
        .collect::<Vec<_>>()
        .join(", ");

    let mut out = format!(
        r#"[general]
node_name = "{node}"
dry_run = false
db_path = "{db}"
warmup_secs = 600

[storage]
metric_retention_hours = 72
incident_retention_days = 30

[heartbeat]
enabled = {hb}
url_env = "AEGIS_HEARTBEAT_URL"
interval_secs = 60

[drain]
depth = 4
sim_threshold = 0.4
max_children = 100
max_clusters = 2000

[sources.host_metrics]
enabled = true
interval_secs = 5
disk_mounts = ["/"]

[sources.docker]
enabled = {docker_enabled}
socket = "/var/run/docker.sock"
include_containers = [{containers_toml}]
exclude_containers = ["aegisd"]
"#,
        node = escape_toml(node_name),
        db = escape_toml(db_path),
        hb = enable_heartbeat,
    );

    for (name, path) in files {
        out.push_str(&format!(
            r#"
[[sources.files]]
name = "{}"
path = "{}"
format = "auto"
"#,
            escape_toml(name),
            escape_toml(&path.display().to_string())
        ));
    }

    out.push_str(
        r#"
[detectors]
burst_zscore_threshold = 4.0
novelty_min_severity = "warn"
oom_eta_warn_hours = 4.0
disk_eta_warn_hours = 12.0
correlation_window_secs = 30
enable_markov_sequence = false
enable_isolation_forest = false

[healing]
max_concurrent_actions = 1
default_cooldown_secs = 300
default_circuit_max_retries = 2
default_circuit_window_secs = 900
approval_ttl_secs = 600
"#,
    );

    // Progressive trust: default every discovered container playbook to `observe`.
    for container in containers {
        out.push_str(&format!(
            r#"
[[playbooks]]
id = "observe-{id}"
trigger_detector = "any"
target_pattern = "{target}"
mode = "observe"
action = {{ type = "docker_restart", timeout_secs = 30 }}
"#,
            id = sanitize_id(container),
            target = escape_toml(container),
        ));
    }

    let chat_ids_str = chat_id.map(|c| c.to_string()).unwrap_or_default();
    out.push_str(&format!(
        r#"
[telegram]
enabled = {enable_telegram}
bot_token_env = "AEGIS_TELEGRAM_BOT_TOKEN"
allowed_chat_ids = [{chat_ids_str}]

[ai_explainer]
provider = "none"
endpoint = "http://127.0.0.1:11434/api/generate"
model = "qwen2.5:3b"
api_key_env = "AEGIS_LLM_API_KEY"
timeout_secs = 15
"#
    ));

    out
}

fn escape_toml(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn sanitize_id(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

fn prompt_with_default(label: &str, default: &str) -> Result<String> {
    if default.is_empty() {
        print!("{label}: ");
    } else {
        print!("{label} [{default}]: ");
    }
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn prompt_yes_no(label: &str, default: bool) -> Result<bool> {
    let hint = if default { "Y/n" } else { "y/N" };
    print!("{label} [{hint}]: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let trimmed = line.trim().to_ascii_lowercase();
    Ok(match trimmed.as_str() {
        "" => default,
        "y" | "yes" => true,
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn non_interactive_init_writes_valid_config_and_systemd_unit() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        run_init_wizard(&cfg_path, true).await.unwrap();

        let cfg = AegisConfig::from_file(&cfg_path).unwrap();
        assert!(!cfg.general.node_name.is_empty());
        for pb in &cfg.playbooks {
            assert_eq!(pb.mode, aegis_core::ActionMode::Observe);
        }
        assert!(dir.path().join("aegisd.service").exists());
    }
}
