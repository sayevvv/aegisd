use std::path::Path;

use aegis_core::config::parse_duration_secs;
use aegis_core::{AegisConfig, AegisError, Clock, ForensicBundle, Incident, Result, SystemClock};
use aegis_ingest::current_process_rss_bytes;
use aegis_ingest::docker::connect_docker_negotiated;
use aegis_notify::TelegramBot;
use aegis_store::AegisStore;
use chrono::{DateTime, Utc};
use serde_json::json;

use crate::{ExportFormat, IncidentsCommand};

pub async fn cmd_check_config(path: &Path, check_connectivity: bool) -> Result<()> {
    let cfg = AegisConfig::from_file(path)?;
    println!(
        "Configuration OK: node='{}', files={}, http_checks={}, playbooks={}, dry_run={}",
        cfg.general.node_name,
        cfg.sources.files.len(),
        cfg.sources.http_checks.len(),
        cfg.playbooks.len(),
        cfg.general.dry_run,
    );

    if check_connectivity {
        for f in &cfg.sources.files {
            let status = if f.path.exists() { "OK" } else { "MISSING" };
            println!("  [file] {} ({}): {status}", f.name, f.path.display());
        }
        if cfg.sources.docker.enabled {
            match connect_docker_negotiated(&cfg.sources.docker.socket).await {
                Ok(docker) => match docker.ping().await {
                    Ok(_) => println!("  [docker] {}: OK", cfg.sources.docker.socket),
                    Err(e) => println!(
                        "  [docker] {}: UNREACHABLE ({e})",
                        cfg.sources.docker.socket
                    ),
                },
                Err(e) => println!("  [docker] {}: ERROR ({e})", cfg.sources.docker.socket),
            }
        }
        if cfg.telegram.enabled {
            match TelegramBot::from_config(
                &cfg.general.node_name,
                &cfg.telegram,
                cfg.healing.approval_ttl_secs,
            ) {
                Ok(Some(bot)) => match bot.get_me_ok().await {
                    Ok(true) => println!("  [telegram] getMe: OK"),
                    Ok(false) => println!("  [telegram] getMe: FAILED (invalid token)"),
                    Err(e) => println!("  [telegram] getMe: ERROR ({e})"),
                },
                Ok(None) => {}
                Err(e) => println!("  [telegram] {e}"),
            }
        }
    }

    Ok(())
}

pub fn cmd_snooze(
    config_path: &Path,
    duration_str: &str,
    target: &str,
    reason: Option<&str>,
) -> Result<()> {
    let cfg = AegisConfig::from_file(config_path)?;
    let secs = parse_duration_secs(duration_str)?;
    let store = AegisStore::open(&cfg.general.db_path)?;
    let clock = SystemClock;
    let now = clock.now_unix_secs();
    let expires_at = now.saturating_add(secs as i64);

    let id = store.add_snooze(target, reason, now, expires_at)?;
    let exp_dt = DateTime::<Utc>::from_timestamp(expires_at, 0)
        .map(|d| d.to_rfc3339())
        .unwrap_or_else(|| expires_at.to_string());

    println!(
        "Snooze #{id} active: target='{target}', duration={duration_str}, expires_at={exp_dt}{}",
        reason
            .map(|r| format!(", reason=\"{r}\""))
            .unwrap_or_default()
    );
    Ok(())
}

pub fn cmd_status(config_path: &Path) -> Result<()> {
    let cfg = AegisConfig::from_file(config_path)?;
    let store = AegisStore::open(&cfg.general.db_path)?;
    let clock = SystemClock;
    let now = clock.now_unix_secs();
    let stats = store.summary_stats(now)?;
    let rss_mb = current_process_rss_bytes()
        .map(|b| format!("{:.2} MB", b as f64 / (1024.0 * 1024.0)))
        .unwrap_or_else(|| "n/a".into());

    println!("aegisd status — node: {}", cfg.general.node_name);
    println!("  Database:            {}", cfg.general.db_path.display());
    println!("  Dry-run mode:        {}", cfg.general.dry_run);
    println!("  Learned templates:   {}", stats.templates_count);
    println!("  Active incidents:    {}", stats.active_incidents_count);
    println!("  Total incidents:     {}", stats.total_incidents_count);
    println!("  Suppressed patterns: {}", stats.suppressed_patterns_count);
    println!("  Active snoozes:      {}", stats.active_snoozes_count);
    println!("  Stored metrics:      {}", stats.metric_samples_count);
    println!("  CLI process RSS:     {rss_mb}");
    Ok(())
}

pub fn cmd_incidents(config_path: &Path, action: IncidentsCommand) -> Result<()> {
    let cfg = AegisConfig::from_file(config_path)?;
    let store = AegisStore::open(&cfg.general.db_path)?;

    match action {
        IncidentsCommand::List { limit } => {
            let incidents = store.list_incidents(None, None, limit)?;
            if incidents.is_empty() {
                println!("No incidents recorded.");
                return Ok(());
            }
            println!(
                "{:<36}  {:<17}  {:<8}  {:<14}  {:<18}  SUMMARY",
                "ID", "STATE", "SEVERITY", "TARGET", "DETECTOR"
            );
            for inc in incidents {
                println!(
                    "{:<36}  {:<17}  {:<8}  {:<14}  {:<18}  {}",
                    inc.id,
                    inc.state.as_str(),
                    inc.severity.as_str(),
                    inc.target,
                    inc.detector.as_str(),
                    inc.summary
                );
            }
            Ok(())
        }
        IncidentsCommand::Show { id } => {
            let inc = store
                .get_incident(&id)?
                .ok_or_else(|| AegisError::Storage(format!("incident '{id}' not found")))?;
            let bundle = store.get_forensic_snapshot(&id)?;
            let audits = store.list_healing_audit(&id)?;

            println!("Incident:  {}", inc.id);
            println!("Target:    {}", inc.target);
            println!("Detector:  {}", inc.detector.as_str());
            println!("Severity:  {}", inc.severity.as_str());
            println!("State:     {}", inc.state.as_str());
            println!("Playbook:  {}", inc.playbook_id.as_deref().unwrap_or("-"));
            println!("Retries:   {}", inc.retry_count);
            println!("Summary:   {}", inc.summary);
            println!("Created:   {}", format_ts(inc.created_at));
            println!("Updated:   {}", format_ts(inc.updated_at));

            if let Some(b) = bundle {
                println!(
                    "\nForensic Snapshot (captured {}):",
                    format_ts(b.captured_at)
                );
                println!("  Recent Logs ({} lines):", b.recent_logs.len());
                for line in b.recent_logs.iter().take(15) {
                    println!("    {line}");
                }
                if let Some(ai) = b.ai_explanation {
                    println!("\n  AI Root-Cause Hint:\n    {ai}");
                }
            }

            if !audits.is_empty() {
                println!("\nHealing Audit Trail:");
                for a in audits {
                    println!(
                        "  [{}] playbook={} action={} outcome={} dry_run={} by={} — {}",
                        format_ts(a.executed_at),
                        a.playbook_id,
                        a.action_type,
                        a.outcome.as_str(),
                        a.dry_run,
                        a.approved_by.as_deref().unwrap_or("-"),
                        a.details.as_deref().unwrap_or("")
                    );
                }
            }
            Ok(())
        }
        IncidentsCommand::Export { id, format } => {
            let inc = store
                .get_incident(&id)?
                .ok_or_else(|| AegisError::Storage(format!("incident '{id}' not found")))?;
            let bundle = store.get_forensic_snapshot(&id)?;
            let audits = store.list_healing_audit(&id)?;

            let output = render_incident_export(
                &cfg.general.node_name,
                &inc,
                bundle.as_ref(),
                &audits,
                format,
            )?;
            println!("{output}");
            Ok(())
        }
    }
}

pub fn render_incident_export(
    node_name: &str,
    inc: &Incident,
    bundle: Option<&ForensicBundle>,
    audits: &[aegis_core::HealingAuditEntry],
    format: ExportFormat,
) -> Result<String> {
    match format {
        ExportFormat::Json => {
            let payload = json!({
                "node": node_name,
                "incident": inc,
                "forensic_bundle": bundle,
                "healing_audit_log": audits,
            });
            Ok(serde_json::to_string_pretty(&payload)?)
        }
        ExportFormat::Md => {
            let mut md = format!(
                "# Forensic Incident Bundle — `{id}`\n\n\
                 - **Node:** `{node}`\n\
                 - **Target:** `{target}`\n\
                 - **Detector:** `{detector}`\n\
                 - **Severity:** `{severity}`\n\
                 - **State:** `{state}`\n\
                 - **Score:** `{score:.2}`\n\
                 - **Playbook:** `{playbook}`\n\
                 - **Retries:** `{retries}`\n\
                 - **Created:** `{created}`\n\
                 - **Summary:** {summary}\n",
                id = inc.id,
                node = node_name,
                target = inc.target,
                detector = inc.detector.as_str(),
                severity = inc.severity.as_str(),
                state = inc.state.as_str(),
                score = inc.anomaly_score,
                playbook = inc.playbook_id.as_deref().unwrap_or("none"),
                retries = inc.retry_count,
                created = format_ts(inc.created_at),
                summary = inc.summary,
            );

            if let Some(b) = bundle {
                md.push_str("\n## Recent Logs (Redacted)\n\n```text\n");
                for line in &b.recent_logs {
                    md.push_str(line);
                    md.push('\n');
                }
                md.push_str("```\n");

                md.push_str("\n## Metric Context\n\n```json\n");
                md.push_str(&serde_json::to_string_pretty(&b.metric_context)?);
                md.push_str("\n```\n");

                md.push_str("\n## Process Snapshot\n\n```json\n");
                md.push_str(&serde_json::to_string_pretty(&b.process_snapshot)?);
                md.push_str("\n```\n");

                if let Some(ref ai) = b.ai_explanation {
                    md.push_str("\n## AI Root-Cause Analysis\n\n");
                    md.push_str(ai);
                    md.push('\n');
                }
            }

            if !audits.is_empty() {
                md.push_str("\n## Healing Audit Log\n\n");
                for a in audits {
                    md.push_str(&format!(
                        "- `{}` | playbook=`{}` | action=`{}` | outcome=`{}` | dry_run=`{}` | by=`{}` | {}\n",
                        format_ts(a.executed_at),
                        a.playbook_id,
                        a.action_type,
                        a.outcome.as_str(),
                        a.dry_run,
                        a.approved_by.as_deref().unwrap_or("-"),
                        a.details.as_deref().unwrap_or("")
                    ));
                }
            }

            Ok(md)
        }
    }
}

fn format_ts(ts_secs: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts_secs, 0)
        .map(|d| d.to_rfc3339())
        .unwrap_or_else(|| ts_secs.to_string())
}

#[cfg(test)]
mod tests {
    use aegis_core::{DetectorKind, IncidentSeverity, IncidentState};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn snooze_status_and_incident_export_work_end_to_end() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("aegisd.db");
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            format!(
                "[general]\nnode_name = \"test-vps\"\ndb_path = \"{}\"\n",
                db_path.display()
            ),
        )
        .unwrap();

        cmd_snooze(&cfg_path, "20m", "my-api", Some("release v1.4")).unwrap();
        cmd_status(&cfg_path).unwrap();

        let store = AegisStore::open(&db_path).unwrap();
        assert!(
            store
                .is_snoozed("my-api", SystemClock.now_unix_secs())
                .unwrap()
        );

        let inc = Incident {
            id: "inc-export-1".into(),
            created_at: 1_700_000_000,
            updated_at: 1_700_000_010,
            target: "my-api".into(),
            detector: DetectorKind::LogNovelty,
            severity: IncidentSeverity::High,
            state: IncidentState::Escalated,
            summary: "panic in handler".into(),
            pattern_hash: "ph1".into(),
            anomaly_score: 9.2,
            playbook_id: Some("observe-api".into()),
            retry_count: 0,
        };
        store.insert_incident(&inc).unwrap();
        let bundle = ForensicBundle {
            incident_id: inc.id.clone(),
            captured_at: 1_700_000_001,
            recent_logs: vec!["ERROR token=[REDACTED]".into()],
            process_snapshot: json!({"load_1m": 0.4}),
            metric_context: json!({"rss_mb": 20}),
            docker_inspect: None,
            ai_explanation: None,
        };
        store.insert_forensic_snapshot(&bundle).unwrap();

        let md =
            render_incident_export("test-vps", &inc, Some(&bundle), &[], ExportFormat::Md).unwrap();
        assert!(md.contains("# Forensic Incident Bundle"));
        assert!(md.contains("token=[REDACTED]"));

        let js = render_incident_export("test-vps", &inc, Some(&bundle), &[], ExportFormat::Json)
            .unwrap();
        let val: serde_json::Value = serde_json::from_str(&js).unwrap();
        assert_eq!(val["incident"]["id"], "inc-export-1");
    }
}
