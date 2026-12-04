use aegis_core::{IncidentSeverity, IncidentState};
use chrono::{DateTime, Utc};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Sparkline, Table, Tabs, Wrap};

use crate::app::{ActiveTab, TuiApp};

pub fn render(frame: &mut Frame<'_>, app: &TuiApp) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(frame.area());

    render_header(frame, chunks[0], app);

    match app.active_tab {
        ActiveTab::Overview => render_overview(frame, chunks[1], app),
        ActiveTab::Templates => render_templates(frame, chunks[1], app),
        ActiveTab::Incidents => render_incidents(frame, chunks[1], app),
    }

    render_footer(frame, chunks[2], app);
}

fn render_header(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let titles = [
        Line::from(" [1] Overview "),
        Line::from(" [2] Live Templates "),
        Line::from(" [3] Incidents & Forensics "),
    ];
    let tabs = Tabs::new(titles)
        .select(app.active_tab.index())
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" aegisd live TUI — node: {} ", app.node_name)),
        )
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, area);
}

fn render_overview(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Length(7),
            Constraint::Min(6),
        ])
        .split(area);

    // Row 1: KPI summary.
    let kpis = format!(
        "Active Incidents: {}   |   Total Incidents: {}   |   Learned Templates: {}   |   Suppressed Patterns: {}   |   Active Snoozes: {}   |   Stored Metrics: {}",
        app.stats.active_incidents_count,
        app.stats.total_incidents_count,
        app.stats.templates_count,
        app.stats.suppressed_patterns_count,
        app.stats.active_snoozes_count,
        app.stats.metric_samples_count,
    );
    let summary = Paragraph::new(kpis)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Cluster Health "),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(summary, rows[0]);

    // Row 2: Sparklines for CPU, RAM, and Disk.
    let sparks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(33),
            Constraint::Percentage(33),
            Constraint::Percentage(34),
        ])
        .split(rows[1]);

    let cpu_last = app.cpu_series.last().copied().unwrap_or(0);
    let cpu_spark = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Host CPU ({cpu_last}%) ")),
        )
        .data(&app.cpu_series)
        .max(100)
        .style(Style::default().fg(Color::Green));
    frame.render_widget(cpu_spark, sparks[0]);

    let mem_last = app.mem_series.last().copied().unwrap_or(0);
    let mem_spark = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Host Memory ({mem_last}%) ")),
        )
        .data(&app.mem_series)
        .max(100)
        .style(Style::default().fg(Color::Yellow));
    frame.render_widget(mem_spark, sparks[1]);

    let disk_last = app.disk_series.last().copied().unwrap_or(0);
    let disk_spark = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Disk / ({disk_last}%) ")),
        )
        .data(&app.disk_series)
        .max(100)
        .style(Style::default().fg(Color::Magenta));
    frame.render_widget(disk_spark, sparks[2]);

    // Row 3: Recent incidents preview.
    let recent_rows: Vec<Row<'_>> = app
        .incidents
        .iter()
        .take(10)
        .map(|inc| {
            Row::new(vec![
                Cell::from(inc.state.as_str()).style(state_style(inc.state)),
                Cell::from(inc.severity.as_str()).style(severity_style(inc.severity)),
                Cell::from(inc.target.clone()),
                Cell::from(inc.detector.as_str()),
                Cell::from(inc.summary.clone()),
            ])
        })
        .collect();

    let table = Table::new(
        recent_rows,
        [
            Constraint::Length(18),
            Constraint::Length(10),
            Constraint::Length(16),
            Constraint::Length(18),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(["STATE", "SEVERITY", "TARGET", "DETECTOR", "SUMMARY"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Recent Incidents "),
    );
    frame.render_widget(table, rows[2]);
}

fn render_templates(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(6)])
        .split(area);

    let search_title = if app.search_mode {
        " FTS5 Search (typing — Enter to apply) "
    } else {
        " FTS5 Search (press / to filter templates) "
    };
    let search = Paragraph::new(app.template_query.as_str())
        .block(Block::default().borders(Borders::ALL).title(search_title));
    frame.render_widget(search, chunks[0]);

    let rows: Vec<Row<'_>> = app
        .templates
        .iter()
        .enumerate()
        .map(|(idx, t)| {
            let style = if idx == app.selected_template {
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            Row::new(vec![
                Cell::from(t.source.clone()),
                Cell::from(t.total_count.to_string()),
                Cell::from(format!("{:.2}", t.ewma_rate)),
                Cell::from(t.template_text.clone()),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(18),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Min(30),
        ],
    )
    .header(
        Row::new(["SOURCE", "COUNT", "EWMA", "DRAIN TEMPLATE"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Learned Log Templates ({}) ", app.templates.len())),
    );
    frame.render_widget(table, chunks[1]);
}

fn render_incidents(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
        .split(area);

    // Left: incidents list.
    let rows: Vec<Row<'_>> = app
        .incidents
        .iter()
        .enumerate()
        .map(|(idx, inc)| {
            let base = if idx == app.selected_incident {
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            Row::new(vec![
                Cell::from(inc.state.as_str()).style(state_style(inc.state)),
                Cell::from(inc.target.clone()),
                Cell::from(inc.detector.as_str()),
                Cell::from(inc.retry_count.to_string()),
            ])
            .style(base)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(17),
            Constraint::Length(14),
            Constraint::Min(15),
            Constraint::Length(6),
        ],
    )
    .header(
        Row::new(["STATE", "TARGET", "DETECTOR", "TRY"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Incidents [j/k select | a approve | r resolve | n mark normal | s snooze] "),
    );
    frame.render_widget(table, panes[0]);

    // Right: Forensic viewer.
    let mut lines: Vec<Line<'_>> = Vec::new();
    if let Some(inc) = app.incidents.get(app.selected_incident) {
        lines.push(Line::from(vec![
            Span::styled("ID: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(inc.id.clone()),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Summary: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(inc.summary.clone()),
        ]));
        lines.push(Line::from(format!(
            "Created: {}  |  Score: {:.2}  |  Playbook: {}",
            fmt_ts(inc.created_at),
            inc.anomaly_score,
            inc.playbook_id.as_deref().unwrap_or("-")
        )));
        lines.push(Line::from(""));

        if let Some(ref forensic) = app.selected_forensic {
            if let Some(ref ai) = forensic.ai_explanation {
                lines.push(Line::styled(
                    "AI Root-Cause Hint:",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ));
                lines.push(Line::from(ai.clone()));
                lines.push(Line::from(""));
            }
            lines.push(Line::styled(
                format!("Redacted Logs ({} lines):", forensic.recent_logs.len()),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ));
            for log in forensic.recent_logs.iter().take(12) {
                lines.push(Line::from(format!("  {log}")));
            }
            lines.push(Line::from(""));
        }

        if !app.selected_audits.is_empty() {
            lines.push(Line::styled(
                "Healing Audit Trail:",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ));
            for a in &app.selected_audits {
                lines.push(Line::from(format!(
                    "  [{}] {} ({}) -> {} by {}",
                    fmt_ts(a.executed_at),
                    a.playbook_id,
                    a.action_type,
                    a.outcome.as_str(),
                    a.approved_by.as_deref().unwrap_or("-")
                )));
            }
        }
    } else {
        lines.push(Line::from("No incidents recorded yet."));
    }

    let detail = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Forensic Bundle & Audit Viewer "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(detail, panes[1]);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let footer = Paragraph::new(app.status_message.as_str())
        .style(Style::default().fg(Color::Gray))
        .block(Block::default().borders(Borders::TOP));
    frame.render_widget(footer, area);
}

fn state_style(state: IncidentState) -> Style {
    match state {
        IncidentState::Escalated => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        IncidentState::AwaitingApproval => Style::default().fg(Color::Yellow),
        IncidentState::Healing | IncidentState::Cooldown => Style::default().fg(Color::Cyan),
        IncidentState::Resolved => Style::default().fg(Color::Green),
        IncidentState::Opened => Style::default().fg(Color::White),
    }
}

fn severity_style(sev: IncidentSeverity) -> Style {
    match sev {
        IncidentSeverity::Critical => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        IncidentSeverity::High => Style::default().fg(Color::LightRed),
        IncidentSeverity::Medium => Style::default().fg(Color::Yellow),
        IncidentSeverity::Low => Style::default().fg(Color::Gray),
    }
}

fn fmt_ts(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aegis_core::{
        AegisConfig, DetectorKind, ForensicBundle, Incident, MetricSample, MockClock,
    };
    use aegis_heal::{HealEngine, MockActionExecutor};
    use aegis_store::{AegisStore, LogTemplateRecord};
    use crossterm::event::KeyCode;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn tui_renders_all_three_tabs_and_handles_mark_normal_action() {
        let store = AegisStore::open_in_memory().unwrap();
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let cfg = AegisConfig::from_toml_str(
            "[general]\nnode_name = \"vps-tui\"\ndb_path = \":memory:\"\n",
        )
        .unwrap();
        let exec = Arc::new(MockActionExecutor::default());
        let engine = Arc::new(HealEngine::new(
            cfg,
            store.clone(),
            clock.clone(),
            exec,
            None,
            true,
        ));

        store
            .upsert_log_template(&LogTemplateRecord {
                id: 0,
                source: "nginx".into(),
                template_hash: "h1".into(),
                template_text: "upstream timeout on <IP>".into(),
                first_seen: 1_700_000_000,
                last_seen: 1_700_000_000,
                total_count: 14,
                ewma_rate: 1.5,
                ewma_var: 0.2,
            })
            .unwrap();
        store
            .insert_metric_sample(&MetricSample {
                timestamp_secs: 1_700_000_000,
                target: "vps-tui".into(),
                metric_name: "host_cpu_percent".into(),
                value: 22.0,
            })
            .unwrap();
        store
            .insert_incident(&Incident {
                id: "inc-tui-1".into(),
                created_at: 1_700_000_000,
                updated_at: 1_700_000_000,
                target: "nginx".into(),
                detector: DetectorKind::LogNovelty,
                severity: IncidentSeverity::High,
                state: IncidentState::Escalated,
                summary: "upstream timeout".into(),
                pattern_hash: "h1".into(),
                anomaly_score: 8.0,
                playbook_id: None,
                retry_count: 0,
            })
            .unwrap();
        store
            .insert_forensic_snapshot(&ForensicBundle {
                incident_id: "inc-tui-1".into(),
                captured_at: 1_700_000_000,
                recent_logs: vec!["ERROR upstream timeout".into()],
                process_snapshot: json!({}),
                metric_context: json!({}),
                docker_inspect: None,
                ai_explanation: Some("Backend worker saturated.".into()),
            })
            .unwrap();

        let mut app = TuiApp::new("vps-tui".into(), store.clone(), clock, engine);
        app.refresh().unwrap();

        let backend = TestBackend::new(120, 35);
        let mut terminal = Terminal::new(backend).unwrap();

        // Render Overview, Templates, and Incidents tabs cleanly without panic.
        terminal.draw(|f| render(f, &app)).unwrap();
        app.handle_key(KeyCode::Char('2')).await.unwrap();
        terminal.draw(|f| render(f, &app)).unwrap();
        app.handle_key(KeyCode::Char('3')).await.unwrap();
        terminal.draw(|f| render(f, &app)).unwrap();

        // Press 'n' (Mark Normal) on Incidents tab and verify pattern suppression persisted!
        app.handle_key(KeyCode::Char('n')).await.unwrap();
        assert!(
            store
                .is_pattern_suppressed("nginx", "log_novelty", "h1", 1_700_000_010)
                .unwrap()
        );
    }
}
