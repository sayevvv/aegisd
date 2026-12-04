use aegis_core::{HealingOutcome, IncidentSeverity, IncidentState};
use chrono::{DateTime, Utc};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Gauge, Paragraph, Row, Sparkline, Table, Tabs, Wrap};

use crate::app::{ActiveTab, TuiApp};

pub fn render(frame: &mut Frame<'_>, app: &TuiApp) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(12),
            Constraint::Length(2),
        ])
        .split(frame.area());

    render_header(frame, chunks[0], app);

    match app.active_tab {
        ActiveTab::Overview => render_overview(frame, chunks[1], app),
        ActiveTab::Containers => render_containers(frame, chunks[1], app),
        ActiveTab::Templates => render_templates(frame, chunks[1], app),
        ActiveTab::Incidents => render_incidents(frame, chunks[1], app),
    }

    render_footer(frame, chunks[2], app);
}

fn render_header(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let mode_tag = if app.dry_run { "DRY-RUN" } else { "ARMED" };
    let title = format!(
        " ● LIVE | aegisd @ {} | {} | Active Inc: {} | TUI RSS: {:.1} MB ",
        app.node_name, mode_tag, app.stats.active_incidents_count, app.rss_mb
    );
    let titles = [
        Line::from(" [1] Overview "),
        Line::from(format!(
            " [2] Containers & Probes ({}) ",
            app.containers.len()
        )),
        Line::from(format!(" [3] Templates ({}) ", app.stats.templates_count)),
        Line::from(format!(
            " [4] Incidents ({}) ",
            app.stats.active_incidents_count
        )),
    ];
    let tabs = Tabs::new(titles)
        .select(app.active_tab.index())
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(Span::styled(
                    title,
                    Style::default()
                        .fg(if app.stats.active_incidents_count > 0 {
                            Color::Yellow
                        } else {
                            Color::Cyan
                        })
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        );
    frame.render_widget(tabs, area);
}

fn render_overview(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(6),
            Constraint::Min(9),
        ])
        .split(area);

    // Row 1: Colored KPI Gauges for Host CPU, Memory, and Disk /.
    let gauges = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(33),
            Constraint::Percentage(33),
            Constraint::Percentage(34),
        ])
        .split(rows[0]);

    let cpu_last = app.cpu_series.last().copied().unwrap_or(0).min(100) as u16;
    let mem_last = app.mem_series.last().copied().unwrap_or(0).min(100) as u16;
    let disk_last = app.disk_series.last().copied().unwrap_or(0).min(100) as u16;

    render_gauge(
        frame,
        gauges[0],
        &format!(" Host CPU (load {:.2}) ", app.host_load_1m),
        cpu_last,
    );
    render_gauge(frame, gauges[1], " Host Memory ", mem_last);
    render_gauge(frame, gauges[2], " Root Disk / ", disk_last);

    // Row 2: Live Sparklines.
    let sparks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(33),
            Constraint::Percentage(33),
            Constraint::Percentage(34),
        ])
        .split(rows[1]);

    frame.render_widget(
        Sparkline::default()
            .block(Block::default().borders(Borders::ALL).title(" CPU Trend "))
            .data(&app.cpu_series)
            .max(100)
            .style(Style::default().fg(Color::Cyan)),
        sparks[0],
    );
    frame.render_widget(
        Sparkline::default()
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Memory Trend "),
            )
            .data(&app.mem_series)
            .max(100)
            .style(Style::default().fg(Color::Yellow)),
        sparks[1],
    );
    frame.render_widget(
        Sparkline::default()
            .block(Block::default().borders(Borders::ALL).title(" Disk Trend "))
            .data(&app.disk_series)
            .max(100)
            .style(Style::default().fg(Color::Magenta)),
        sparks[2],
    );

    // Row 3: Split Recent Incidents (left) + Live Healing Timeline (right).
    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(rows[2]);

    let inc_rows: Vec<Row<'_>> = app
        .incidents
        .iter()
        .take(12)
        .map(|inc| {
            Row::new(vec![
                Cell::from(inc.state.as_str()).style(state_style(inc.state)),
                Cell::from(inc.severity.as_str()).style(severity_style(inc.severity)),
                Cell::from(inc.target.clone()),
                Cell::from(inc.detector.as_str()).style(Style::default().fg(Color::Cyan)),
                Cell::from(inc.summary.clone()),
            ])
        })
        .collect();

    let inc_table = Table::new(
        inc_rows,
        [
            Constraint::Length(17),
            Constraint::Length(9),
            Constraint::Length(15),
            Constraint::Length(17),
            Constraint::Min(18),
        ],
    )
    .header(
        Row::new(["STATE", "SEV", "TARGET", "DETECTOR", "SUMMARY"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(Block::default().borders(Borders::ALL).title(format!(
        " Recent Incidents (Active: {} / Total: {}) ",
        app.stats.active_incidents_count, app.stats.total_incidents_count
    )));
    frame.render_widget(inc_table, bottom[0]);

    let tl_lines: Vec<Line<'_>> = if app.healing_timeline.is_empty() {
        vec![Line::styled(
            "No healing actions audited yet.",
            Style::default().fg(Color::DarkGray),
        )]
    } else {
        app.healing_timeline
            .iter()
            .take(14)
            .map(|h| {
                let out_style = match h.outcome {
                    HealingOutcome::Success => Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                    HealingOutcome::BlockedCircuit => {
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
                    }
                    HealingOutcome::Failed | HealingOutcome::VerifyFailed => {
                        Style::default().fg(Color::Yellow)
                    }
                };
                Line::from(vec![
                    Span::styled(
                        format!("[{}] ", fmt_time_short(h.executed_at)),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled(
                        format!("{} ", h.target),
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!("{} -> ", h.action_type)),
                    Span::styled(h.outcome.as_str(), out_style),
                    Span::styled(
                        format!(" ({})", h.approved_by.as_deref().unwrap_or("policy")),
                        Style::default().fg(Color::Gray),
                    ),
                ])
            })
            .collect()
    };

    let timeline = Paragraph::new(tl_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Live Healing & Audit Timeline "),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(timeline, bottom[1]);
}

fn render_containers(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    let left_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(8)])
        .split(cols[0]);

    // Container telemetry table
    let rows: Vec<Row<'_>> = app
        .containers
        .iter()
        .enumerate()
        .map(|(idx, c)| {
            let row_style = if idx == app.selected_container {
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            let eta_text = match (c.oom_slope_mb_s, c.oom_eta_hours) {
                (Some(slope), Some(eta)) if slope > 0.0 => {
                    format!("+{slope:.2}MB/s ({eta:.2}h)")
                }
                _ => "stable".into(),
            };
            let eta_style = if c.oom_eta_hours.is_some_and(|e| e <= 4.0) {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Green)
            };
            Row::new(vec![
                Cell::from(c.name.clone()),
                Cell::from(format!("{:.1}/{:.0} MB", c.mem_mb, c.limit_mb)),
                Cell::from(format!("{:.1}%", c.mem_pct)),
                Cell::from(format!("{:.1}%", c.cpu_pct)),
                Cell::from(eta_text).style(eta_style),
            ])
            .style(row_style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(18),
            Constraint::Length(16),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Min(18),
        ],
    )
    .header(
        Row::new(["CONTAINER", "MEMORY", "MEM%", "CPU%", "OOM FORECAST"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Monitored Docker Containers [j/k select] "),
    );
    frame.render_widget(table, left_rows[0]);

    // Selected container live memory sparkline
    if let Some(sel) = app.containers.get(app.selected_container) {
        let max_mb = sel
            .limit_mb
            .max(sel.mem_spark.iter().copied().max().unwrap_or(64) as f64)
            .max(10.0) as u64;
        let color = if sel.oom_eta_hours.is_some_and(|e| e <= 4.0) {
            Color::Red
        } else {
            Color::Green
        };
        let spark = Sparkline::default()
            .block(Block::default().borders(Borders::ALL).title(format!(
                " {} Memory Trend ({:.1} / {:.0} MB) ",
                sel.name, sel.mem_mb, sel.limit_mb
            )))
            .data(&sel.mem_spark)
            .max(max_mb)
            .style(Style::default().fg(color));
        frame.render_widget(spark, left_rows[1]);
    } else {
        frame.render_widget(
            Paragraph::new("No Docker container telemetry recorded yet.").block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Container Memory Trend "),
            ),
            left_rows[1],
        );
    }

    // Right column: HTTP Health Probes + Active Snoozes
    let right_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(cols[1]);

    let probe_rows: Vec<Row<'_>> = app
        .probes
        .iter()
        .map(|p| {
            let (st, st_style) = match p.ok {
                Some(true) => (
                    "OK",
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                ),
                Some(false) => (
                    "FAIL",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                ),
                None => ("WAIT", Style::default().fg(Color::DarkGray)),
            };
            let lat = p
                .latency_ms
                .map(|ms| format!("{ms:.1} ms"))
                .unwrap_or_else(|| "--".into());
            Row::new(vec![
                Cell::from(p.check_name.clone()),
                Cell::from(st).style(st_style),
                Cell::from(lat),
                Cell::from(p.url.clone()),
            ])
        })
        .collect();
    let probe_table = Table::new(
        probe_rows,
        [
            Constraint::Length(14),
            Constraint::Length(6),
            Constraint::Length(10),
            Constraint::Min(12),
        ],
    )
    .header(
        Row::new(["PROBE", "STAT", "LATENCY", "URL"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" HTTP Health Probes "),
    );
    frame.render_widget(probe_table, right_rows[0]);

    let snooze_lines: Vec<Line<'_>> = if app.snoozes.is_empty() {
        vec![Line::styled(
            "No active deploy snoozes.",
            Style::default().fg(Color::DarkGray),
        )]
    } else {
        app.snoozes
            .iter()
            .map(|s| {
                Line::from(format!(
                    "• {} until {} ({})",
                    s.target,
                    fmt_time_short(s.expires_at),
                    s.reason.as_deref().unwrap_or("-")
                ))
            })
            .collect()
    };
    frame.render_widget(
        Paragraph::new(snooze_lines)
            .block(Block::default().borders(Borders::ALL).title(format!(
                " Active Snoozes ({}) | Suppressed: {} ",
                app.stats.active_snoozes_count, app.stats.suppressed_patterns_count
            )))
            .wrap(Wrap { trim: true }),
        right_rows[1],
    );
}

fn render_templates(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(6)])
        .split(area);

    let search_title = if app.search_mode {
        " FTS5 Search (typing — Enter/Esc to apply) "
    } else {
        " FTS5 Search (press / to filter templates) "
    };
    let search = Paragraph::new(app.template_query.as_str()).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(if app.search_mode {
                Color::Cyan
            } else {
                Color::DarkGray
            }))
            .title(search_title),
    );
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
                Cell::from(highlight_drain_template(&t.template_text)),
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
        .constraints([Constraint::Percentage(44), Constraint::Percentage(56)])
        .split(area);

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
                Cell::from(inc.detector.as_str()).style(Style::default().fg(Color::Cyan)),
                Cell::from(inc.retry_count.to_string()),
            ])
            .style(base)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(17),
            Constraint::Length(15),
            Constraint::Min(14),
            Constraint::Length(5),
        ],
    )
    .header(
        Row::new(["STATE", "TARGET", "DETECTOR", "TRY"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Incidents [j/k select | a approve | r resolve | n normal | s snooze] "),
    );
    frame.render_widget(table, panes[0]);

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
                        .fg(Color::Magenta)
                        .add_modifier(Modifier::BOLD),
                ));
                lines.push(Line::from(ai.clone()));
                lines.push(Line::from(""));
            }
            lines.push(Line::styled(
                format!(
                    "Redacted Logs ({} lines) [J/K or PgUp/PgDn to scroll]:",
                    forensic.recent_logs.len()
                ),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ));
            for log in &forensic.recent_logs {
                lines.push(highlight_log_line(log));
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
                    "  [{}] {} ({}) -> {} by {} {}",
                    fmt_ts(a.executed_at),
                    a.playbook_id,
                    a.action_type,
                    a.outcome.as_str(),
                    a.approved_by.as_deref().unwrap_or("-"),
                    a.details.as_deref().unwrap_or("")
                )));
            }
        }
    } else {
        lines.push(Line::from("No incidents recorded yet."));
    }

    let detail = Paragraph::new(lines)
        .scroll((app.forensic_scroll, 0))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Forensic Bundle & Audit Viewer "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(detail, panes[1]);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let footer = Paragraph::new(format!(
        " {} | Updated {}",
        app.status_message,
        fmt_time_short(app.last_refresh_secs)
    ))
    .style(Style::default().fg(Color::Gray))
    .block(Block::default().borders(Borders::TOP));
    frame.render_widget(footer, area);
}

fn render_gauge(frame: &mut Frame<'_>, area: Rect, title: &str, percent: u16) {
    let color = if percent >= 85 {
        Color::Red
    } else if percent >= 65 {
        Color::Yellow
    } else {
        Color::Green
    };
    let gauge = Gauge::default()
        .block(Block::default().borders(Borders::ALL).title(title))
        .gauge_style(Style::default().fg(color).bg(Color::Black))
        .percent(percent.min(100))
        .label(format!("{percent}%"));
    frame.render_widget(gauge, area);
}

fn highlight_drain_template(text: &str) -> Line<'static> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    for (i, tok) in text.split(' ').enumerate() {
        if i > 0 {
            spans.push(Span::raw(" "));
        }
        let style = if tok == "<*>" {
            Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD)
        } else if tok.starts_with('<') && tok.ends_with('>') {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        spans.push(Span::styled(tok.to_string(), style));
    }
    Line::from(spans)
}

fn highlight_log_line(line: &str) -> Line<'static> {
    let base_style = if line.contains("FATAL") || line.contains("PANIC") {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else if line.contains("ERROR") {
        Style::default().fg(Color::LightRed)
    } else if line.contains("WARN") {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::Gray)
    };

    if !line.contains("[REDACTED]") {
        return Line::styled(format!("  {line}"), base_style);
    }

    let mut spans = vec![Span::raw("  ")];
    for (idx, part) in line.split("[REDACTED]").enumerate() {
        if idx > 0 {
            spans.push(Span::styled(
                "[REDACTED]",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ));
        }
        if !part.is_empty() {
            spans.push(Span::styled(part.to_string(), base_style));
        }
    }
    Line::from(spans)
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

fn fmt_time_short(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|d| d.format("%H:%M:%S").to_string())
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
    async fn tui_renders_all_four_tabs_and_handles_mark_normal_action() {
        let store = AegisStore::open_in_memory().unwrap();
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let cfg = AegisConfig::from_toml_str(
            r#"
[general]
node_name = "vps-tui"
db_path = ":memory:"

[sources.docker]
enabled = false
include_containers = ["chaos-memleak"]

[[sources.http_checks]]
name = "api-health"
url = "http://127.0.0.1:8080/health"
target = "chaos-deadlock"
"#,
        )
        .unwrap();
        let exec = Arc::new(MockActionExecutor::default());
        let engine = Arc::new(HealEngine::new(
            cfg.clone(),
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
                template_text: "upstream timeout on <IP> retry <*>".into(),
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
            .insert_metric_sample(&MetricSample {
                timestamp_secs: 1_700_000_000,
                target: "chaos-memleak".into(),
                metric_name: "container_memory_bytes".into(),
                value: 40.0 * 1024.0 * 1024.0,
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
                recent_logs: vec!["ERROR upstream timeout Bearer [REDACTED]".into()],
                process_snapshot: json!({}),
                metric_context: json!({}),
                docker_inspect: None,
                ai_explanation: Some("Backend worker saturated.".into()),
            })
            .unwrap();

        let mut app = TuiApp::new(cfg, store.clone(), clock, engine);
        app.refresh().unwrap();

        let backend = TestBackend::new(130, 38);
        let mut terminal = Terminal::new(backend).unwrap();

        // Render Overview, Containers & Probes, Templates, and Incidents tabs cleanly without panic.
        terminal.draw(|f| render(f, &app)).unwrap();
        app.handle_key(KeyCode::Char('2')).await.unwrap();
        terminal.draw(|f| render(f, &app)).unwrap();
        app.handle_key(KeyCode::Char('3')).await.unwrap();
        terminal.draw(|f| render(f, &app)).unwrap();
        app.handle_key(KeyCode::Char('4')).await.unwrap();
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
