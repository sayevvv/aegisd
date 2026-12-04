use aegis_core::{ApprovalRequest, ForensicBundle, Incident};
use aegis_heal::ApprovalActionResult;
use serde_json::{Value, json};

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_recent_logs_snippet(bundle: Option<&ForensicBundle>, max_lines: usize) -> String {
    let Some(b) = bundle else {
        return String::new();
    };
    if b.recent_logs.is_empty() {
        return String::new();
    }
    let start = b.recent_logs.len().saturating_sub(max_lines);
    let joined = b.recent_logs[start..]
        .iter()
        .map(|line| {
            let truncated: String = line.chars().take(180).collect();
            escape_html(&truncated)
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!("\n<b>Recent Logs (Redacted):</b>\n<pre>{joined}</pre>")
}

fn format_ai_block(bundle: Option<&ForensicBundle>) -> String {
    match bundle.and_then(|b| b.ai_explanation.as_deref()) {
        Some(text) if !text.trim().is_empty() => {
            format!("\n<b>AI Root-Cause Hint:</b>\n{}", escape_html(text.trim()))
        }
        _ => String::new(),
    }
}

pub fn format_approval_message(
    node_name: &str,
    incident: &Incident,
    bundle: &ForensicBundle,
    playbook_id: &str,
    ttl_secs: u64,
) -> String {
    let logs = format_recent_logs_snippet(Some(bundle), 5);
    let ai = format_ai_block(Some(bundle));
    format!(
        "<b>[APPROVAL REQUIRED] aegisd @ {node}</b>\n\
         <b>Target:</b> <code>{target}</code>\n\
         <b>Detector:</b> <code>{detector}</code> ({severity})\n\
         <b>Playbook:</b> <code>{playbook}</code>\n\
         <b>Incident ID:</b> <code>{id}</code>\n\
         <b>Summary:</b> {summary}\n\
         <i>Approval expires in {mins} min(s).</i>{logs}{ai}",
        node = escape_html(node_name),
        target = escape_html(&incident.target),
        detector = escape_html(incident.detector.as_str()),
        severity = escape_html(incident.severity.as_str()).to_uppercase(),
        playbook = escape_html(playbook_id),
        id = escape_html(&incident.id),
        summary = escape_html(&incident.summary),
        mins = (ttl_secs / 60).max(1),
    )
}

pub fn build_approval_keyboard(approval: &ApprovalRequest) -> Value {
    json!({
        "inline_keyboard": [[
            {
                "text": "Approve Fix",
                "callback_data": format!("approve:{}", approval.nonce)
            },
            {
                "text": "Snooze 1h",
                "callback_data": format!("snooze:{}", approval.nonce)
            },
            {
                "text": "Tandai Normal",
                "callback_data": format!("normal:{}", approval.nonce)
            }
        ]]
    })
}

pub fn format_healed_message(
    node_name: &str,
    incident: &Incident,
    bundle: &ForensicBundle,
    playbook_id: &str,
    dry_run: bool,
    details: &str,
) -> String {
    let tag = if dry_run { "PULIH (DRY-RUN)" } else { "PULIH" };
    let ai = format_ai_block(Some(bundle));
    format!(
        "<b>[{tag}] aegisd @ {node}</b>\n\
         <b>Target:</b> <code>{target}</code>\n\
         <b>Detector:</b> <code>{detector}</code>\n\
         <b>Playbook:</b> <code>{playbook}</code>\n\
         <b>Incident ID:</b> <code>{id}</code>\n\
         <b>Summary:</b> {summary}\n\
         <b>Action Result:</b> {details}{ai}",
        node = escape_html(node_name),
        target = escape_html(&incident.target),
        detector = escape_html(incident.detector.as_str()),
        playbook = escape_html(playbook_id),
        id = escape_html(&incident.id),
        summary = escape_html(&incident.summary),
        details = escape_html(details),
    )
}

pub fn format_escalated_message(
    node_name: &str,
    incident: &Incident,
    bundle: Option<&ForensicBundle>,
    reason: &str,
) -> String {
    let logs = format_recent_logs_snippet(bundle, 5);
    let ai = format_ai_block(bundle);
    format!(
        "<b>[ESCALATED] aegisd @ {node}</b>\n\
         <b>Target:</b> <code>{target}</code>\n\
         <b>Detector:</b> <code>{detector}</code> ({severity})\n\
         <b>Incident ID:</b> <code>{id}</code>\n\
         <b>Summary:</b> {summary}\n\
         <b>Reason:</b> {reason}{logs}{ai}",
        node = escape_html(node_name),
        target = escape_html(&incident.target),
        detector = escape_html(incident.detector.as_str()),
        severity = escape_html(incident.severity.as_str()).to_uppercase(),
        id = escape_html(&incident.id),
        summary = escape_html(&incident.summary),
        reason = escape_html(reason),
    )
}

pub fn format_approval_outcome(node_name: &str, outcome: &ApprovalActionResult) -> String {
    match outcome {
        ApprovalActionResult::Healed { incident, details } => format!(
            "<b>[PULIH] aegisd @ {node}</b>\n\
             <b>Target:</b> <code>{target}</code>\n\
             <b>Incident:</b> <code>{id}</code>\n\
             <b>Status:</b> Approved fix executed and verified.\n\
             <b>Details:</b> {details}",
            node = escape_html(node_name),
            target = escape_html(&incident.target),
            id = escape_html(&incident.id),
            details = escape_html(details),
        ),
        ApprovalActionResult::Escalated { incident, reason } => format!(
            "<b>[ESCALATED] aegisd @ {node}</b>\n\
             <b>Target:</b> <code>{target}</code>\n\
             <b>Incident:</b> <code>{id}</code>\n\
             <b>Reason:</b> {reason}",
            node = escape_html(node_name),
            target = escape_html(&incident.target),
            id = escape_html(&incident.id),
            reason = escape_html(reason),
        ),
        ApprovalActionResult::Snoozed {
            incident,
            duration_secs,
        } => format!(
            "<b>[SNOOZED] aegisd @ {node}</b>\n\
             <b>Target:</b> <code>{target}</code>\n\
             <b>Incident:</b> <code>{id}</code>\n\
             Alerts suppressed for {mins} minutes.",
            node = escape_html(node_name),
            target = escape_html(&incident.target),
            id = escape_html(&incident.id),
            mins = duration_secs / 60,
        ),
        ApprovalActionResult::MarkedNormal { incident } => format!(
            "<b>[DITANDAI NORMAL] aegisd @ {node}</b>\n\
             <b>Target:</b> <code>{target}</code>\n\
             <b>Incident:</b> <code>{id}</code>\n\
             Pola ditandai normal (dimasukkan ke suppressed_patterns, tidak alert lagi).",
            node = escape_html(node_name),
            target = escape_html(&incident.target),
            id = escape_html(&incident.id),
        ),
        ApprovalActionResult::Rejected { reason } => {
            format!("<b>[REJECTED]</b> {}", escape_html(reason))
        }
    }
}
