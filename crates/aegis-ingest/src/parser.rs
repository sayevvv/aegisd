use std::collections::BTreeMap;
use std::str::FromStr;

use aegis_core::config::FileFormat;
use aegis_core::{Clock, LogEvent, LogSourceKind, Severity};
use chrono::DateTime;
use serde_json::Value;

use crate::redactor::SecretRedactor;

type ParsedLog = (Option<i64>, Severity, String, BTreeMap<String, String>);

/// Normalizes JSON, syslog, logfmt, and raw lines into redacted `LogEvent` values.
#[derive(Debug, Default, Clone, Copy)]
pub struct LogParser {
    redactor: SecretRedactor,
}

impl LogParser {
    pub fn parse_line(
        &self,
        line: &str,
        source: &str,
        target: &str,
        source_kind: LogSourceKind,
        format: FileFormat,
        clock: &dyn Clock,
    ) -> LogEvent {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let redacted = self.redactor.redact(trimmed);
        let text = redacted.as_ref();

        let (ts_ms, severity, message, fields) = match format {
            FileFormat::Json => self
                .try_parse_json(text)
                .unwrap_or_else(|| self.parse_raw(text)),
            FileFormat::Logfmt => self
                .try_parse_logfmt(text)
                .unwrap_or_else(|| self.parse_raw(text)),
            FileFormat::Syslog => self
                .try_parse_syslog(text)
                .unwrap_or_else(|| self.parse_raw(text)),
            FileFormat::Raw => self.parse_raw(text),
            FileFormat::Auto => self.parse_auto(text),
        };

        LogEvent {
            timestamp_ms: ts_ms.unwrap_or_else(|| clock.now_unix_millis()),
            source: source.to_string(),
            target: target.to_string(),
            source_kind,
            severity,
            message,
            fields,
        }
    }

    fn parse_auto(&self, text: &str) -> ParsedLog {
        if text.starts_with('{')
            && let Some(parsed) = self.try_parse_json(text)
        {
            return parsed;
        }
        if let Some(parsed) = self.try_parse_syslog(text) {
            return parsed;
        }
        if let Some(parsed) = self.try_parse_logfmt(text) {
            return parsed;
        }
        self.parse_raw(text)
    }

    fn try_parse_json(&self, text: &str) -> Option<ParsedLog> {
        let Value::Object(map) = serde_json::from_str::<Value>(text).ok()? else {
            return None;
        };

        let mut fields = BTreeMap::new();
        let mut severity = None;
        let mut message = None;
        let mut ts_ms = None;

        for (k, v) in map {
            let lower = k.to_ascii_lowercase();
            let val_str = match &v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                Value::Null => "null".to_string(),
                other => other.to_string(),
            };

            match lower.as_str() {
                "level" | "severity" | "lvl" | "log.level" => {
                    severity = Severity::from_str(&val_str).ok();
                }
                "msg" | "message" | "error" | "err" => {
                    if message.is_none() {
                        message = Some(val_str.clone());
                    } else {
                        fields.insert(k, val_str);
                    }
                }
                "ts" | "time" | "timestamp" | "@timestamp" => {
                    ts_ms = parse_timestamp_ms(&v);
                }
                _ => {
                    fields.insert(k, val_str);
                }
            }
        }

        let final_msg = message.unwrap_or_else(|| text.to_string());
        let final_sev = severity.unwrap_or_else(|| infer_severity_from_text(&final_msg));
        Some((ts_ms, final_sev, final_msg, fields))
    }

    fn try_parse_syslog(&self, text: &str) -> Option<ParsedLog> {
        // RFC 5424 / RFC 3164 priority prefix `<PRI>`
        if let Some(rest) = text.strip_prefix('<')
            && let Some(end) = rest.find('>')
            && end <= 3
            && let Ok(pri) = rest[..end].parse::<u16>()
        {
            let sev_code = pri % 8;
            let severity = match sev_code {
                0..=2 => Severity::Fatal,
                3 => Severity::Error,
                4 => Severity::Warn,
                5 | 6 => Severity::Info,
                _ => Severity::Debug,
            };
            let body = rest[end + 1..].trim();
            let mut fields = BTreeMap::new();
            fields.insert("syslog_pri".into(), pri.to_string());
            return Some((None, severity, body.to_string(), fields));
        }
        None
    }

    fn try_parse_logfmt(&self, text: &str) -> Option<ParsedLog> {
        let pairs = parse_logfmt_pairs(text);
        if pairs.len() < 2 {
            return None;
        }

        let mut fields = BTreeMap::new();
        let mut severity = None;
        let mut message = None;
        let mut ts_ms = None;

        for (k, v) in pairs {
            match k.to_ascii_lowercase().as_str() {
                "level" | "lvl" | "severity" => {
                    severity = Severity::from_str(&v).ok();
                }
                "msg" | "message" => {
                    message = Some(v);
                }
                "ts" | "time" | "timestamp" => {
                    ts_ms = parse_timestamp_str(&v);
                }
                _ => {
                    fields.insert(k, v);
                }
            }
        }

        let final_msg = message.unwrap_or_else(|| text.to_string());
        let final_sev = severity.unwrap_or_else(|| infer_severity_from_text(&final_msg));
        Some((ts_ms, final_sev, final_msg, fields))
    }

    fn parse_raw(&self, text: &str) -> ParsedLog {
        let sev = infer_severity_from_text(text);
        (None, sev, text.to_string(), BTreeMap::new())
    }
}

fn parse_timestamp_ms(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => parse_timestamp_str(s),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                // Distinguish epoch seconds vs milliseconds.
                if i > 10_000_000_000 {
                    Some(i)
                } else {
                    Some(i.saturating_mul(1_000))
                }
            } else {
                n.as_f64().map(|f| {
                    if f > 10_000_000_000.0 {
                        f as i64
                    } else {
                        (f * 1_000.0) as i64
                    }
                })
            }
        }
        _ => None,
    }
}

fn parse_timestamp_str(s: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.timestamp_millis())
}

fn parse_logfmt_pairs(input: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' || i == key_start {
            // Skip non-kv token.
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        let key = &input[key_start..i];
        if !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        i += 1; // consume '='
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut out = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    let ch = input[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
            out
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            input[val_start..i].to_string()
        };
        pairs.push((key.to_string(), val));
    }

    pairs
}

/// Infers log severity by inspecting word-bounded tokens in a raw message.
pub fn infer_severity_from_text(text: &str) -> Severity {
    let mut detected: Option<Severity> = None;
    for raw_tok in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if raw_tok.is_empty() {
            continue;
        }
        let sev = match raw_tok.to_ascii_uppercase().as_str() {
            "FATAL" | "PANIC" | "CRIT" | "CRITICAL" | "EMERG" | "ALERT" => Some(Severity::Fatal),
            "ERROR" | "ERR" | "SEVERE" => Some(Severity::Error),
            "WARN" | "WARNING" => Some(Severity::Warn),
            "DEBUG" => Some(Severity::Debug),
            "TRACE" => Some(Severity::Trace),
            "INFO" => Some(Severity::Info),
            _ => None,
        };
        if let Some(s) = sev {
            // Prefer the first explicit severity token unless a stronger fatal/error token appears.
            match detected {
                None => detected = Some(s),
                Some(prev) if s > prev && s >= Severity::Warn => detected = Some(s),
                _ => {}
            }
            if detected == Some(Severity::Fatal) {
                break;
            }
        }
    }
    detected.unwrap_or(Severity::Info)
}

#[cfg(test)]
mod tests {
    use aegis_core::MockClock;

    use super::*;

    #[test]
    fn parses_json_and_redacts_secrets() {
        let parser = LogParser::default();
        let clock = MockClock::new(1_700_000_000);
        let line = r#"{"level":"error","msg":"auth failed Bearer topsecret123","service":"api","ts":"2026-12-04T12:00:00Z"}"#;
        let ev = parser.parse_line(
            line,
            "api.log",
            "api",
            LogSourceKind::File,
            FileFormat::Auto,
            &clock,
        );
        assert_eq!(ev.severity, Severity::Error);
        assert!(ev.message.contains("[REDACTED]"));
        assert!(!ev.message.contains("topsecret123"));
        assert_eq!(ev.fields.get("service").map(String::as_str), Some("api"));
    }

    #[test]
    fn parses_logfmt_and_syslog_and_raw() {
        let parser = LogParser::default();
        let clock = MockClock::new(1_700_000_000);

        let logfmt = parser.parse_line(
            r#"level=warn msg="slow query detected" latency_ms=850"#,
            "db",
            "postgres",
            LogSourceKind::Docker,
            FileFormat::Auto,
            &clock,
        );
        assert_eq!(logfmt.severity, Severity::Warn);
        assert_eq!(logfmt.message, "slow query detected");
        assert_eq!(
            logfmt.fields.get("latency_ms").map(String::as_str),
            Some("850")
        );

        let syslog = parser.parse_line(
            "<11>Dec  4 12:00:00 host nginx: upstream failed",
            "syslog",
            "nginx",
            LogSourceKind::File,
            FileFormat::Auto,
            &clock,
        );
        assert_eq!(syslog.severity, Severity::Error);
        assert!(syslog.message.contains("upstream failed"));

        let raw = parser.parse_line(
            "2026-12-04 12:00:01 [FATAL] out of memory in worker",
            "worker",
            "worker",
            LogSourceKind::Docker,
            FileFormat::Raw,
            &clock,
        );
        assert_eq!(raw.severity, Severity::Fatal);
    }
}
