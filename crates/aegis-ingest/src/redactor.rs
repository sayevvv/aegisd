use std::borrow::Cow;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::Regex;

const PREFILTER_TRIGGERS: &[&str] = &[
    "bearer ",
    "basic ",
    "sk-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "akia",
    "asia",
    "://",
    "eyj",
    "private key",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "auth_token",
    "token",
];

struct RedactionRule {
    regex: Regex,
    replacement: &'static str,
}

struct CompiledRedactor {
    prefilter: AhoCorasick,
    rules: Vec<RedactionRule>,
}

fn compiled() -> &'static CompiledRedactor {
    static REDACTOR: OnceLock<CompiledRedactor> = OnceLock::new();
    REDACTOR.get_or_init(|| {
        let prefilter = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(PREFILTER_TRIGGERS)
            .expect("static prefilter triggers must compile");

        let rules = vec![
            // PEM private key blocks and headers (must run before generic key-value rules).
            RedactionRule {
                regex: Regex::new(
                    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
                )
                .unwrap(),
                replacement: "[REDACTED]",
            },
            // URI embedded credentials (postgres://user:pass@host, redis://:pass@host, etc.)
            RedactionRule {
                regex: Regex::new(
                    r"(?i)\b((?:postgres(?:ql)?|mysql|redis|rediss|mongodb(?:\+srv)?|amqps?|https?)://[^/\s:@]*:)([^\s@]+)(@)",
                )
                .unwrap(),
                replacement: "${1}[REDACTED]${3}",
            },
            // HTTP Authorization Bearer & Basic tokens
            RedactionRule {
                regex: Regex::new(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)").unwrap(),
                replacement: "${1}[REDACTED]",
            },
            RedactionRule {
                regex: Regex::new(r"(?i)\b(Basic\s+)([A-Za-z0-9+/]{8,}={0,2})").unwrap(),
                replacement: "${1}[REDACTED]",
            },
            // JWT tokens (3 dot-separated base64url segments starting with eyJ)
            RedactionRule {
                regex: Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
                    .unwrap(),
                replacement: "[REDACTED]",
            },
            // GitHub PATs and OAuth tokens
            RedactionRule {
                regex: Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
                    .unwrap(),
                replacement: "[REDACTED]",
            },
            // AWS Access Key IDs
            RedactionRule {
                regex: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
                replacement: "[REDACTED]",
            },
            // Stripe secret and restricted keys
            RedactionRule {
                regex: Regex::new(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b").unwrap(),
                replacement: "[REDACTED]",
            },
            // OpenAI / Anthropic style API keys (sk-..., sk-proj-..., sk-ant-...)
            RedactionRule {
                regex: Regex::new(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b").unwrap(),
                replacement: "[REDACTED]",
            },
            // Slack bot/user/app tokens
            RedactionRule {
                regex: Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b").unwrap(),
                replacement: "[REDACTED]",
            },
            // Telegram Bot API tokens (<bot_id>:<secret>)
            RedactionRule {
                regex: Regex::new(r"\b\d{8,12}:[A-Za-z0-9_-]{30,45}\b").unwrap(),
                replacement: "[REDACTED]",
            },
            // Generic sensitive key=value or "key": "value" fields
            RedactionRule {
                regex: Regex::new(
                    r#"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)("?\s*[:=]\s*)(?:"([^"]*)"|'([^']*)'|([^\s,;}"']+))"#,
                )
                .unwrap(),
                replacement: "${1}${2}[REDACTED]",
            },
        ];

        CompiledRedactor { prefilter, rules }
    })
}

/// Fast zero-allocation check for Telegram bot token shape (`<8..12 digits>:<30+ token chars>`),
/// used alongside the Aho-Corasick prefilter so normal lines skip regex evaluation completely.
fn has_telegram_token_shape(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b':' && idx >= 8 && bytes.len().saturating_sub(idx + 1) >= 30 {
            let digits_before = bytes[..idx]
                .iter()
                .rev()
                .take_while(|c| c.is_ascii_digit())
                .count();
            if digits_before >= 8 {
                let token_after = bytes[idx + 1..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_' || **c == b'-')
                    .count();
                if token_after >= 30 {
                    return true;
                }
            }
        }
    }
    false
}

/// Fast secret redactor using an Aho-Corasick prefilter and precompiled regexes.
#[derive(Debug, Default, Clone, Copy)]
pub struct SecretRedactor;

impl SecretRedactor {
    pub fn redact<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let engine = compiled();
        if !engine.prefilter.is_match(input) && !has_telegram_token_shape(input) {
            return Cow::Borrowed(input);
        }

        let mut current = Cow::Borrowed(input);
        for rule in &engine.rules {
            if let Cow::Owned(replaced) = rule.regex.replace_all(current.as_ref(), rule.replacement)
            {
                current = Cow::Owned(replaced);
            }
        }
        current
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_log_line_takes_zero_copy_fast_path() {
        let redactor = SecretRedactor;
        let line =
            "2026-12-04T10:00:00Z INFO request completed path=/api/v1/health status=200 ms=12";
        let out = redactor.redact(line);
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out, line);
    }

    #[test]
    fn redacts_at_least_twelve_secret_formats() {
        let redactor = SecretRedactor;

        let cases: &[(&str, &str)] = &[
            // 1. Bearer token
            (
                "Authorization: Bearer eyAbc1234567890_secretToken",
                "eyAbc1234567890_secretToken",
            ),
            // 2. Basic auth
            (
                "Authorization: Basic dXNlcjpzdXBlcnNlY3JldA==",
                "dXNlcjpzdXBlcnNlY3JldA==",
            ),
            // 3. OpenAI sk- key
            (
                concat!("openai key sk", "-proj-AbCdEf1234567890GhIjKlMnOpQrSt"),
                concat!("sk", "-proj-AbCdEf1234567890GhIjKlMnOpQrSt"),
            ),
            // 4. GitHub PAT
            (
                concat!("token ghp", "_1234567890abcdefABCDEF1234567890"),
                concat!("ghp", "_1234567890abcdefABCDEF1234567890"),
            ),
            // 5. AWS Access Key ID
            (
                concat!("aws key AKIA", "IOSFODNN7EXAMPLE leaked"),
                concat!("AKIA", "IOSFODNN7EXAMPLE"),
            ),
            // 6. Postgres URI password
            (
                "connecting postgres://admin:s3cr3tP4ss@db.internal:5432/prod",
                "s3cr3tP4ss",
            ),
            // 7. Redis URI password
            ("redis://:myRedisPass99@127.0.0.1:6379/0", "myRedisPass99"),
            // 8. JWT
            (
                "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            ),
            // 9. PEM private key
            (
                concat!(
                    "-----BEGIN RSA ",
                    "PRIVATE KEY-----\nMIIEowIBAAKCAQEA123456789\n-----END RSA ",
                    "PRIVATE KEY-----"
                ),
                "MIIEowIBAAKCAQEA123456789",
            ),
            // 10. Slack token (assembled with concat so push-protection scanners ignore synthetic tests)
            (
                concat!("slack xoxb", "-123456789012-1234567890123-AbCdEfGhIjKlMnOp"),
                concat!("xoxb", "-123456789012"),
            ),
            // 11. Stripe live key
            (
                concat!("stripe sk_live", "_51H7abcDEF1234567890xyz"),
                concat!("sk_live", "_51H7abcDEF1234567890xyz"),
            ),
            // 12. Telegram bot token
            (
                concat!("bot 123456789:", "ABCdefGHIjklMNOpqrsTUVwxyz1234567890"),
                "ABCdefGHIjklMNOpqrsTUVwxyz1234567890",
            ),
            // 13. Generic password / api_key / client_secret
            (
                "login failed password=\"hunter2\" api_key=my_secret_999",
                "hunter2",
            ),
            (
                "json {\"client_secret\": \"topsecretvalue\"}",
                "topsecretvalue",
            ),
        ];

        for (input, secret) in cases {
            let redacted = redactor.redact(input);
            assert!(
                !redacted.contains(secret),
                "secret '{secret}' leaked in redacted output: '{redacted}'"
            );
            assert!(
                redacted.contains("[REDACTED]"),
                "expected [REDACTED] marker for input: '{input}', got: '{redacted}'"
            );
        }
    }

    #[test]
    fn preserves_non_secret_uri_parts_when_redacting_password() {
        let redactor = SecretRedactor;
        let out = redactor.redact("postgres://appuser:topsecret@10.0.0.5:5432/appdb");
        assert_eq!(out, "postgres://appuser:[REDACTED]@10.0.0.5:5432/appdb");
    }
}
