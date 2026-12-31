use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Egress Data Loss Prevention (DLP) action when outbound secrets are detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EgressDlpMode {
    Off,
    #[default]
    Redact,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DlpFinding {
    pub secret_type: &'static str,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DlpScanResult {
    pub clean_text: String,
    pub findings: Vec<DlpFinding>,
}

impl DlpScanResult {
    pub fn had_secrets(&self) -> bool {
        !self.findings.is_empty()
    }
}

struct PrefixRule {
    name: &'static str,
    prefix: &'static str,
    min_total_len: usize,
    allowed_char: fn(u8) -> bool,
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_base58_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l')
}

fn is_bech32_char(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'0'..=b'9')
}

fn is_aws_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

const PREFIX_RULES: &[PrefixRule] = &[
    PrefixRule {
        name: "anthropic_api_key",
        prefix: "sk-ant-",
        min_total_len: 24,
        allowed_char: is_token_char,
    },
    PrefixRule {
        name: "openai_project_key",
        prefix: "sk-proj-",
        min_total_len: 24,
        allowed_char: is_token_char,
    },
    PrefixRule {
        name: "stripe_live_key",
        prefix: "sk_live_",
        min_total_len: 24,
        allowed_char: is_token_char,
    },
    PrefixRule {
        name: "openai_secret_key",
        prefix: "sk-",
        min_total_len: 24,
        allowed_char: is_token_char,
    },
    PrefixRule {
        name: "aws_access_key_id",
        prefix: "AKIA",
        min_total_len: 20,
        allowed_char: is_aws_char,
    },
    PrefixRule {
        name: "github_pat",
        prefix: "ghp_",
        min_total_len: 30,
        allowed_char: is_token_char,
    },
    PrefixRule {
        name: "github_fine_grained_pat",
        prefix: "github_pat_",
        min_total_len: 30,
        allowed_char: is_token_char,
    },
    PrefixRule {
        name: "bitcoin_xprv",
        prefix: "xprv",
        min_total_len: 80,
        allowed_char: is_base58_char,
    },
    PrefixRule {
        name: "bitcoin_zprv",
        prefix: "zprv",
        min_total_len: 80,
        allowed_char: is_base58_char,
    },
    PrefixRule {
        name: "nostr_nsec_private_key",
        prefix: "nsec1",
        min_total_len: 50,
        allowed_char: is_bech32_char,
    },
];

/// Linear-time, zero-regex outbound secret scanner and redactor.
pub fn scan_and_redact_text(input: &str) -> DlpScanResult {
    let mut current = input.to_string();
    let mut findings: Vec<DlpFinding> = Vec::new();

    // 1. Redact PEM private key blocks first (multi-line)
    let mut pem_count = 0usize;
    while let Some(begin_idx) = current.find("-----BEGIN ") {
        let rest = &current[begin_idx..];
        let Some(header_end_rel) = rest.find("PRIVATE KEY-----") else {
            break;
        };
        let after_header_idx = begin_idx + header_end_rel + "PRIVATE KEY-----".len();
        let end_marker = "PRIVATE KEY-----";
        let end_idx = if let Some(rel_end) = current[after_header_idx..].find(end_marker) {
            after_header_idx + rel_end + end_marker.len()
        } else {
            current.len()
        };
        current.replace_range(begin_idx..end_idx, "[REDACTED_PEM_PRIVATE_KEY]");
        pem_count += 1;
    }
    if pem_count > 0 {
        findings.push(DlpFinding {
            secret_type: "pem_private_key",
            count: pem_count,
        });
    }

    // 2. Scan prefix-based API keys, cloud credentials, and Bitcoin/Nostr private keys
    for rule in PREFIX_RULES {
        let mut out = String::with_capacity(current.len());
        let bytes = current.as_bytes();
        let mut i = 0usize;
        let mut matched_count = 0usize;

        while i < bytes.len() {
            if current[i..].starts_with(rule.prefix) {
                let boundary_ok = i == 0 || !is_token_char(bytes[i - 1]);
                if boundary_ok {
                    let mut end = i + rule.prefix.len();
                    while end < bytes.len() && (rule.allowed_char)(bytes[end]) {
                        end += 1;
                    }
                    if end - i >= rule.min_total_len {
                        out.push_str(&format!("[REDACTED:{}]", rule.name.to_uppercase()));
                        matched_count += 1;
                        i = end;
                        continue;
                    }
                }
            }
            if let Some(ch) = current[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }

        if matched_count > 0 {
            findings.push(DlpFinding {
                secret_type: rule.name,
                count: matched_count,
            });
            current = out;
        }
    }

    DlpScanResult {
        clean_text: current,
        findings,
    }
}

/// Recursively scans and redacts all string leaves in a JSON payload before upstream egress.
pub fn scan_and_redact_json(value: &mut Value) -> Vec<DlpFinding> {
    let mut all_findings = Vec::new();
    match value {
        Value::String(s) => {
            let res = scan_and_redact_text(s);
            if res.had_secrets() {
                *s = res.clean_text;
                all_findings.extend(res.findings);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                all_findings.extend(scan_and_redact_json(item));
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                all_findings.extend(scan_and_redact_json(v));
            }
        }
        _ => {}
    }
    all_findings
}
