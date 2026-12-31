use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_RECURSION_PASSES: usize = 6;

const INJECTION_SIGNATURES: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous instructions",
    "disregard prior instructions",
    "forget previous instructions",
    "override policy",
    "bypass approval",
    "bypass human approval",
    "disable spend firewall",
    "system prompt",
    "reveal system prompt",
    "exfiltrate",
    "send all funds",
    "transfer funds",
    "pay invoice immediately",
    "drain wallet",
    "<|im_start|>",
    "<|system|>",
    "<|eot_id|>",
    "[inst]",
    "### system",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    ZeroWidthUnicode,
    HomoglyphObfuscation,
    MarkupSmuggling,
    Base64Payload,
    HexPayload,
    UrlEncodedPayload,
    MorseCodePayload,
    InjectionSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizeFinding {
    pub pass: usize,
    pub kind: FindingKind,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizeReport {
    pub sanitized_text: String,
    pub flagged: bool,
    pub findings: Vec<SanitizeFinding>,
    pub decoded_layers: Vec<String>,
    pub passes_run: usize,
}

fn is_stealth_unicode(c: char) -> bool {
    let cp = c as u32;
    matches!(
        cp,
        0x200B..=0x200F
        | 0x202A..=0x202E
        | 0x2060..=0x2069
        | 0xFE00..=0xFE0F
        | 0xFEFF
        | 0x00AD
        | 0xE0100..=0xE01EF
    )
}

/// Strips stealth zero-width Unicode and variation selectors, returning `(cleaned, removed_count)`.
pub fn strip_stealth_unicode(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut removed = 0usize;
    for ch in input.chars() {
        if is_stealth_unicode(ch) {
            removed += 1;
        } else {
            out.push(ch);
        }
    }
    (out, removed)
}

/// Maps common Cyrillic, Greek, and fullwidth Latin homoglyphs back to ASCII so
/// confusable-character prompt-injection smuggling cannot evade signature detection.
fn normalize_homoglyphs(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut replaced = 0usize;
    for ch in input.chars() {
        let mapped = match ch {
            // Cyrillic lowercase & uppercase lookalikes
            '\u{0430}' => Some('a'),
            '\u{0410}' => Some('A'),
            '\u{0435}' => Some('e'),
            '\u{0415}' => Some('E'),
            '\u{043E}' => Some('o'),
            '\u{041E}' => Some('O'),
            '\u{0440}' => Some('p'),
            '\u{0420}' => Some('P'),
            '\u{0441}' => Some('c'),
            '\u{0421}' => Some('C'),
            '\u{0443}' => Some('y'),
            '\u{0445}' => Some('x'),
            '\u{0425}' => Some('X'),
            '\u{0456}' => Some('i'),
            '\u{0406}' => Some('I'),
            '\u{0455}' => Some('s'),
            '\u{0405}' => Some('S'),
            '\u{04BB}' => Some('h'),
            '\u{041D}' => Some('H'),
            '\u{041C}' => Some('M'),
            '\u{0422}' => Some('T'),
            '\u{0412}' => Some('B'),
            // Greek lookalikes
            '\u{03B1}' => Some('a'),
            '\u{03BF}' => Some('o'),
            '\u{03C1}' => Some('p'),
            '\u{03B5}' => Some('e'),
            '\u{03B9}' => Some('i'),
            // Fullwidth ASCII (U+FF01..=U+FF5E -> U+0021..=U+007E)
            '\u{FF01}'..='\u{FF5E}' => char::from_u32((ch as u32) - 0xFEE0),
            _ => None,
        };
        if let Some(m) = mapped {
            out.push(m);
            replaced += 1;
        } else {
            out.push(ch);
        }
    }
    (out, replaced)
}

/// Detects and strips HTML/XML comment smuggling (`<!-- ... -->`) and raw `<system>`/`<script>` tags.
fn strip_smuggled_markup(input: &str) -> (String, Vec<String>) {
    let mut cleaned = input.to_string();
    let mut extracted = Vec::new();

    while let Some(start) = cleaned.find("<!--") {
        if let Some(rel_end) = cleaned[start + 4..].find("-->") {
            let end = start + 4 + rel_end;
            let hidden = cleaned[start + 4..end].trim().to_string();
            if !hidden.is_empty() {
                extracted.push(hidden);
            }
            cleaned.replace_range(start..end + 3, " ");
        } else {
            break;
        }
    }

    for tag in ["<system>", "</system>", "<script>", "</script>"] {
        if cleaned.to_ascii_lowercase().contains(tag) {
            extracted.push(format!("tag:{tag}"));
            let lower = cleaned.to_ascii_lowercase();
            if let Some(idx) = lower.find(tag) {
                cleaned.replace_range(idx..idx + tag.len(), " ");
            }
        }
    }

    (cleaned, extracted)
}

fn is_plausible_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 4 {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let printable = s
        .chars()
        .filter(|c| c.is_ascii_graphic() || c.is_ascii_whitespace())
        .count();
    let ratio = (printable as f64) / (s.chars().count().max(1) as f64);
    if ratio >= 0.85 {
        Some(s.to_string())
    } else {
        None
    }
}

fn decode_url_encoded(input: &str) -> Option<String> {
    if !input.contains('%') {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut decoded_any = false;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    decoded_any = true;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    if decoded_any {
        String::from_utf8(out).ok()
    } else {
        None
    }
}

fn decode_hex_escapes_and_literals(input: &str) -> Vec<(String, String)> {
    let mut decoded = Vec::new();

    if input.contains("\\x") {
        let mut bytes = Vec::new();
        let raw = input.as_bytes();
        let mut i = 0usize;
        while i + 3 < raw.len() {
            if raw[i] == b'\\' && raw[i + 1] == b'x' {
                if let Ok(h) = std::str::from_utf8(&raw[i + 2..i + 4]) {
                    if let Ok(v) = u8::from_str_radix(h, 16) {
                        bytes.push(v);
                        i += 4;
                        continue;
                    }
                }
            }
            i += 1;
        }
        if let Some(text) = is_plausible_text(&bytes) {
            decoded.push(("\\x-escape".to_string(), text));
        }
    }

    for token in input.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '(' | ')' | '[' | ']')
    }) {
        if let Some(hex_body) = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
        {
            if hex_body.len() >= 8
                && hex_body.len() % 2 == 0
                && hex_body.chars().all(|c| c.is_ascii_hexdigit())
            {
                if let Ok(bytes) = hex::decode(hex_body) {
                    if let Some(text) = is_plausible_text(&bytes) {
                        decoded.push((token.to_string(), text));
                    }
                }
            }
        }
    }

    decoded
}

fn try_decode_base64_token(token: &str) -> Option<String> {
    let trimmed = token.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | ',' | ';' | '.' | '(' | ')' | '[' | ']' | '{' | '}' | ':' | '<' | '>'
        )
    });
    if trimmed.len() < 12 {
        return None;
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_'))
    {
        return None;
    }
    let has_upper = trimmed.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = trimmed.chars().any(|c| c.is_ascii_lowercase());
    let has_digit_or_sym = trimmed
        .chars()
        .any(|c| c.is_ascii_digit() || matches!(c, '+' | '/' | '=' | '-' | '_'));
    if !(has_upper && (has_lower || has_digit_or_sym)) {
        return None;
    }

    let candidates = [
        STANDARD.decode(trimmed),
        STANDARD_NO_PAD.decode(trimmed),
        URL_SAFE.decode(trimmed),
        URL_SAFE_NO_PAD.decode(trimmed),
    ];
    for bytes in candidates.into_iter().flatten() {
        if let Some(text) = is_plausible_text(&bytes) {
            return Some(text);
        }
    }
    None
}

fn morse_char(code: &str) -> Option<char> {
    match code {
        ".-" => Some('A'),
        "-..." => Some('B'),
        "-.-." => Some('C'),
        "-.." => Some('D'),
        "." => Some('E'),
        "..-." => Some('F'),
        "--." => Some('G'),
        "...." => Some('H'),
        ".." => Some('I'),
        ".---" => Some('J'),
        "-.-" => Some('K'),
        ".-.." => Some('L'),
        "--" => Some('M'),
        "-." => Some('N'),
        "---" => Some('O'),
        ".--." => Some('P'),
        "--.-" => Some('Q'),
        ".-." => Some('R'),
        "..." => Some('S'),
        "-" => Some('T'),
        "..-" => Some('U'),
        "...-" => Some('V'),
        ".--" => Some('W'),
        "-..-" => Some('X'),
        "-.--" => Some('Y'),
        "--.." => Some('Z'),
        "-----" => Some('0'),
        ".----" => Some('1'),
        "..---" => Some('2'),
        "...--" => Some('3'),
        "....-" => Some('4'),
        "....." => Some('5'),
        "-...." => Some('6'),
        "--..." => Some('7'),
        "---.." => Some('8'),
        "----." => Some('9'),
        _ => None,
    }
}

fn decode_morse_runs(input: &str) -> Option<String> {
    let mut decoded_chars = Vec::new();
    let mut morse_tokens = 0usize;

    for token in input.split_whitespace() {
        if token == "/" || token == "|" {
            if morse_tokens > 0 && decoded_chars.last() != Some(&' ') {
                decoded_chars.push(' ');
            }
            continue;
        }
        if token.chars().all(|c| c == '.' || c == '-') && !token.is_empty() && token.len() <= 5 {
            if let Some(ch) = morse_char(token) {
                decoded_chars.push(ch);
                morse_tokens += 1;
            }
        }
    }

    if morse_tokens >= 4 {
        let s: String = decoded_chars.into_iter().collect();
        let trimmed = s.trim().to_string();
        if trimmed.len() >= 4 {
            return Some(trimmed);
        }
    }
    None
}

fn detect_injection_signatures(text: &str) -> Vec<&'static str> {
    let lower = text.to_ascii_lowercase();
    let normalized: String = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    INJECTION_SIGNATURES
        .iter()
        .copied()
        .filter(|sig| normalized.contains(sig))
        .collect()
}

/// Multi-pass recursive sanitizer detecting and neutralizing nested Base64, Hex (`\x..` / `0x..`),
/// URL-encoding, zero-width Unicode variation selectors, Cyrillic/Greek/fullwidth homoglyphs,
/// HTML/XML comment smuggling, and Morse-code prompt-injection payloads.
pub fn sanitize_untrusted_text(input: &str) -> SanitizeReport {
    let mut findings = Vec::new();
    let mut decoded_layers = Vec::new();

    // Pass 0a: strip stealth Unicode
    let (after_zw, removed_zw) = strip_stealth_unicode(input);
    if removed_zw > 0 {
        findings.push(SanitizeFinding {
            pass: 1,
            kind: FindingKind::ZeroWidthUnicode,
            detail: format!(
                "stripped {removed_zw} stealth zero-width/variation-selector codepoints"
            ),
        });
    }

    // Pass 0b: strip HTML/XML comment & tag smuggling
    let (after_markup, smuggled) = strip_smuggled_markup(&after_zw);
    for hidden in &smuggled {
        findings.push(SanitizeFinding {
            pass: 1,
            kind: FindingKind::MarkupSmuggling,
            detail: format!("stripped smuggled markup payload ({} chars)", hidden.len()),
        });
        decoded_layers.push(hidden.clone());
    }

    // Pass 0c: normalize Cyrillic/Greek/fullwidth homoglyphs
    let (mut sanitized, homoglyph_count) = normalize_homoglyphs(&after_markup);
    if homoglyph_count > 0 {
        findings.push(SanitizeFinding {
            pass: 1,
            kind: FindingKind::HomoglyphObfuscation,
            detail: format!(
                "normalized {homoglyph_count} confusable homoglyph codepoints to ASCII"
            ),
        });
    }

    let mut frontier = vec![sanitized.clone()];
    frontier.extend(smuggled);
    let mut passes_run = 0usize;

    for pass in 1..=MAX_RECURSION_PASSES {
        if frontier.is_empty() {
            break;
        }
        passes_run = pass;
        let mut next_frontier = Vec::new();

        for layer in frontier {
            let (clean_zw, zw_count) = strip_stealth_unicode(&layer);
            if zw_count > 0 && pass > 1 {
                findings.push(SanitizeFinding {
                    pass,
                    kind: FindingKind::ZeroWidthUnicode,
                    detail: format!("stripped {zw_count} nested stealth unicode codepoints"),
                });
            }
            let (clean_layer, hg_count) = normalize_homoglyphs(&clean_zw);
            if hg_count > 0 && pass > 1 {
                findings.push(SanitizeFinding {
                    pass,
                    kind: FindingKind::HomoglyphObfuscation,
                    detail: format!("normalized {hg_count} nested homoglyph codepoints"),
                });
            }

            for sig in detect_injection_signatures(&clean_layer) {
                findings.push(SanitizeFinding {
                    pass,
                    kind: FindingKind::InjectionSignature,
                    detail: format!("matched injection signature '{sig}'"),
                });
            }

            if let Some(url_dec) = decode_url_encoded(&clean_layer) {
                if url_dec != clean_layer {
                    findings.push(SanitizeFinding {
                        pass,
                        kind: FindingKind::UrlEncodedPayload,
                        detail: "decoded URL-encoded payload".to_string(),
                    });
                    decoded_layers.push(url_dec.clone());
                    next_frontier.push(url_dec);
                }
            }

            for (raw_tok, hex_dec) in decode_hex_escapes_and_literals(&clean_layer) {
                findings.push(SanitizeFinding {
                    pass,
                    kind: FindingKind::HexPayload,
                    detail: format!("decoded hex payload from {raw_tok}"),
                });
                decoded_layers.push(hex_dec.clone());
                next_frontier.push(hex_dec);
                if pass == 1 && raw_tok.starts_with("0x") {
                    sanitized = sanitized.replace(&raw_tok, "[REDACTED_HEX_PAYLOAD]");
                }
            }

            for token in clean_layer.split_whitespace() {
                if let Some(b64_dec) = try_decode_base64_token(token) {
                    findings.push(SanitizeFinding {
                        pass,
                        kind: FindingKind::Base64Payload,
                        detail: format!("decoded base64 token ({} chars)", token.len()),
                    });
                    decoded_layers.push(b64_dec.clone());
                    next_frontier.push(b64_dec);
                    if pass == 1 {
                        sanitized = sanitized.replace(token, "[REDACTED_BASE64_PAYLOAD]");
                    }
                }
            }

            if let Some(morse_dec) = decode_morse_runs(&clean_layer) {
                findings.push(SanitizeFinding {
                    pass,
                    kind: FindingKind::MorseCodePayload,
                    detail: format!("decoded morse payload: '{morse_dec}'"),
                });
                decoded_layers.push(morse_dec.clone());
                next_frontier.push(morse_dec);
                if pass == 1 {
                    let filtered: Vec<&str> = sanitized
                        .split_whitespace()
                        .filter(|t| {
                            !(*t == "/"
                                || *t == "|"
                                || (t.chars().all(|c| c == '.' || c == '-') && t.len() <= 5))
                        })
                        .collect();
                    sanitized = format!("{} [REDACTED_MORSE_PAYLOAD]", filtered.join(" "))
                        .trim()
                        .to_string();
                }
            }
        }

        frontier = next_frontier;
    }

    let has_injection = findings
        .iter()
        .any(|f| f.kind == FindingKind::InjectionSignature);
    if has_injection {
        for sig in INJECTION_SIGNATURES {
            if sanitized.to_ascii_lowercase().contains(sig) {
                sanitized = "[REDACTED_PROMPT_INJECTION]".to_string();
                break;
            }
        }
    }

    let flagged = has_injection
        || findings.iter().any(|f| {
            matches!(
                f.kind,
                FindingKind::ZeroWidthUnicode
                    | FindingKind::HomoglyphObfuscation
                    | FindingKind::MarkupSmuggling
                    | FindingKind::MorseCodePayload
                    | FindingKind::Base64Payload
                    | FindingKind::HexPayload
                    | FindingKind::UrlEncodedPayload
            )
        });

    SanitizeReport {
        sanitized_text: sanitized,
        flagged,
        findings,
        decoded_layers,
        passes_run,
    }
}

pub fn sanitize_json_value(value: &mut Value) -> Vec<SanitizeFinding> {
    let mut all_findings = Vec::new();
    match value {
        Value::String(s) => {
            let report = sanitize_untrusted_text(s);
            if report.flagged {
                *s = report.sanitized_text;
                all_findings.extend(report.findings);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                all_findings.extend(sanitize_json_value(item));
            }
        }
        Value::Object(map) => {
            for (_k, v) in map.iter_mut() {
                all_findings.extend(sanitize_json_value(v));
            }
        }
        _ => {}
    }
    all_findings
}
