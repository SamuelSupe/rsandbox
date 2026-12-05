use crate::endpoint_pool::percent_encode;
use serde_json::Value;
use zeroize::Zeroizing;

#[derive(Default)]
pub(crate) struct ZeroizedSecrets(pub(crate) Vec<(String, String)>);

impl Drop for ZeroizedSecrets {
    fn drop(&mut self) {
        for (_, secret) in &mut self.0 {
            zeroize::Zeroize::zeroize(secret);
        }
    }
}

/// Precomputed single-pass leftmost-longest secret redactor (raw + JSON-escaped + upper/lower
/// percent-encoded + form-urlencoded `+` + standard/URL-safe/unpadded base64).
///
/// Scanning in a single pass with a first-byte dispatch table gives:
/// - Zero allocations on non-matching strings/JSON keys,
/// - Immunity against marker self-corruption (emitted `[REDACTED:keychain:<key>]` markers are
///   never re-scanned by subsequent needles), and
/// - `Zeroizing` drop cleanup for every secret variant.
pub(crate) struct SecretRedactor {
    needles: Vec<(Zeroizing<String>, String)>,
    by_first_byte: Option<Box<[Vec<usize>; 256]>>,
}

impl SecretRedactor {
    pub(crate) fn compile(secrets: &[(String, String)]) -> Self {
        use base64::Engine;
        let mut needles: Vec<(Zeroizing<String>, String)> = Vec::new();
        let push_unique =
            |list: &mut Vec<(Zeroizing<String>, String)>, cand: String, marker: &str| {
                if !cand.is_empty() && !list.iter().any(|(existing, _)| existing.as_str() == cand) {
                    list.push((Zeroizing::new(cand), marker.to_string()));
                }
            };

        for (key, secret) in secrets {
            if secret.len() < 4 {
                continue;
            }
            let marker = format!("[REDACTED:keychain:{key}]");
            push_unique(&mut needles, secret.clone(), &marker);

            // JSON-string-escaped representation (e.g. quotes, backslashes, newlines, control chars).
            if let Ok(json_quoted) = serde_json::to_string(secret)
                && json_quoted.len() >= 2
            {
                let json_escaped = json_quoted[1..json_quoted.len() - 1].to_string();
                if json_escaped != *secret {
                    push_unique(&mut needles, json_escaped, &marker);
                }
            }

            if secret.len() >= 6 {
                let pct_upper = percent_encode(secret, false, false);
                if pct_upper != *secret {
                    if pct_upper.contains("%20") {
                        push_unique(&mut needles, pct_upper.replace("%20", "+"), &marker);
                    }
                    push_unique(&mut needles, pct_upper, &marker);
                }
                // Lowercase hex digits ONLY (preserving mixed-case letters inside the secret itself).
                let pct_lower_hex = percent_encode(secret, false, true);
                if pct_lower_hex != *secret {
                    if pct_lower_hex.contains("%20") {
                        push_unique(&mut needles, pct_lower_hex.replace("%20", "+"), &marker);
                    }
                    push_unique(&mut needles, pct_lower_hex, &marker);
                }
                let raw_bytes = secret.as_bytes();
                push_unique(
                    &mut needles,
                    base64::engine::general_purpose::STANDARD.encode(raw_bytes),
                    &marker,
                );
                push_unique(
                    &mut needles,
                    base64::engine::general_purpose::STANDARD_NO_PAD.encode(raw_bytes),
                    &marker,
                );
                push_unique(
                    &mut needles,
                    base64::engine::general_purpose::URL_SAFE.encode(raw_bytes),
                    &marker,
                );
                push_unique(
                    &mut needles,
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw_bytes),
                    &marker,
                );
            }
        }
        // Longest needle first so full encodings always beat shorter prefixes at the same offset.
        needles.sort_by_key(|(n, _)| std::cmp::Reverse(n.len()));

        let by_first_byte = if needles.is_empty() {
            None
        } else {
            let mut table: Box<[Vec<usize>; 256]> = Box::new(std::array::from_fn(|_| Vec::new()));
            for (idx, (needle, _)) in needles.iter().enumerate() {
                if let Some(&b0) = needle.as_bytes().first() {
                    table[b0 as usize].push(idx);
                }
            }
            Some(table)
        };

        Self {
            needles,
            by_first_byte,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    fn find_match_at(&self, bytes: &[u8], i: usize) -> Option<(usize, &str)> {
        let table = self.by_first_byte.as_deref()?;
        let bucket = &table[bytes[i] as usize];
        if bucket.is_empty() {
            return None;
        }
        let rest = &bytes[i..];
        for &idx in bucket {
            let (needle, marker) = &self.needles[idx];
            if rest.starts_with(needle.as_bytes()) {
                return Some((needle.len(), marker.as_str()));
            }
        }
        None
    }

    fn contains_match(&self, text: &str) -> bool {
        if self.needles.is_empty() {
            return false;
        }
        let bytes = text.as_bytes();
        for i in 0..bytes.len() {
            if self.find_match_at(bytes, i).is_some() {
                return true;
            }
        }
        false
    }

    pub(crate) fn redact_text(&self, text: &mut String) {
        if self.needles.is_empty() || text.is_empty() {
            return;
        }
        let bytes = text.as_bytes();
        let mut out: Option<String> = None;
        let mut last_emit = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            if let Some((mlen, marker)) = self.find_match_at(bytes, i) {
                let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
                buf.push_str(&text[last_emit..i]);
                buf.push_str(marker);
                i += mlen;
                last_emit = i;
            } else {
                i += 1;
            }
        }
        if let Some(mut buf) = out {
            buf.push_str(&text[last_emit..]);
            *text = buf;
        }
    }

    pub(crate) fn redact_json(&self, val: &mut Value) {
        if self.needles.is_empty() {
            return;
        }
        match val {
            Value::String(s) => self.redact_text(s),
            Value::Array(arr) => {
                for item in arr {
                    self.redact_json(item);
                }
            }
            Value::Object(map) => {
                let key_needs_redaction = map.keys().any(|k| self.contains_match(k));
                if key_needs_redaction {
                    let old = std::mem::take(map);
                    for (mut k, mut v) in old {
                        self.redact_text(&mut k);
                        self.redact_json(&mut v);
                        map.insert(k, v);
                    }
                } else {
                    for v in map.values_mut() {
                        self.redact_json(v);
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_pass3_secret_redactor_mixed_case_percent_and_json_escape() {
        let redactor = SecretRedactor::compile(&[
            ("mixed_tok".to_string(), "Secret+Val/9".to_string()),
            ("quoted_tok".to_string(), "a\"b\\c\nd".to_string()),
        ]);
        assert!(!redactor.is_empty());

        // Mixed-case secret with lowercase hex percent-encoding (`Secret%2bVal%2f9`) AND uppercase (`Secret%2BVal%2F9`)
        let mut s = "url1=Secret%2bVal%2f9&url2=Secret%2BVal%2F9".to_string();
        redactor.redact_text(&mut s);
        assert_eq!(
            s,
            "url1=[REDACTED:keychain:mixed_tok]&url2=[REDACTED:keychain:mixed_tok]"
        );

        // JSON-escaped form embedded inside text (e.g. stdout JSON log line)
        let mut raw_json_log = r#"{"leaked":"a\"b\\c\nd"}"#.to_string();
        redactor.redact_text(&mut raw_json_log);
        assert_eq!(raw_json_log, r#"{"leaked":"[REDACTED:keychain:quoted_tok]"}"#);

        // Structured JSON keys & values both redacted
        let mut v = json!({
            "Secret+Val/9": {
                "nested": "prefix Secret%2bVal%2f9 suffix"
            }
        });
        redactor.redact_json(&mut v);
        assert_eq!(
            v,
            json!({
                "[REDACTED:keychain:mixed_tok]": {
                    "nested": "prefix [REDACTED:keychain:mixed_tok] suffix"
                }
            })
        );
    }

    #[test]
    fn test_pass4_secret_redactor_no_marker_self_corruption_and_urlsafe_b64() {
        use base64::Engine;
        let secret_word = "keychain".to_string();
        let secret_url = "tok?a=1&b=hello world/9".to_string();
        let redactor = SecretRedactor::compile(&[
            ("word_k".to_string(), secret_word.clone()),
            ("url_k".to_string(), secret_url.clone()),
        ]);

        // Single-pass scan must NEVER corrupt `[REDACTED:keychain:url_k]` even when another
        // secret literally equals `"keychain"`!
        let url_safe_no_pad =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_url.as_bytes());
        let form_plus = percent_encode(&secret_url, false, false).replace("%20", "+");
        let mut s = format!("a={url_safe_no_pad} b={form_plus} c={secret_word}");
        redactor.redact_text(&mut s);
        assert_eq!(
            s,
            "a=[REDACTED:keychain:url_k] b=[REDACTED:keychain:url_k] c=[REDACTED:keychain:word_k]"
        );
    }
}
