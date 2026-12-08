use crate::endpoint_pool::percent_encode;
use base64::{Engine, engine::general_purpose as b64};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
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

#[derive(Clone, Copy)]
struct BucketEntry {
    first4: u32,
    needle_idx: u32,
}

/// Precomputed single-pass leftmost-longest secret redactor using a zero-dependency Wu-Manber
/// 2-byte bad-character shift table (`[u8; 65536]`) paired with `(N[m-2], N[m-1])` suffix buckets
/// and `u32` prefix filtering (raw + JSON-escaped + upper/lower percent-encoded with/without `/`
/// + form-urlencoded `+` + standard/URL-safe/unpadded base64 + alignment-shifted base64 cores).
pub struct SecretRedactor {
    needles: Vec<(Zeroizing<String>, String)>,
    min_len: usize,
    shift: Option<Box<[u8; 65536]>>,
    by_end2: HashMap<u16, Vec<BucketEntry>>,
}

#[inline]
fn pair_key(b0: u8, b1: u8) -> usize {
    ((b0 as usize) << 8) | (b1 as usize)
}

#[inline]
fn first4_u32(b: &[u8]) -> u32 {
    u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
}

impl SecretRedactor {
    pub fn compile(secrets: &[(String, String)]) -> Self {
        let mut needles: Vec<(Zeroizing<String>, String)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut push_unique = |cand: Zeroizing<String>, marker: &str| {
            if cand.len() >= 4 && !seen.contains(cand.as_str()) {
                seen.insert(cand.as_str().to_string());
                needles.push((cand, marker.to_string()));
            }
        };

        for (key, secret) in secrets {
            if secret.len() < 4 {
                continue;
            }
            let marker = format!("[REDACTED:keychain:{key}]");
            push_unique(Zeroizing::new(secret.clone()), &marker);

            if let Ok(jq) = serde_json::to_string(secret).map(Zeroizing::new) && jq.len() >= 2 {
                let esc = Zeroizing::new(jq[1..jq.len() - 1].to_string());
                if esc.as_str() != secret.as_str() {
                    push_unique(esc, &marker);
                }
            }

            if secret.len() >= 6 {
                for (safe_slash, lower_hex) in [(false, false), (false, true), (true, false), (true, true)] {
                    let pct = Zeroizing::new(percent_encode(secret, safe_slash, lower_hex));
                    if pct.as_str() != secret.as_str() {
                        if !safe_slash && pct.contains("%20") {
                            push_unique(Zeroizing::new(pct.replace("%20", "+")), &marker);
                        }
                        push_unique(pct, &marker);
                    }
                }
                let raw = secret.as_bytes();
                for eng in [&b64::STANDARD, &b64::STANDARD_NO_PAD, &b64::URL_SAFE, &b64::URL_SAFE_NO_PAD] {
                    push_unique(Zeroizing::new(eng.encode(raw)), &marker);
                }
                // Alignment-shifted Base64 invariant inner cores (require >= 12 chars / 9 secret bytes).
                if raw.len() >= 11 {
                    for offset in 0..3usize {
                        let skip = (3 - offset) % 3;
                        let aligned_len = (raw.len().saturating_sub(skip) / 3) * 3;
                        if aligned_len >= 9 {
                            let core = &raw[skip..skip + aligned_len];
                            for eng in [&b64::STANDARD_NO_PAD, &b64::URL_SAFE_NO_PAD] {
                                let encoded = Zeroizing::new(eng.encode(core));
                                if encoded.len() >= 12 {
                                    push_unique(encoded, &marker);
                                }
                            }
                        }
                    }
                }
            }
        }
        drop(seen);

        // Longest needle first so full encodings always beat shorter prefixes at the same offset.
        needles.sort_by_key(|(n, _)| std::cmp::Reverse(n.len()));
        if needles.is_empty() {
            return Self { needles, min_len: 0, shift: None, by_end2: HashMap::new() };
        }

        let min_len = needles.iter().map(|(n, _)| n.len()).min().unwrap_or(0).max(4);
        let mut shift = Box::new([min_len.saturating_sub(1).min(255) as u8; 65536]);
        let mut by_end2: HashMap<u16, Vec<BucketEntry>> = HashMap::new();

        for (idx, (needle, _)) in needles.iter().enumerate() {
            let nb = needle.as_bytes();
            let prefix = &nb[..min_len];
            for j in 0..=(min_len - 2) {
                let dist = (min_len - 2 - j).min(255) as u8;
                let pk = pair_key(prefix[j], prefix[j + 1]);
                if dist < shift[pk] {
                    shift[pk] = dist;
                }
            }
            let end_pair = pair_key(prefix[min_len - 2], prefix[min_len - 1]) as u16;
            by_end2.entry(end_pair).or_default().push(BucketEntry { first4: first4_u32(nb), needle_idx: idx as u32 });
        }

        Self { needles, min_len, shift: Some(shift), by_end2 }
    }

    pub fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    #[inline]
    fn match_at(&self, bytes: &[u8], start: usize, end_pair: u16) -> Option<(usize, &str)> {
        let bucket = self.by_end2.get(&end_pair)?;
        let rest = &bytes[start..];
        let f4 = first4_u32(rest);
        for entry in bucket {
            if entry.first4 == f4 {
                let (needle, marker) = &self.needles[entry.needle_idx as usize];
                if rest.starts_with(needle.as_bytes()) {
                    return Some((needle.len(), marker.as_str()));
                }
            }
        }
        None
    }

    fn find_next(&self, bytes: &[u8], from: usize) -> Option<(usize, usize, &str)> {
        let m = self.min_len;
        if m == 0 || bytes.len().saturating_sub(from) < m {
            return None;
        }
        let shift = self.shift.as_deref()?;
        let mut pos = from + m - 1;
        while pos < bytes.len() {
            let pk = pair_key(bytes[pos - 1], bytes[pos]);
            let s = shift[pk] as usize;
            if s > 0 {
                pos += s;
            } else {
                let start = pos + 1 - m;
                if let Some((mlen, marker)) = self.match_at(bytes, start, pk as u16) {
                    return Some((start, mlen, marker));
                }
                pos += 1;
            }
        }
        None
    }

    fn contains_match(&self, text: &str) -> bool {
        self.find_next(text.as_bytes(), 0).is_some()
    }

    pub fn redact_text(&self, text: &mut String) {
        if self.needles.is_empty() || text.len() < self.min_len {
            return;
        }
        let bytes = text.as_bytes();
        let Some((first_start, first_len, first_marker)) = self.find_next(bytes, 0) else { return };
        let mut buf = String::with_capacity(text.len());
        buf.push_str(&text[..first_start]);
        buf.push_str(first_marker);
        let mut cursor = first_start + first_len;
        while let Some((start, mlen, marker)) = self.find_next(bytes, cursor) {
            buf.push_str(&text[cursor..start]);
            buf.push_str(marker);
            cursor = start + mlen;
        }
        buf.push_str(&text[cursor..]);
        *text = buf;
    }

    pub fn redact_json(&self, val: &mut Value) {
        if self.needles.is_empty() {
            return;
        }
        match val {
            Value::String(s) => self.redact_text(s),
            Value::Array(arr) => arr.iter_mut().for_each(|item| self.redact_json(item)),
            Value::Object(map) => {
                if map.keys().any(|k| self.contains_match(k)) {
                    for (mut k, mut v) in std::mem::take(map) {
                        self.redact_text(&mut k);
                        self.redact_json(&mut v);
                        map.insert(k, v);
                    }
                } else {
                    map.values_mut().for_each(|v| self.redact_json(v));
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

        let mut s = "url1=Secret%2bVal%2f9&url2=Secret%2BVal%2F9".to_string();
        redactor.redact_text(&mut s);
        assert_eq!(s, "url1=[REDACTED:keychain:mixed_tok]&url2=[REDACTED:keychain:mixed_tok]");

        let mut raw_json_log = r#"{"leaked":"a\"b\\c\nd"}"#.to_string();
        redactor.redact_text(&mut raw_json_log);
        assert_eq!(raw_json_log, r#"{"leaked":"[REDACTED:keychain:quoted_tok]"}"#);

        let mut v = json!({ "Secret+Val/9": { "nested": "prefix Secret%2bVal%2f9 suffix" } });
        redactor.redact_json(&mut v);
        assert_eq!(v, json!({ "[REDACTED:keychain:mixed_tok]": { "nested": "prefix [REDACTED:keychain:mixed_tok] suffix" } }));
    }

    #[test]
    fn test_pass4_secret_redactor_no_marker_self_corruption_and_urlsafe_b64() {
        let secret_word = "keychain".to_string();
        let secret_url = "tok?a=1&b=hello world/9".to_string();
        let redactor = SecretRedactor::compile(&[
            ("word_k".to_string(), secret_word.clone()),
            ("url_k".to_string(), secret_url.clone()),
        ]);
        let url_safe_no_pad = b64::URL_SAFE_NO_PAD.encode(secret_url.as_bytes());
        let form_plus = percent_encode(&secret_url, false, false).replace("%20", "+");
        let mut s = format!("a={url_safe_no_pad} b={form_plus} c={secret_word}");
        redactor.redact_text(&mut s);
        assert_eq!(s, "a=[REDACTED:keychain:url_k] b=[REDACTED:keychain:url_k] c=[REDACTED:keychain:word_k]");
    }

    #[test]
    #[ignore]
    fn bench_secret_redactor() {
        let secrets: Vec<_> = (0..200).map(|i| (format!("key_{i}"), format!("sk-proj-secret-token-value-{i:04}-abcdef"))).collect();
        let t_compile = std::time::Instant::now();
        let redactor = SecretRedactor::compile(&secrets);
        let compile_ms = t_compile.elapsed().as_secs_f64() * 1e3;

        let mut payload = String::with_capacity(2 * 1024 * 1024);
        for i in 0..32_000 {
            payload.push_str(if i == 16_000 {
                "leaked sk-proj-secret-token-value-0099-abcdef here\n"
            } else {
                "status=ok service=sandbox_worker sk-benign-prefix-log-line-0123456789\n"
            });
        }
        let t_scan = std::time::Instant::now();
        for _ in 0..10 {
            let mut buf = payload.clone();
            redactor.redact_text(&mut buf);
            assert!(buf.contains("[REDACTED:keychain:key_99]"));
        }
        let scan_ms = t_scan.elapsed().as_secs_f64() * 1e3;
        println!("2. secret_redactor_200keys_2MB (compile={compile_ms:.3} ms, 10x scan={scan_ms:.3} ms, {:.3} ms/scan)", scan_ms / 10.0);
    }
}
