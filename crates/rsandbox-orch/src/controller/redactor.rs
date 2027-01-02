use crate::endpoint_pool::percent_encode;
use base64::{Engine, engine::general_purpose as b64};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use zeroize::Zeroizing;

const DIRECT_SCAN_MAX_NEEDLES: usize = 4;
const REDACTOR_CACHE_MAX_ENTRIES: usize = 128;
const REDACTOR_CACHE_IDLE_TTL: std::time::Duration = std::time::Duration::from_secs(120);

const B64_CLASS_OTHER: u8 = 0;
const B64_CLASS_DATA: u8 = 1;
const B64_CLASS_NL: u8 = 2;

const B64_CHAR_CLASS: [u8; 256] = {
    let mut lut = [B64_CLASS_OTHER; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'=') {
            lut[i] = B64_CLASS_DATA;
        } else if b == b'\n' || b == b'\r' {
            lut[i] = B64_CLASS_NL;
        }
        i += 1;
    }
    lut
};

#[inline]
fn needle_fingerprint(bytes: &[u8]) -> [u8; 16] {
    let digest = Sha256::digest(bytes);
    let mut fp = [0u8; 16];
    fp.copy_from_slice(&digest[..16]);
    fp
}

pub(crate) fn secrets_fingerprint(secrets: &[(String, String)]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"rsbx-redactor-v2:");
    h.update((secrets.len() as u64).to_le_bytes());
    for (k, v) in secrets {
        h.update((k.len() as u64).to_le_bytes());
        h.update(k.as_bytes());
        h.update((v.len() as u64).to_le_bytes());
        h.update(v.as_bytes());
    }
    h.finalize().into()
}

type RedactorCacheKey = (String, [u8; 32]);
type RedactorCacheEntry = (Instant, Arc<SecretRedactor>);

/// Bounded in-memory cache of compiled `Arc<SecretRedactor>` instances keyed by
/// `(sandbox_id, sha256_fingerprint_of_secrets)` — avoids re-running `compile` on repeated MCP calls
/// without retaining any plaintext secret material in cache keys.
#[derive(Default)]
pub(crate) struct RedactorCache {
    entries: Mutex<HashMap<RedactorCacheKey, RedactorCacheEntry>>,
}

impl RedactorCache {
    pub(crate) fn get_or_compile(&self, sandbox_id: &str, secrets: &[(String, String)]) -> Arc<SecretRedactor> {
        self.get_or_compile_with_ttl(sandbox_id, secrets, REDACTOR_CACHE_IDLE_TTL)
    }

    pub(crate) fn get_or_compile_with_ttl(
        &self,
        sandbox_id: &str,
        secrets: &[(String, String)],
        ttl: std::time::Duration,
    ) -> Arc<SecretRedactor> {
        if secrets.is_empty() {
            static EMPTY: std::sync::OnceLock<Arc<SecretRedactor>> = std::sync::OnceLock::new();
            return Arc::clone(EMPTY.get_or_init(|| Arc::new(SecretRedactor::compile(&[]))));
        }
        let fp = secrets_fingerprint(secrets);
        let key = (sandbox_id.to_string(), fp);
        let now = Instant::now();
        {
            let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|_, (ts, _)| now.saturating_duration_since(*ts) < ttl);
            if let Some((last_used, cached)) = guard.get_mut(&key) {
                *last_used = now;
                return Arc::clone(cached);
            }
        }
        let compiled = Arc::new(SecretRedactor::compile(secrets));
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, (ts, _)| now.saturating_duration_since(*ts) < ttl);
        if guard.len() >= REDACTOR_CACHE_MAX_ENTRIES
            && let Some(oldest_k) = guard.iter().min_by_key(|(_, (ts, _))| *ts).map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_k);
        }
        guard.insert(key, (now, Arc::clone(&compiled)));
        compiled
    }

    /// Immediately drops all cached redactors for `sandbox_id`, triggering `Zeroizing` drop
    /// of plaintext secret needles when keychain entries change or the sandbox is stopped/deleted.
    pub(crate) fn invalidate_sandbox(&self, sandbox_id: &str) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|(sbx, _), _| sbx != sandbox_id);
    }

    pub(crate) fn prune_expired(&self) {
        self.prune_expired_with_ttl(REDACTOR_CACHE_IDLE_TTL);
    }

    pub(crate) fn prune_expired_with_ttl(&self, ttl: std::time::Duration) {
        let now = Instant::now();
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, (ts, _)| now.saturating_duration_since(*ts) < ttl);
    }
}

#[derive(Default)]
pub(crate) struct ZeroizedSecrets(pub(crate) Vec<(String, String)>);

impl Drop for ZeroizedSecrets {
    fn drop(&mut self) {
        for (_, secret) in &mut self.0 {
            zeroize::Zeroize::zeroize(secret);
        }
    }
}

struct CompiledNeedle {
    needle: Zeroizing<String>,
    marker: String,
    is_b64: bool,
}

#[derive(Clone, Copy)]
struct BucketEntry {
    first4: u32,
    needle_idx: u32,
}

/// Precomputed leftmost-longest secret redactor using a zero-dependency Wu-Manber 2-byte
/// bad-character shift table (`[u8; 65536]`) paired with `(N[m-2], N[m-1])` suffix buckets and
/// `u32` prefix filtering (raw, JSON-escaped, upper/lower percent-encoded with/without `/`,
/// form-urlencoded `+`, standard/URL-safe/unpadded base64, and alignment-shifted base64 cores),
/// plus newline-folded Base64 matching to redact wrapped Base64 at any column width without
/// short-chunk false positives or cross-line leakage.
pub struct SecretRedactor {
    needles: Vec<CompiledNeedle>,
    min_len: usize,
    min_b64_len: usize,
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
        let mut needles: Vec<CompiledNeedle> = Vec::new();
        let mut seen: HashMap<[u8; 16], usize> = HashMap::new();
        let mut push_unique = |cand: Zeroizing<String>, marker: &str, is_b64: bool| {
            if cand.len() < 4 {
                return;
            }
            let fp = needle_fingerprint(cand.as_bytes());
            if let Some(&idx) = seen.get(&fp) {
                if is_b64 {
                    needles[idx].is_b64 = true;
                }
            } else {
                let idx = needles.len();
                seen.insert(fp, idx);
                needles.push(CompiledNeedle { needle: cand, marker: marker.to_string(), is_b64 });
            }
        };

        for (key, secret) in secrets {
            if secret.len() < 4 {
                continue;
            }
            let marker = format!("[REDACTED:keychain:{key}]");
            push_unique(Zeroizing::new(secret.clone()), &marker, false);

            if let Ok(jq) = serde_json::to_string(secret).map(Zeroizing::new) && jq.len() >= 2 {
                let esc = Zeroizing::new(jq[1..jq.len() - 1].to_string());
                if esc.as_str() != secret.as_str() {
                    push_unique(esc, &marker, false);
                }
            }

            if secret.len() >= 6 {
                for (safe_slash, lower_hex) in [(false, false), (false, true), (true, false), (true, true)] {
                    let pct = Zeroizing::new(percent_encode(secret, safe_slash, lower_hex));
                    if pct.as_str() != secret.as_str() {
                        if !safe_slash && pct.contains("%20") {
                            push_unique(Zeroizing::new(pct.replace("%20", "+")), &marker, false);
                        }
                        push_unique(pct, &marker, false);
                    }
                }
                let raw = secret.as_bytes();
                for eng in [&b64::STANDARD, &b64::STANDARD_NO_PAD, &b64::URL_SAFE, &b64::URL_SAFE_NO_PAD] {
                    push_unique(Zeroizing::new(eng.encode(raw)), &marker, true);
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
                                    push_unique(encoded, &marker, true);
                                }
                            }
                        }
                    }
                }
            }
        }
        drop(seen);

        // Longest needle first so full encodings always beat shorter prefixes at the same offset.
        needles.sort_by_key(|n| std::cmp::Reverse(n.needle.len()));
        if needles.is_empty() {
            return Self { needles, min_len: 0, min_b64_len: 0, shift: None, by_end2: HashMap::new() };
        }

        let min_len = needles.iter().map(|n| n.needle.len()).min().unwrap_or(0).max(4);
        let min_b64_len = needles.iter().filter(|n| n.is_b64).map(|n| n.needle.len()).min().unwrap_or(0);
        if needles.len() <= DIRECT_SCAN_MAX_NEEDLES {
            return Self { needles, min_len, min_b64_len, shift: None, by_end2: HashMap::new() };
        }

        let mut shift = Box::new([min_len.saturating_sub(1).min(255) as u8; 65536]);
        let mut by_end2: HashMap<u16, Vec<BucketEntry>> = HashMap::new();

        for (idx, cn) in needles.iter().enumerate() {
            let nb = cn.needle.as_bytes();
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

        Self { needles, min_len, min_b64_len, shift: Some(shift), by_end2 }
    }

    pub fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    #[inline]
    fn match_at(&self, bytes: &[u8], start: usize, end_pair: u16, b64_only: bool) -> Option<(usize, &str)> {
        let bucket = self.by_end2.get(&end_pair)?;
        let rest = &bytes[start..];
        let f4 = first4_u32(rest);
        for entry in bucket {
            if entry.first4 == f4 {
                let cn = &self.needles[entry.needle_idx as usize];
                if (!b64_only || cn.is_b64) && rest.starts_with(cn.needle.as_bytes()) {
                    return Some((cn.needle.len(), cn.marker.as_str()));
                }
            }
        }
        None
    }

    fn find_next_linear(&self, bytes: &[u8], from: usize, b64_only: bool) -> Option<(usize, usize, &str)> {
        let hay = &bytes[from..];
        let mut best: Option<(usize, usize, &str)> = None;
        for cn in &self.needles {
            if b64_only && !cn.is_b64 {
                continue;
            }
            let nb = cn.needle.as_bytes();
            if hay.len() < nb.len() {
                continue;
            }
            let max_start = match best {
                Some((0, _, _)) => break,
                Some((best_rel, _, _)) => (best_rel - 1).min(hay.len() - nb.len()),
                None => hay.len() - nb.len(),
            };
            let first = nb[0];
            let mut idx = 0usize;
            while idx <= max_start {
                if hay[idx] == first && hay[idx..].starts_with(nb) {
                    best = Some((idx, nb.len(), cn.marker.as_str()));
                    break;
                }
                idx += 1;
            }
        }
        best.map(|(rel, len, marker)| (from + rel, len, marker))
    }

    fn find_next(&self, bytes: &[u8], from: usize, b64_only: bool) -> Option<(usize, usize, &str)> {
        let required = if b64_only { self.min_b64_len } else { self.min_len };
        let m = self.min_len;
        if required == 0 || m == 0 || bytes.len().saturating_sub(from) < required {
            return None;
        }
        let Some(shift) = self.shift.as_deref() else {
            return self.find_next_linear(bytes, from, b64_only);
        };
        let mut pos = from + m - 1;
        while pos < bytes.len() {
            let pk = pair_key(bytes[pos - 1], bytes[pos]);
            let s = shift[pk] as usize;
            if s > 0 {
                pos += s;
            } else {
                let start = pos + 1 - m;
                if let Some((mlen, marker)) = self.match_at(bytes, start, pk as u16, b64_only) {
                    return Some((start, mlen, marker));
                }
                pos += 1;
            }
        }
        None
    }

    /// Scans `bytes` for maximal runs of Base64 alphabet characters interleaved with `\r`/`\n`,
    /// folds each multi-line run into a contiguous Base64 buffer with a byte-offset map, and
    /// returns cross-line match spans `(orig_start, orig_end, marker)` for `is_b64` needles.
    fn scan_wrapped_b64<'a>(&'a self, bytes: &[u8], first_only: bool) -> Vec<(usize, usize, &'a str)> {
        let mut spans = Vec::new();
        if self.min_b64_len == 0 || bytes.len() <= self.min_b64_len {
            return spans;
        }
        let mut folded: Vec<u8> = Vec::new();
        let mut orig_idx: Vec<usize> = Vec::new();
        let mut i = 0usize;
        let n = bytes.len();
        while i < n {
            while i < n && B64_CHAR_CLASS[bytes[i] as usize] != B64_CLASS_DATA {
                i += 1;
            }
            if i >= n {
                break;
            }
            let seg_start = i;
            let mut b64_count = 0usize;
            let mut saw_nl = false;
            let mut has_nl_between = false;
            while i < n {
                match B64_CHAR_CLASS[bytes[i] as usize] {
                    B64_CLASS_DATA => {
                        b64_count += 1;
                        if saw_nl {
                            has_nl_between = true;
                        }
                        i += 1;
                    }
                    B64_CLASS_NL => {
                        saw_nl = true;
                        i += 1;
                    }
                    _ => break,
                }
            }
            if !has_nl_between || b64_count < self.min_b64_len {
                continue;
            }
            let seg_end = i;
            folded.clear();
            orig_idx.clear();
            folded.reserve(b64_count);
            orig_idx.reserve(b64_count);
            for (offset, &b) in bytes[seg_start..seg_end].iter().enumerate() {
                if B64_CHAR_CLASS[b as usize] == B64_CLASS_DATA {
                    folded.push(b);
                    orig_idx.push(seg_start + offset);
                }
            }
            let mut f_cursor = 0usize;
            while let Some((s, mlen, marker)) = self.find_next(&folded, f_cursor, true) {
                let orig_start = orig_idx[s];
                let orig_end = orig_idx[s + mlen - 1] + 1;
                if orig_end - orig_start > mlen {
                    spans.push((orig_start, orig_end, marker));
                    if first_only {
                        return spans;
                    }
                    f_cursor = s + mlen;
                } else {
                    f_cursor = s + 1;
                }
            }
        }
        spans
    }

    fn contains_match(&self, text: &str) -> bool {
        let bytes = text.as_bytes();
        if self.find_next(bytes, 0, false).is_some() {
            return true;
        }
        self.min_b64_len > 0
            && bytes.len() > self.min_b64_len
            && bytes.iter().any(|&b| b == b'\n' || b == b'\r')
            && !self.scan_wrapped_b64(bytes, true).is_empty()
    }

    pub fn redact_text(&self, text: &mut String) {
        if self.needles.is_empty() || text.len() < self.min_len {
            return;
        }
        let bytes = text.as_bytes();
        let wrapped = if self.min_b64_len > 0
            && bytes.len() > self.min_b64_len
            && bytes.iter().any(|&b| b == b'\n' || b == b'\r')
        {
            self.scan_wrapped_b64(bytes, false)
        } else {
            Vec::new()
        };

        if wrapped.is_empty() {
            let Some((first_start, first_len, first_marker)) = self.find_next(bytes, 0, false) else { return };
            let mut buf = String::with_capacity(text.len());
            buf.push_str(&text[..first_start]);
            buf.push_str(first_marker);
            let mut cursor = first_start + first_len;
            while let Some((start, mlen, marker)) = self.find_next(bytes, cursor, false) {
                buf.push_str(&text[cursor..start]);
                buf.push_str(marker);
                cursor = start + mlen;
            }
            buf.push_str(&text[cursor..]);
            *text = buf;
            return;
        }

        // Merge single-line (Pass 1) and cross-line Base64 (Pass 2) spans on original `text`
        // so neither pass can corrupt markers or split a wrapped Base64 sequence.
        let mut spans = wrapped;
        let mut cursor = 0usize;
        while let Some((start, mlen, marker)) = self.find_next(bytes, cursor, false) {
            spans.push((start, start + mlen, marker));
            cursor = start + mlen;
        }
        spans.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));

        let mut buf = String::with_capacity(text.len());
        let mut out_cursor = 0usize;
        for (start, end, marker) in spans {
            if end <= out_cursor {
                continue;
            }
            if start >= out_cursor {
                buf.push_str(&text[out_cursor..start]);
            }
            buf.push_str(marker);
            out_cursor = end;
        }
        buf.push_str(&text[out_cursor..]);
        *text = buf;
    }

    pub fn redact_json(&self, val: &mut Value) {
        if self.needles.is_empty() {
            return;
        }
        match val {
            Value::String(s) => self.redact_text(s),
            Value::Number(n) => {
                let mut s = n.to_string();
                if self.contains_match(&s) {
                    self.redact_text(&mut s);
                    *val = Value::String(s);
                }
            }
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
    fn test_or03_wrapped_base64_and_json_number_and_direct_scan() {
        // 1. Direct-scan path (<= 4 needles, skips 64 KiB shift table) + wrapped Base64 on linear path.
        let small = SecretRedactor::compile(&[("pin".to_string(), "98765".to_string())]);
        assert!(small.shift.is_none());
        let mut v = json!({ "pin": 98765, "ok": 12345, "nested": [98765] });
        small.redact_json(&mut v);
        assert_eq!(v, json!({ "pin": "[REDACTED:keychain:pin]", "ok": 12345, "nested": ["[REDACTED:keychain:pin]"] }));

        let linear_b64 = SecretRedactor::compile(&[("short_k".to_string(), "abcdef".to_string())]);
        assert!(linear_b64.shift.is_none());
        let mut wrapped_short = "hdr\nYWJj\r\nZGVm\ntail".to_string();
        linear_b64.redact_text(&mut wrapped_short);
        assert_eq!(wrapped_short, "hdr\n[REDACTED:keychain:short_k]\ntail");

        // 2. Exact 60-byte secret wrapped at 76 cols (GNU `base64`): ZERO chars leaked across `[64..80)`.
        let secret_60 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWX";
        assert_eq!(secret_60.len(), 60);
        let red_60 = SecretRedactor::compile(&[("k60".to_string(), secret_60.to_string())]);
        let b64_60 = b64::STANDARD.encode(secret_60.as_bytes());
        assert_eq!(b64_60.len(), 80);
        let wrapped_76 = format!("{}\n{}", &b64_60[..76], &b64_60[76..]);
        let mut out_60 = format!("dump:\n{wrapped_76}\nend");
        red_60.redact_text(&mut out_60);
        assert_eq!(out_60, "dump:\n[REDACTED:keychain:k60]\nend");

        // 3. Medium-length secrets (32-byte API key & 36-char UUID) with line-crossing prefix
        //    at 64-col and 76-col with LF and CRLF -> 100% of aligned core redacted!
        for (name, secret) in [
            ("api32", "sk-live-0123456789abcdef01234567"),
            ("uuid36", "550e8400-e29b-41d4-a716-446655440000"),
        ] {
            let red = SecretRedactor::compile(&[(name.to_string(), secret.to_string())]);
            for pad in [45usize, 46, 47] {
                let payload = format!("{}{secret}--tail", "P".repeat(pad));
                let encoded = b64::STANDARD.encode(payload.as_bytes());
                for (width, sep) in [(64usize, "\n"), (64, "\r\n"), (76, "\n"), (76, "\r\n")] {
                    let wrapped = encoded
                        .as_bytes()
                        .chunks(width)
                        .map(|c| std::str::from_utf8(c).unwrap())
                        .collect::<Vec<_>>()
                        .join(sep);
                    let mut out = format!("begin\n{wrapped}\nend");
                    red.redact_text(&mut out);
                    let expected_marker = format!("[REDACTED:keychain:{name}]");
                    assert!(
                        out.contains(&expected_marker),
                        "name={name} pad={pad} width={width} failed to redact wrapped medium secret: {out}"
                    );
                    // Verify no >=12-char Base64 substring of the secret's inner core survives.
                    let folded_out: String = out.chars().filter(|&c| c != '\n' && c != '\r').collect();
                    let raw = secret.as_bytes();
                    let skip = (3 - (pad % 3)) % 3;
                    let aligned_len = ((raw.len() - skip) / 3) * 3;
                    let core_b64 = b64::STANDARD_NO_PAD.encode(&raw[skip..skip + aligned_len]);
                    assert!(
                        !folded_out.contains(&core_b64),
                        "name={name} pad={pad} width={width} leaked core_b64 in '{out}'"
                    );
                }
            }
        }

        // 4. Non-secret PEM / JWT sharing common 12+ byte prefixes with a secret MUST NOT be
        //    falsely redacted (raw or Base64-encoded, single-line or wrapped)!
        let pem_secret = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwSECRET1111111111";
        let jwt_secret = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzZWNyZXQifQ.SIG_REAL_SECRET";
        let red_fp = SecretRedactor::compile(&[
            ("pem_k".to_string(), pem_secret.to_string()),
            ("jwt_k".to_string(), jwt_secret.to_string()),
        ]);
        let benign_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwBENIGN2222222222";
        let benign_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJwdWJsaWMifQ.SIG_PUBLIC_TOKEN";
        let benign_pem_b64_wrapped = b64::STANDARD
            .encode(benign_pem.as_bytes())
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let benign_jwt_b64_wrapped = b64::STANDARD
            .encode(benign_jwt.as_bytes())
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let original = format!(
            "{benign_pem}\n{benign_jwt}\n{benign_pem_b64_wrapped}\n{benign_jwt_b64_wrapped}"
        );
        let mut check_fp = original.clone();
        red_fp.redact_text(&mut check_fp);
        assert_eq!(check_fp, original, "shared PEM/JWT prefixes must NOT trigger false-positive redaction");

        // 5. Wrapped Base64 in JSON object keys MUST also be redacted via `contains_match`.
        let mut obj = json!({ wrapped_76: "ok" });
        red_60.redact_json(&mut obj);
        assert_eq!(obj, json!({ "[REDACTED:keychain:k60]": "ok" }));
    }

    #[test]
    fn redactor_cache_invalidation_and_ttl_drop_cached_secrets() {
        let cache = RedactorCache::default();
        let secrets = vec![("tok".to_string(), "super-secret-value-999".to_string())];
        let r1 = cache.get_or_compile_with_ttl("sbx_a", &secrets, std::time::Duration::from_secs(60));
        let r2 = cache.get_or_compile_with_ttl("sbx_b", &secrets, std::time::Duration::from_secs(60));
        assert_eq!(Arc::strong_count(&r1), 2);
        assert_eq!(Arc::strong_count(&r2), 2);

        cache.invalidate_sandbox("sbx_a");
        assert_eq!(Arc::strong_count(&r1), 1);
        assert_eq!(Arc::strong_count(&r2), 2);

        cache.prune_expired_with_ttl(std::time::Duration::ZERO);
        assert_eq!(Arc::strong_count(&r2), 1);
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
