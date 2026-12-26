use crate::error::{Result, SandboxError};
use globset::{GlobBuilder, GlobMatcher};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const MAX_FS_PATCH_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_GLOB_MAX_RESULTS: usize = 500;
pub const MAX_GLOB_RESULTS: usize = 5_000;
pub const DEFAULT_GREP_MAX_MATCHES: usize = 100;
pub const MAX_GREP_MATCHES: usize = 2_000;
pub const DEFAULT_GREP_MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_GREP_FILE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_GREP_TOTAL_SCAN_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_GREP_DURATION: Duration = Duration::from_secs(5);
pub const MAX_GREP_CONTEXT_LINES: usize = 5;
const MAX_REGEX_BYTES: usize = 2 * 1024 * 1024;
const MAX_DIFF_PREVIEW_BYTES: usize = 32 * 1024;

const fn def_usize<const V: usize>() -> usize { V }

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FsContentEncoding {
    #[default]
    #[serde(alias = "utf-8", alias = "utf8", alias = "UTF-8", alias = "UTF8")]
    Utf8,
    #[serde(alias = "BASE64")]
    Base64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchReplaceEdit {
    pub old_string: String,
    pub new_string: String,
    #[serde(default)] pub replace_all: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub expected_occurrences: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum FsPatchSpec { SearchReplace { edits: Vec<SearchReplaceEdit> }, UnifiedDiff { diff: String } }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsPatchOutput {
    pub path: String, pub applied: bool, pub dry_run: bool, pub hunks_applied: usize, pub replacements: usize,
    pub bytes_before: usize, pub bytes_after: usize, pub lines_added: usize, pub lines_removed: usize, pub diff_preview: String,
}

#[derive(Debug, Clone)]
pub struct PatchApplyResult {
    pub updated: String, pub hunks_applied: usize, pub replacements: usize,
    pub lines_added: usize, pub lines_removed: usize, pub diff_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGlobOptions {
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub base_path: Option<String>,
    #[serde(default)] pub include_dirs: bool,
    #[serde(default = "def_usize::<DEFAULT_GLOB_MAX_RESULTS>")] pub max_results: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGlobEntry { pub path: String, pub kind: String, pub size: u64 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGlobOutput { pub base_path: String, pub pattern: String, pub entries: Vec<FsGlobEntry>, pub truncated: bool }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGrepOptions {
    pub pattern: String,
    #[serde(default)] pub fixed_strings: bool,
    #[serde(default)] pub case_insensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub base_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub glob: Option<String>,
    #[serde(default)] pub context_before: usize,
    #[serde(default)] pub context_after: usize,
    #[serde(default = "def_usize::<DEFAULT_GREP_MAX_MATCHES>")] pub max_matches: usize,
    #[serde(default = "def_usize::<DEFAULT_GREP_MAX_FILE_BYTES>")] pub max_file_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGrepMatch {
    pub path: String, pub line: usize, pub column: usize, pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub context_before: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub context_after: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGrepOutput {
    pub base_path: String, pub pattern: String, pub matches: Vec<FsGrepMatch>,
    pub files_scanned: usize, pub bytes_scanned: usize, pub truncated: bool,
}

pub fn apply_workspace_patch(original: &str, spec: &FsPatchSpec) -> Result<PatchApplyResult> {
    if original.len() > MAX_FS_PATCH_BYTES {
        return Err(SandboxError::invalid_arg(format!("file exceeds maximum patchable size ({MAX_FS_PATCH_BYTES} bytes)")));
    }
    match spec {
        FsPatchSpec::SearchReplace { edits } => apply_search_replace(original, edits),
        FsPatchSpec::UnifiedDiff { diff } => apply_unified_diff(original, diff),
    }
}

fn apply_search_replace(original: &str, edits: &[SearchReplaceEdit]) -> Result<PatchApplyResult> {
    if edits.is_empty() { return Err(SandboxError::invalid_arg("search_replace patch requires at least one edit")); }
    if edits.len() > 256 { return Err(SandboxError::invalid_arg("search_replace patch supports at most 256 edits per call")); }
    let (mut current, mut total_replacements, mut hunks_applied) = (original.to_string(), 0usize, 0usize);
    let size_err = || SandboxError::invalid_arg(format!("patched file exceeds maximum size ({MAX_FS_PATCH_BYTES} bytes)"));

    for (idx, edit) in edits.iter().enumerate() {
        if edit.old_string.is_empty() { return Err(SandboxError::invalid_arg(format!("edit[{idx}] old_string cannot be empty"))); }
        let matches: Vec<usize> = current.match_indices(&edit.old_string).map(|(p, _)| p).collect();
        let count = matches.len();
        if count == 0 { return Err(SandboxError::patch_conflict(format!("edit[{idx}] old_string was not found in target file"))); }
        if let Some(expected) = edit.expected_occurrences {
            if count != expected { return Err(SandboxError::patch_conflict(format!("edit[{idx}] expected {expected} occurrence(s), found {count}"))); }
        } else if !edit.replace_all && count > 1 {
            let lines: Vec<String> = matches.iter().take(5).map(|p| (current[..(*p).min(current.len())].bytes().filter(|&b| b == b'\n').count() + 1).to_string()).collect();
            return Err(SandboxError::patch_conflict(format!(
                "edit[{idx}] matched {count} locations (lines {}); provide more context or set replace_all=true", lines.join(", ")
            )));
        }
        let replace_count = if edit.replace_all || edit.expected_occurrences.is_some_and(|e| e > 1) { count } else { 1 };
        let old_total = edit.old_string.len().checked_mul(replace_count).ok_or_else(|| SandboxError::invalid_arg("patched file size arithmetic overflow"))?;
        let new_total = edit.new_string.len().checked_mul(replace_count).ok_or_else(size_err)?;
        let next_len = current.len().saturating_sub(old_total).checked_add(new_total).ok_or_else(size_err)?;
        if next_len > MAX_FS_PATCH_BYTES { return Err(size_err()); }

        let (mut next, mut last) = (String::with_capacity(next_len), 0usize);
        for &pos in matches.iter().take(replace_count) {
            next.push_str(&current[last..pos]);
            next.push_str(&edit.new_string);
            last = pos + edit.old_string.len();
        }
        next.push_str(&current[last..]);
        current = next;
        total_replacements += replace_count;
        hunks_applied += 1;
    }
    let (lines_added, lines_removed, diff_preview) = build_diff_summary(original, &current);
    Ok(PatchApplyResult { updated: current, hunks_applied, replacements: total_replacements, lines_added, lines_removed, diff_preview })
}

struct DiffHunk { old_start: usize, old_count: usize, new_count: usize, ops: Vec<HunkOp>, old_no_newline: bool, new_no_newline: bool }
enum HunkOp { Context(String), Remove(String), Add(String) }

fn parse_hunk_header(line: &str) -> Result<(usize, usize, usize)> {
    let rest = line.strip_prefix("@@ ").ok_or_else(|| SandboxError::invalid_arg(format!("invalid unified diff hunk header: {line}")))?;
    let end = rest.find(" @@").ok_or_else(|| SandboxError::invalid_arg(format!("unterminated unified diff hunk header: {line}")))?;
    let mut parts = rest[..end].split_whitespace();
    let old_part = parts.next().and_then(|s| s.strip_prefix('-')).ok_or_else(|| SandboxError::invalid_arg(format!("missing old range in hunk: {line}")))?;
    let new_part = parts.next().and_then(|s| s.strip_prefix('+')).ok_or_else(|| SandboxError::invalid_arg(format!("missing new range in hunk: {line}")))?;
    let parse_range = |spec: &str| -> Result<(usize, usize)> {
        if let Some((a, b)) = spec.split_once(',') {
            Ok((a.parse().map_err(|_| SandboxError::invalid_arg(format!("invalid hunk start '{a}'")))?,
                b.parse().map_err(|_| SandboxError::invalid_arg(format!("invalid hunk count '{b}'")))?))
        } else { Ok((spec.parse().map_err(|_| SandboxError::invalid_arg(format!("invalid hunk start '{spec}'")))?, 1)) }
    };
    let ((old_start, old_count), (_, new_count)) = (parse_range(old_part)?, parse_range(new_part)?);
    if old_start == 0 && old_count > 0 {
        return Err(SandboxError::invalid_arg(format!("invalid unified diff hunk range '-0,{old_count}': line numbers are 1-based")));
    }
    Ok((old_start, old_count, new_count))
}

fn parse_unified_diff(diff: &str) -> Result<Vec<DiffHunk>> {
    if diff.len() > MAX_FS_PATCH_BYTES * 2 {
        return Err(SandboxError::invalid_arg(format!("unified_diff exceeds maximum size ({} bytes)", MAX_FS_PATCH_BYTES * 2)));
    }
    let (mut hunks, mut current, mut seen_old, mut seen_new) = (Vec::new(), None::<DiffHunk>, 0usize, 0usize);
    for raw_line in diff.lines() {
        if raw_line.starts_with("@@ ") {
            if let Some(h) = current.take() { hunks.push(h); }
            let (old_start, old_count, new_count) = parse_hunk_header(raw_line)?;
            seen_old = 0; seen_new = 0;
            current = Some(DiffHunk { old_start, old_count, new_count, ops: Vec::new(), old_no_newline: false, new_no_newline: false });
            continue;
        }
        let Some(h) = current.as_mut() else {
            const HEADER_PREFIXES: &[&str] = &["--- ", "+++ ", "diff ", "index ", "new file mode ", "deleted file mode ", "old mode ", "new mode "];
            if raw_line.trim().is_empty() || HEADER_PREFIXES.iter().any(|p| raw_line.starts_with(p)) { continue; }
            return Err(SandboxError::invalid_arg(format!("unexpected line before first unified diff hunk: '{raw_line}'")));
        };
        if raw_line == r"\ No newline at end of file" {
            match h.ops.last() {
                Some(HunkOp::Remove(_)) => h.old_no_newline = true,
                Some(HunkOp::Add(_)) => h.new_no_newline = true,
                Some(HunkOp::Context(_)) => { h.old_no_newline = true; h.new_no_newline = true; }
                None => {}
            }
            continue;
        }
        if raw_line.is_empty() && seen_old == h.old_count && seen_new == h.new_count { continue; }
        let mut chars = raw_line.chars();
        let op = match chars.next() {
            Some(' ') | None => HunkOp::Context(chars.as_str().to_string()),
            Some('-') => HunkOp::Remove(chars.as_str().to_string()),
            Some('+') => HunkOp::Add(chars.as_str().to_string()),
            Some(other) => return Err(SandboxError::invalid_arg(format!("unexpected unified diff line prefix '{other}' in '{raw_line}'"))),
        };
        let (is_old, is_new) = (!matches!(op, HunkOp::Add(_)), !matches!(op, HunkOp::Remove(_)));
        if is_old { h.old_no_newline = false; }
        if is_new { h.new_no_newline = false; }
        seen_old += usize::from(is_old);
        seen_new += usize::from(is_new);
        h.ops.push(op);
    }
    if let Some(h) = current { hunks.push(h); }
    if hunks.is_empty() { return Err(SandboxError::invalid_arg("unified_diff patch contains no @@ hunks")); }
    for (idx, h) in hunks.iter().enumerate() {
        let actual_old = h.ops.iter().filter(|o| !matches!(o, HunkOp::Add(_))).count();
        let actual_new = h.ops.iter().filter(|o| !matches!(o, HunkOp::Remove(_))).count();
        if actual_old != h.old_count || actual_new != h.new_count {
            return Err(SandboxError::invalid_arg(format!("hunk[{idx}] line count mismatch: header expects -{}/+{}, body has -{actual_old}/+{actual_new}", h.old_count, h.new_count)));
        }
    }
    Ok(hunks)
}

fn apply_unified_diff(original: &str, diff: &str) -> Result<PatchApplyResult> {
    let hunks = parse_unified_diff(diff)?;
    let (line_ending, orig_lines): (_, Vec<&str>) = (if original.contains("\r\n") { "\r\n" } else { "\n" }, original.lines().collect());
    let (mut out_lines, mut cursor, mut lines_added, mut lines_removed, mut trailing_nl_override) =
        (Vec::with_capacity(orig_lines.len()), 0usize, 0usize, 0usize, None::<bool>);

    for (h_idx, hunk) in hunks.iter().enumerate() {
        let target_idx = if hunk.old_count == 0 { hunk.old_start } else {
            hunk.old_start.checked_sub(1).ok_or_else(|| SandboxError::invalid_arg(format!("hunk[{h_idx}] has invalid old_start=0 with old_count={}", hunk.old_count)))?
        };
        if target_idx < cursor {
            return Err(SandboxError::patch_conflict(format!("hunk[{h_idx}] overlaps previous hunk (starts at line {}, cursor at {})", hunk.old_start, cursor + 1)));
        }
        if target_idx > orig_lines.len() {
            return Err(SandboxError::patch_conflict(format!("hunk[{h_idx}] start line {} exceeds file length ({} lines)", hunk.old_start, orig_lines.len())));
        }
        out_lines.extend(orig_lines[cursor..target_idx].iter().map(|s| (*s).to_string()));
        cursor = target_idx;
        for op in &hunk.ops {
            match op {
                HunkOp::Context(exp) | HunkOp::Remove(exp) => {
                    let kind = if matches!(op, HunkOp::Context(_)) { "context" } else { "removal" };
                    let actual = orig_lines.get(cursor).ok_or_else(|| SandboxError::patch_conflict(format!("hunk[{h_idx}] {kind} mismatch at EOF (expected '{exp}')")))?;
                    if actual != exp {
                        return Err(SandboxError::patch_conflict(format!("hunk[{h_idx}] {kind} mismatch at line {}: expected '{exp}', found '{actual}'", cursor + 1)));
                    }
                    if matches!(op, HunkOp::Context(_)) { out_lines.push((*actual).to_string()); } else { lines_removed += 1; }
                    cursor += 1;
                }
                HunkOp::Add(added) => { out_lines.push(added.clone()); lines_added += 1; }
            }
        }
        if cursor == orig_lines.len() {
            if hunk.new_no_newline { trailing_nl_override = Some(false); }
            else if hunk.old_no_newline || original.is_empty() || matches!(hunk.ops.last(), Some(HunkOp::Add(_))) { trailing_nl_override = Some(true); }
        }
    }
    out_lines.extend(orig_lines[cursor..].iter().map(|s| (*s).to_string()));
    let mut updated = out_lines.join(line_ending);
    if trailing_nl_override.unwrap_or(original.ends_with('\n') || original.is_empty()) && !out_lines.is_empty() { updated.push_str(line_ending); }
    if updated.len() > MAX_FS_PATCH_BYTES { return Err(SandboxError::invalid_arg(format!("patched file exceeds maximum size ({MAX_FS_PATCH_BYTES} bytes)"))); }
    let (_, _, diff_preview) = build_diff_summary(original, &updated);
    Ok(PatchApplyResult { updated, hunks_applied: hunks.len(), replacements: lines_added.max(lines_removed), lines_added, lines_removed, diff_preview })
}

fn build_diff_summary(before: &str, after: &str) -> (usize, usize, String) {
    if before == after { return (0, 0, String::new()); }
    let (a, b): (Vec<&str>, Vec<&str>) = (before.lines().collect(), after.lines().collect());
    let mut prefix = 0;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] { prefix += 1; }
    let (mut a_end, mut b_end) = (a.len(), b.len());
    while a_end > prefix && b_end > prefix && a[a_end - 1] == b[b_end - 1] { a_end -= 1; b_end -= 1; }
    let (removed, added, ctx_before, ctx_after_a) = (a_end - prefix, b_end - prefix, prefix.saturating_sub(2), (a_end + 2).min(a.len()));
    let mut preview = format!("@@ -{},{} +{},{} @@\n", ctx_before + 1, ctx_after_a - ctx_before, ctx_before + 1, b_end + (ctx_after_a - a_end) - ctx_before);
    for (sigil, slice) in [(' ', &a[ctx_before..prefix]), ('-', &a[prefix..a_end]), ('+', &b[prefix..b_end]), (' ', &a[a_end..ctx_after_a])] {
        for line in slice {
            if preview.len() >= MAX_DIFF_PREVIEW_BYTES { break; }
            preview.push(sigil); preview.push_str(line); preview.push('\n');
        }
    }
    if preview.len() >= MAX_DIFF_PREVIEW_BYTES {
        let mut end = MAX_DIFF_PREVIEW_BYTES;
        while end > 0 && !preview.is_char_boundary(end) { end -= 1; }
        preview.truncate(end);
        preview.push_str("\n... [diff preview truncated]\n");
    }
    (added, removed, preview)
}

pub fn compile_glob_matcher(pattern: &str) -> Result<GlobMatcher> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed.contains('\0') { return Err(SandboxError::invalid_arg("glob pattern cannot be empty or contain NUL")); }
    let norm = trimmed.strip_prefix("/workspace/").or_else(|| trimmed.strip_prefix("./")).unwrap_or(trimmed);
    Ok(GlobBuilder::new(norm).literal_separator(true).build().map_err(|e| SandboxError::invalid_arg(format!("invalid glob pattern '{pattern}': {e}")))?.compile_matcher())
}

pub fn matches_grep_glob_filter(matcher: Option<&GlobMatcher>, rel_from_ws: &str, rel_from_base: &str) -> bool {
    matcher.is_none_or(|gm| gm.is_match(rel_from_base) || gm.is_match(rel_from_ws) || rel_from_ws.rsplit('/').next().is_some_and(|f| gm.is_match(f)))
}

pub fn compile_grep_regex(opts: &FsGrepOptions) -> Result<Regex> {
    if opts.pattern.is_empty() { return Err(SandboxError::invalid_arg("grep pattern cannot be empty")); }
    let raw = if opts.fixed_strings { regex::escape(&opts.pattern) } else { opts.pattern.clone() };
    RegexBuilder::new(&raw).case_insensitive(opts.case_insensitive).multi_line(true).crlf(true)
        .size_limit(MAX_REGEX_BYTES).dfa_size_limit(MAX_REGEX_BYTES).build()
        .map_err(|e| SandboxError::invalid_arg(format!("invalid grep pattern: {e}")))
}

pub fn is_likely_binary(bytes: &[u8]) -> bool { bytes[..bytes.len().min(8192)].contains(&0) }

pub const MAX_GREP_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_GREP_LINE_DISPLAY_BYTES: usize = 8 * 1024;

fn truncate_grep_line(s: &str) -> String {
    if s.len() <= MAX_GREP_LINE_DISPLAY_BYTES {
        return s.to_string();
    }
    let mut end = MAX_GREP_LINE_DISPLAY_BYTES;
    while end > 0 && !s.is_char_boundary(end) { end -= 1; }
    s[..end].to_string()
}

pub(crate) fn grep_match_bytes(m: &FsGrepMatch) -> usize {
    m.path.len()
        .saturating_add(m.text.len())
        .saturating_add(m.context_before.iter().map(String::len).sum::<usize>())
        .saturating_add(m.context_after.iter().map(String::len).sum::<usize>())
        .saturating_add(64)
}

pub fn grep_text_bytes(sbx_path: &str, bytes: &[u8], regex: &Regex, context_before: usize, context_after: usize, max_matches: usize, out: &mut Vec<FsGrepMatch>) -> bool {
    let mut used_bytes: usize = out.iter().map(grep_match_bytes).sum();
    grep_text_bytes_with_budget(sbx_path, bytes, regex, context_before, context_after, max_matches, &mut used_bytes, MAX_GREP_OUTPUT_BYTES, out)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn grep_text_bytes_with_budget(
    sbx_path: &str,
    bytes: &[u8],
    regex: &Regex,
    context_before: usize,
    context_after: usize,
    max_matches: usize,
    used_bytes: &mut usize,
    max_output_bytes: usize,
    out: &mut Vec<FsGrepMatch>,
) -> bool {
    if is_likely_binary(bytes) { return false; }
    let Ok(text) = std::str::from_utf8(bytes) else { return false; };
    let pat = regex.as_str();
    let uses_input_anchors = pat.contains(r"\A") || pat.contains(r"\z") || pat.contains(r"\Z");
    if !uses_input_anchors && regex.find(text).is_none() { return false; }

    let (ctx_b, ctx_a) = (context_before.min(MAX_GREP_CONTEXT_LINES), context_after.min(MAX_GREP_CONTEXT_LINES));
    if !uses_input_anchors && ctx_b == 0 && ctx_a == 0 {
        let (tb, mut search_pos, mut line_no, mut counted_to) = (text.as_bytes(), 0usize, 1usize, 0usize);
        while search_pos < tb.len() {
            let Some(m) = regex.find_at(text, search_pos) else { break };
            let line_start = tb[..m.start()].iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
            // Multi-line zero-width patterns like `^$` can match at `tb.len()` right after a
            // trailing `\n`; `text.lines()` has no phantom line starting at `tb.len()`.
            if line_start >= tb.len() { break; }
            let line_end_raw = tb[m.start()..].iter().position(|&b| b == b'\n').map_or(tb.len(), |p| m.start() + p);
            let line_end = if line_end_raw > line_start && tb[line_end_raw - 1] == b'\r' { line_end_raw - 1 } else { line_end_raw };
            let line_str = &text[line_start..line_end];
            if let Some(lm) = regex.find(line_str) {
                if out.len() >= max_matches || *used_bytes >= max_output_bytes { return true; }
                line_no += tb[counted_to..line_start].iter().filter(|&&b| b == b'\n').count();
                counted_to = line_start;
                let entry = FsGrepMatch { path: sbx_path.to_string(), line: line_no, column: lm.start() + 1, text: truncate_grep_line(line_str), context_before: Vec::new(), context_after: Vec::new() };
                let cost = grep_match_bytes(&entry);
                if !out.is_empty() && used_bytes.saturating_add(cost) > max_output_bytes { return true; }
                *used_bytes = used_bytes.saturating_add(cost);
                out.push(entry);
            }
            if line_end_raw >= tb.len() { break; }
            search_pos = line_end_raw + 1;
        }
        return false;
    }
    let lines: Vec<&str> = text.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if let Some(m) = regex.find(line) {
            if out.len() >= max_matches || *used_bytes >= max_output_bytes { return true; }
            let before = if ctx_b > 0 { lines[idx.saturating_sub(ctx_b)..idx].iter().map(|s| truncate_grep_line(s)).collect() } else { Vec::new() };
            let after = if ctx_a > 0 { lines[idx + 1..(idx + 1 + ctx_a).min(lines.len())].iter().map(|s| truncate_grep_line(s)).collect() } else { Vec::new() };
            let entry = FsGrepMatch { path: sbx_path.to_string(), line: idx + 1, column: m.start() + 1, text: truncate_grep_line(line), context_before: before, context_after: after };
            let cost = grep_match_bytes(&entry);
            if !out.is_empty() && used_bytes.saturating_add(cost) > max_output_bytes { return true; }
            *used_bytes = used_bytes.saturating_add(cost);
            out.push(entry);
        }
    }
    false
}

pub fn detect_mime_type(path: &str, bytes: &[u8]) -> Option<String> {
    const MAGIC: &[(&[u8], &str)] = &[
        (&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A], "image/png"), (&[0xFF, 0xD8, 0xFF], "image/jpeg"),
        (b"GIF87a", "image/gif"), (b"GIF89a", "image/gif"), (b"%PDF-", "application/pdf"),
        (b"SQLite format 3\0", "application/vnd.sqlite3"), (&[0x50, 0x4B, 0x03, 0x04], "application/zip"), (&[0x1F, 0x8B], "application/gzip"),
    ];
    for &(sig, mime) in MAGIC { if bytes.starts_with(sig) { return Some(mime.to_string()); } }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" { return Some("image/webp".to_string()); }
    let ext = std::path::Path::new(path).extension().and_then(|s| s.to_str()).map(str::to_ascii_lowercase);
    let mime = match ext.as_deref() {
        Some("svg") => "image/svg+xml", Some("png") => "image/png", Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp", Some("gif") => "image/gif", Some("pdf") => "application/pdf",
        Some("json" | "jsonl") => "application/json", Some("md" | "markdown") => "text/markdown",
        Some("html" | "htm") => "text/html", Some("css") => "text/css", Some("csv") => "text/csv",
        Some("xml") => "application/xml", Some("yaml" | "yml") => "application/yaml", Some("toml") => "application/toml",
        Some("py") => "text/x-python", Some("rs") => "text/x-rust", Some("ts" | "tsx") => "text/typescript",
        Some("js" | "jsx" | "mjs" | "cjs") => "text/javascript", Some("sh" | "bash") => "text/x-shellscript",
        Some("sql") => "application/sql", Some("txt" | "log") => "text/plain",
        Some("db" | "sqlite" | "sqlite3") => "application/vnd.sqlite3",
        _ => if std::str::from_utf8(bytes).is_ok() && !is_likely_binary(bytes) { "text/plain" } else { "application/octet-stream" },
    };
    Some(mime.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    fn sr(old: &str, new: &str, replace_all: bool, expected_occurrences: Option<usize>) -> FsPatchSpec {
        FsPatchSpec::SearchReplace { edits: vec![SearchReplaceEdit { old_string: old.into(), new_string: new.into(), replace_all, expected_occurrences }] }
    }
    fn ud(diff: &str) -> FsPatchSpec { FsPatchSpec::UnifiedDiff { diff: diff.to_string() } }

    #[test]
    fn search_replace_unique_and_conflict() {
        let orig = "fn main() {\n    let x = 1;\n    let y = 2;\n}\n";
        let ok = apply_workspace_patch(orig, &sr("let x = 1;", "let x = 42;", false, None)).unwrap();
        assert!(ok.replacements == 1 && ok.updated.contains("let x = 42;") && ok.diff_preview.contains("-    let x = 1;") && ok.diff_preview.contains("+    let x = 42;"));
        let dup = "foo\nbar\nfoo\n";
        assert_eq!(apply_workspace_patch(dup, &sr("foo", "baz", false, None)).unwrap_err().code, ErrorCode::PatchConflict);
        let all = apply_workspace_patch(dup, &sr("foo", "baz", true, Some(2))).unwrap();
        assert_eq!((all.updated.as_str(), all.replacements), ("baz\nbar\nbaz\n", 2));
    }

    #[test]
    fn unified_diff_multi_hunk_and_strict_context() {
        let orig = "a\nb\nc\nd\ne\nf\n";
        let diff = "--- a/f.txt\n+++ b/f.txt\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n@@ -5,2 +5,3 @@\n e\n f\n+g\n";
        let res = apply_workspace_patch(orig, &ud(diff)).unwrap();
        assert_eq!((res.updated.as_str(), res.hunks_applied, res.lines_added, res.lines_removed), ("a\nB\nc\nd\ne\nf\ng\n", 2, 2, 1));
        assert_eq!(apply_workspace_patch(orig, &ud("@@ -1,3 +1,3 @@\n a\n-WRONG\n+B\n c\n")).unwrap_err().code, ErrorCode::PatchConflict);
    }

    #[test]
    fn mime_detection_prefers_magic_bytes() {
        assert_eq!(detect_mime_type("chart.bin", &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]).as_deref(), Some("image/png"));
        assert_eq!(detect_mime_type("data.db", b"SQLite format 3\0rest").as_deref(), Some("application/vnd.sqlite3"));
        assert_eq!(detect_mime_type("main.py", b"print('hi')\n").as_deref(), Some("text/x-python"));
        assert_eq!(detect_mime_type("/workspace/.json", b"hello\n").as_deref(), Some("text/plain"));
    }

    #[test]
    fn unified_diff_pure_insertion_crlf_and_no_newline() {
        let orig = "a\nb\n";
        assert_eq!(apply_workspace_patch(orig, &ud("@@ -1,0 +2,1 @@\n+X\n")).unwrap().updated, "a\nX\nb\n");
        assert_eq!(apply_workspace_patch(orig, &ud("@@ -2,0 +3,1 @@\n+Z\n")).unwrap().updated, "a\nb\nZ\n");
        let crlf_diff = "diff --git a/f b/f\nold mode 100644\nnew mode 100755\n--- a/f\n+++ b/f\n@@ -2,1 +2,1 @@\n-two\n+TWO\n";
        assert_eq!(apply_workspace_patch("one\r\ntwo\r\nthree\r\n", &ud(crlf_diff)).unwrap().updated, "one\r\nTWO\r\nthree\r\n");
        assert_eq!(apply_workspace_patch(orig, &ud("@@ -1,2 +1,2 @@\n a\n-b\n+b\n\\ No newline at end of file\n")).unwrap().updated, "a\nb");
        assert_eq!(apply_workspace_patch("a\nb", &ud("@@ -2 +1,0 @@\n-b\n\\ No newline at end of file\n")).unwrap().updated, "a\n");
    }

    #[test]
    fn diff_summary_utf8_truncation_never_panics_and_search_replace_oom_guard() {
        let (_, _, preview) = build_diff_summary("old\n", &format!("{}\n", "中".repeat(15_000)));
        assert!(preview.contains("[diff preview truncated]"));
        assert_eq!(apply_workspace_patch(&"a".repeat(100_000), &sr("a", &"x".repeat(200), true, None)).unwrap_err().code, ErrorCode::InvalidArgument);
    }
}
