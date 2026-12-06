use crate::error::{ErrorCode, Result, SandboxError};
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
    #[serde(default)]
    pub replace_all: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_occurrences: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum FsPatchSpec {
    SearchReplace { edits: Vec<SearchReplaceEdit> },
    UnifiedDiff { diff: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsPatchOutput {
    pub path: String,
    pub applied: bool,
    pub dry_run: bool,
    pub hunks_applied: usize,
    pub replacements: usize,
    pub bytes_before: usize,
    pub bytes_after: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub diff_preview: String,
}

#[derive(Debug, Clone)]
pub struct PatchApplyResult {
    pub updated: String,
    pub hunks_applied: usize,
    pub replacements: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub diff_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGlobOptions {
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
    #[serde(default)]
    pub include_dirs: bool,
    #[serde(default = "default_glob_max_results")]
    pub max_results: usize,
}

fn default_glob_max_results() -> usize {
    DEFAULT_GLOB_MAX_RESULTS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGlobEntry {
    pub path: String,
    pub kind: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGlobOutput {
    pub base_path: String,
    pub pattern: String,
    pub entries: Vec<FsGlobEntry>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGrepOptions {
    pub pattern: String,
    #[serde(default)]
    pub fixed_strings: bool,
    #[serde(default)]
    pub case_insensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glob: Option<String>,
    #[serde(default)]
    pub context_before: usize,
    #[serde(default)]
    pub context_after: usize,
    #[serde(default = "default_grep_max_matches")]
    pub max_matches: usize,
    #[serde(default = "default_grep_max_file_bytes")]
    pub max_file_bytes: usize,
}

fn default_grep_max_matches() -> usize {
    DEFAULT_GREP_MAX_MATCHES
}

fn default_grep_max_file_bytes() -> usize {
    DEFAULT_GREP_MAX_FILE_BYTES
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGrepMatch {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_before: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_after: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGrepOutput {
    pub base_path: String,
    pub pattern: String,
    pub matches: Vec<FsGrepMatch>,
    pub files_scanned: usize,
    pub bytes_scanned: usize,
    pub truncated: bool,
}

/// Applies an atomic in-memory patch (`search_replace` or strict `unified_diff`) to UTF-8 text.
pub fn apply_workspace_patch(original: &str, spec: &FsPatchSpec) -> Result<PatchApplyResult> {
    if original.len() > MAX_FS_PATCH_BYTES {
        return Err(SandboxError::invalid_arg(format!(
            "file exceeds maximum patchable size ({MAX_FS_PATCH_BYTES} bytes)"
        )));
    }
    match spec {
        FsPatchSpec::SearchReplace { edits } => apply_search_replace(original, edits),
        FsPatchSpec::UnifiedDiff { diff } => apply_unified_diff(original, diff),
    }
}

fn apply_search_replace(original: &str, edits: &[SearchReplaceEdit]) -> Result<PatchApplyResult> {
    if edits.is_empty() {
        return Err(SandboxError::invalid_arg(
            "search_replace patch requires at least one edit",
        ));
    }
    if edits.len() > 256 {
        return Err(SandboxError::invalid_arg(
            "search_replace patch supports at most 256 edits per call",
        ));
    }

    let mut current = original.to_string();
    let mut total_replacements = 0usize;
    let mut hunks_applied = 0usize;

    for (idx, edit) in edits.iter().enumerate() {
        if edit.old_string.is_empty() {
            return Err(SandboxError::invalid_arg(format!(
                "edit[{idx}] old_string cannot be empty"
            )));
        }
        let matches: Vec<usize> = current
            .match_indices(&edit.old_string)
            .map(|(pos, _)| pos)
            .collect();
        let count = matches.len();
        if count == 0 {
            return Err(SandboxError::new(
                ErrorCode::PatchConflict,
                format!("edit[{idx}] old_string was not found in target file"),
            ));
        }
        if let Some(expected) = edit.expected_occurrences {
            if count != expected {
                return Err(SandboxError::new(
                    ErrorCode::PatchConflict,
                    format!(
                        "edit[{idx}] expected {expected} occurrence(s), found {count}"
                    ),
                ));
            }
        } else if !edit.replace_all && count > 1 {
            let line_nums: Vec<String> = matches
                .iter()
                .take(5)
                .map(|pos| line_number_at(&current, *pos).to_string())
                .collect();
            return Err(SandboxError::new(
                ErrorCode::PatchConflict,
                format!(
                    "edit[{idx}] matched {count} locations (lines {}); provide more context or set replace_all=true",
                    line_nums.join(", ")
                ),
            ));
        }

        let replace_count = if edit.replace_all || edit.expected_occurrences.is_some_and(|e| e > 1) {
            count
        } else {
            1
        };

        // Pre-validate post-replacement byte length BEFORE allocating so a large
        // expansion (`replace_all` on an 8 MiB file) cannot trigger OOM.
        let old_total = edit.old_string.len().checked_mul(replace_count).ok_or_else(|| {
            SandboxError::invalid_arg("patched file size arithmetic overflow")
        })?;
        let new_total = edit.new_string.len().checked_mul(replace_count).ok_or_else(|| {
            SandboxError::invalid_arg(format!(
                "patched file exceeds maximum size ({MAX_FS_PATCH_BYTES} bytes)"
            ))
        })?;
        let next_len = current
            .len()
            .saturating_sub(old_total)
            .checked_add(new_total)
            .ok_or_else(|| {
                SandboxError::invalid_arg(format!(
                    "patched file exceeds maximum size ({MAX_FS_PATCH_BYTES} bytes)"
                ))
            })?;
        if next_len > MAX_FS_PATCH_BYTES {
            return Err(SandboxError::invalid_arg(format!(
                "patched file exceeds maximum size ({MAX_FS_PATCH_BYTES} bytes)"
            )));
        }

        // Single-pass replacement using already-collected match offsets.
        let mut next = String::with_capacity(next_len);
        let mut last = 0usize;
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
    Ok(PatchApplyResult {
        updated: current,
        hunks_applied,
        replacements: total_replacements,
        lines_added,
        lines_removed,
        diff_preview,
    })
}

#[derive(Debug)]
struct DiffHunk {
    old_start: usize,
    old_count: usize,
    new_count: usize,
    ops: Vec<HunkOp>,
    old_no_newline: bool,
    new_no_newline: bool,
}

#[derive(Debug)]
enum HunkOp {
    Context(String),
    Remove(String),
    Add(String),
}

fn parse_hunk_header(line: &str) -> Result<(usize, usize, usize)> {
    // Format: @@ -old_start[,old_count] +new_start[,new_count] @@ ...
    let rest = line
        .strip_prefix("@@ ")
        .ok_or_else(|| SandboxError::invalid_arg(format!("invalid unified diff hunk header: {line}")))?;
    let end_idx = rest
        .find(" @@")
        .ok_or_else(|| SandboxError::invalid_arg(format!("unterminated unified diff hunk header: {line}")))?;
    let header_body = &rest[..end_idx];
    let mut parts = header_body.split_whitespace();
    let old_part = parts
        .next()
        .and_then(|s| s.strip_prefix('-'))
        .ok_or_else(|| SandboxError::invalid_arg(format!("missing old range in hunk: {line}")))?;
    let new_part = parts
        .next()
        .and_then(|s| s.strip_prefix('+'))
        .ok_or_else(|| SandboxError::invalid_arg(format!("missing new range in hunk: {line}")))?;

    let parse_range = |spec: &str| -> Result<(usize, usize)> {
        if let Some((a, b)) = spec.split_once(',') {
            let start = a
                .parse::<usize>()
                .map_err(|_| SandboxError::invalid_arg(format!("invalid hunk start '{a}'")))?;
            let count = b
                .parse::<usize>()
                .map_err(|_| SandboxError::invalid_arg(format!("invalid hunk count '{b}'")))?;
            Ok((start, count))
        } else {
            let start = spec
                .parse::<usize>()
                .map_err(|_| SandboxError::invalid_arg(format!("invalid hunk start '{spec}'")))?;
            Ok((start, 1))
        }
    };

    let (old_start, old_count) = parse_range(old_part)?;
    let (_, new_count) = parse_range(new_part)?;
    if old_start == 0 && old_count > 0 {
        return Err(SandboxError::invalid_arg(format!(
            "invalid unified diff hunk range '-0,{old_count}': line numbers are 1-based"
        )));
    }
    Ok((old_start, old_count, new_count))
}

fn hunk_op_counts(h: &DiffHunk) -> (usize, usize) {
    let mut old_n = 0usize;
    let mut new_n = 0usize;
    for op in &h.ops {
        match op {
            HunkOp::Context(_) => {
                old_n += 1;
                new_n += 1;
            }
            HunkOp::Remove(_) => old_n += 1,
            HunkOp::Add(_) => new_n += 1,
        }
    }
    (old_n, new_n)
}

fn parse_unified_diff(diff: &str) -> Result<Vec<DiffHunk>> {
    if diff.len() > MAX_FS_PATCH_BYTES * 2 {
        return Err(SandboxError::invalid_arg(format!(
            "unified_diff exceeds maximum size ({} bytes)",
            MAX_FS_PATCH_BYTES * 2
        )));
    }
    let mut hunks = Vec::new();
    let mut current: Option<DiffHunk> = None;
    let mut seen_old = 0;
    let mut seen_new = 0;

    for raw_line in diff.lines() {
        if raw_line.starts_with("@@ ") {
            if let Some(h) = current.take() {
                hunks.push(h);
            }
            let (old_start, old_count, new_count) = parse_hunk_header(raw_line)?;
            seen_old = 0;
            seen_new = 0;
            current = Some(DiffHunk {
                old_start,
                old_count,
                new_count,
                ops: Vec::new(),
                old_no_newline: false,
                new_no_newline: false,
            });
            continue;
        }
        let Some(h) = current.as_mut() else {
            // Skip standard unified/git diff file headers before the first hunk.
            if raw_line.starts_with("--- ")
                || raw_line.starts_with("+++ ")
                || raw_line.starts_with("diff ")
                || raw_line.starts_with("index ")
                || raw_line.starts_with("new file mode ")
                || raw_line.starts_with("deleted file mode ")
                || raw_line.starts_with("old mode ")
                || raw_line.starts_with("new mode ")
                || raw_line.trim().is_empty()
            {
                continue;
            }
            return Err(SandboxError::invalid_arg(format!(
                "unexpected line before first unified diff hunk: '{raw_line}'"
            )));
        };

        if raw_line == r"\ No newline at end of file" {
            match h.ops.last() {
                Some(HunkOp::Remove(_)) => h.old_no_newline = true,
                Some(HunkOp::Add(_)) => h.new_no_newline = true,
                Some(HunkOp::Context(_)) => {
                    h.old_no_newline = true;
                    h.new_no_newline = true;
                }
                None => {}
            }
            continue;
        }

        if raw_line.is_empty() && seen_old == h.old_count && seen_new == h.new_count {
            // Ignore trailing blank separator lines after a completed hunk.
            continue;
        }

        let mut chars = raw_line.chars();
        let op = match chars.next() {
            Some(' ') | None => HunkOp::Context(chars.as_str().to_string()),
            Some('-') => HunkOp::Remove(chars.as_str().to_string()),
            Some('+') => HunkOp::Add(chars.as_str().to_string()),
            Some(other) => {
                return Err(SandboxError::invalid_arg(format!(
                    "unexpected unified diff line prefix '{other}' in '{raw_line}'"
                )));
            }
        };
        seen_old += usize::from(!matches!(op, HunkOp::Add(_)));
        seen_new += usize::from(!matches!(op, HunkOp::Remove(_)));
        h.ops.push(op);
    }

    if let Some(h) = current {
        hunks.push(h);
    }
    if hunks.is_empty() {
        return Err(SandboxError::invalid_arg(
            "unified_diff patch contains no @@ hunks",
        ));
    }
    for (idx, h) in hunks.iter().enumerate() {
        let (actual_old, actual_new) = hunk_op_counts(h);
        if actual_old != h.old_count || actual_new != h.new_count {
            return Err(SandboxError::invalid_arg(format!(
                "hunk[{idx}] line count mismatch: header expects -{}/+{}, body has -{actual_old}/+{actual_new}",
                h.old_count, h.new_count
            )));
        }
    }
    Ok(hunks)
}

fn apply_unified_diff(original: &str, diff: &str) -> Result<PatchApplyResult> {
    let hunks = parse_unified_diff(diff)?;
    let line_ending = if original.contains("\r\n") { "\r\n" } else { "\n" };
    let had_trailing_newline = original.ends_with('\n');
    let orig_lines: Vec<&str> = original.lines().collect();

    let mut out_lines: Vec<String> = Vec::with_capacity(orig_lines.len());
    let mut cursor = 0usize;
    let mut lines_added = 0usize;
    let mut lines_removed = 0usize;
    let mut trailing_nl_override: Option<bool> = None;

    for (h_idx, hunk) in hunks.iter().enumerate() {
        // In standard unified diff (`diff -U0`), pure insertions after line `k`
        // emit `@@ -k,0 +k+1,N @@` (so 0-based insert index is `k`); non-empty
        // hunks start at 1-based line `old_start` (0-based index `old_start - 1`).
        let target_idx = if hunk.old_count == 0 {
            hunk.old_start
        } else {
            hunk.old_start.checked_sub(1).ok_or_else(|| {
                SandboxError::invalid_arg(format!(
                    "hunk[{h_idx}] has invalid old_start=0 with old_count={}",
                    hunk.old_count
                ))
            })?
        };
        if target_idx < cursor {
            return Err(SandboxError::new(
                ErrorCode::PatchConflict,
                format!(
                    "hunk[{h_idx}] overlaps previous hunk (starts at line {}, cursor at {})",
                    hunk.old_start,
                    cursor + 1
                ),
            ));
        }
        if target_idx > orig_lines.len() {
            return Err(SandboxError::new(
                ErrorCode::PatchConflict,
                format!(
                    "hunk[{h_idx}] start line {} exceeds file length ({} lines)",
                    hunk.old_start,
                    orig_lines.len()
                ),
            ));
        }
        while cursor < target_idx {
            out_lines.push(orig_lines[cursor].to_string());
            cursor += 1;
        }

        for op in &hunk.ops {
            match op {
                HunkOp::Context(expected) => {
                    let Some(actual) = orig_lines.get(cursor) else {
                        return Err(SandboxError::new(
                            ErrorCode::PatchConflict,
                            format!(
                                "hunk[{h_idx}] context mismatch at EOF (expected '{expected}')"
                            ),
                        ));
                    };
                    if actual != expected {
                        return Err(SandboxError::new(
                            ErrorCode::PatchConflict,
                            format!(
                                "hunk[{h_idx}] context mismatch at line {}: expected '{expected}', found '{actual}'",
                                cursor + 1
                            ),
                        ));
                    }
                    out_lines.push((*actual).to_string());
                    cursor += 1;
                }
                HunkOp::Remove(expected) => {
                    let Some(actual) = orig_lines.get(cursor) else {
                        return Err(SandboxError::new(
                            ErrorCode::PatchConflict,
                            format!(
                                "hunk[{h_idx}] removal mismatch at EOF (expected '{expected}')"
                            ),
                        ));
                    };
                    if actual != expected {
                        return Err(SandboxError::new(
                            ErrorCode::PatchConflict,
                            format!(
                                "hunk[{h_idx}] removal mismatch at line {}: expected '{expected}', found '{actual}'",
                                cursor + 1
                            ),
                        ));
                    }
                    cursor += 1;
                    lines_removed += 1;
                }
                HunkOp::Add(added) => {
                    out_lines.push(added.clone());
                    lines_added += 1;
                }
            }
        }

        // If this hunk reached EOF of the original file, honor `\ No newline at end of file`.
        if cursor == orig_lines.len() {
            if hunk.new_no_newline {
                trailing_nl_override = Some(false);
            } else if hunk.old_no_newline || original.is_empty() {
                trailing_nl_override = Some(true);
            }
        }
    }

    while cursor < orig_lines.len() {
        out_lines.push(orig_lines[cursor].to_string());
        cursor += 1;
    }

    let mut updated = out_lines.join(line_ending);
    let want_trailing_nl = trailing_nl_override.unwrap_or(had_trailing_newline || original.is_empty());
    if want_trailing_nl && !out_lines.is_empty() {
        updated.push_str(line_ending);
    }
    if updated.len() > MAX_FS_PATCH_BYTES {
        return Err(SandboxError::invalid_arg(format!(
            "patched file exceeds maximum size ({MAX_FS_PATCH_BYTES} bytes)"
        )));
    }

    let (_, _, diff_preview) = build_diff_summary(original, &updated);
    Ok(PatchApplyResult {
        updated,
        hunks_applied: hunks.len(),
        replacements: lines_added.max(lines_removed),
        lines_added,
        lines_removed,
        diff_preview,
    })
}

fn line_number_at(text: &str, byte_offset: usize) -> usize {
    text[..byte_offset.min(text.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1
}

/// Computes compact line-level added/removed counts and a truncated unified-style preview.
fn build_diff_summary(before: &str, after: &str) -> (usize, usize, String) {
    if before == after {
        return (0, 0, String::new());
    }
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = after.lines().collect();

    // Trim common prefix and suffix for O(changed) preview generation.
    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut a_end = a.len();
    let mut b_end = b.len();
    while a_end > prefix && b_end > prefix && a[a_end - 1] == b[b_end - 1] {
        a_end -= 1;
        b_end -= 1;
    }

    let removed = a_end.saturating_sub(prefix);
    let added = b_end.saturating_sub(prefix);

    let ctx_before = prefix.saturating_sub(2);
    let ctx_after_a = (a_end + 2).min(a.len());
    let mut preview = format!(
        "@@ -{},{} +{},{} @@\n",
        ctx_before + 1,
        ctx_after_a.saturating_sub(ctx_before),
        ctx_before + 1,
        (b_end + (ctx_after_a - a_end)).saturating_sub(ctx_before),
    );
    for line in &a[ctx_before..prefix] {
        if preview.len() >= MAX_DIFF_PREVIEW_BYTES {
            break;
        }
        preview.push(' ');
        preview.push_str(line);
        preview.push('\n');
    }
    for line in &a[prefix..a_end] {
        if preview.len() >= MAX_DIFF_PREVIEW_BYTES {
            break;
        }
        preview.push('-');
        preview.push_str(line);
        preview.push('\n');
    }
    for line in &b[prefix..b_end] {
        if preview.len() >= MAX_DIFF_PREVIEW_BYTES {
            break;
        }
        preview.push('+');
        preview.push_str(line);
        preview.push('\n');
    }
    for line in &a[a_end..ctx_after_a] {
        if preview.len() >= MAX_DIFF_PREVIEW_BYTES {
            break;
        }
        preview.push(' ');
        preview.push_str(line);
        preview.push('\n');
    }
    if preview.len() >= MAX_DIFF_PREVIEW_BYTES {
        let mut end = MAX_DIFF_PREVIEW_BYTES;
        while end > 0 && !preview.is_char_boundary(end) {
            end -= 1;
        }
        preview.truncate(end);
        preview.push_str("\n... [diff preview truncated]\n");
    }
    (added, removed, preview)
}

/// Compiles a safe glob pattern (matching forward-slash workspace-relative paths).
pub fn compile_glob_matcher(pattern: &str) -> Result<GlobMatcher> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(SandboxError::invalid_arg(
            "glob pattern cannot be empty or contain NUL",
        ));
    }
    let normalized = trimmed
        .strip_prefix("/workspace/")
        .or_else(|| trimmed.strip_prefix("./"))
        .unwrap_or(trimmed);
    let glob = GlobBuilder::new(normalized)
        .literal_separator(true)
        .build()
        .map_err(|e| SandboxError::invalid_arg(format!("invalid glob pattern '{pattern}': {e}")))?;
    Ok(glob.compile_matcher())
}

/// Returns `true` if a workspace-relative path matches an optional grep glob filter
/// (matching either the full relative path, the base-relative path, or the basename for `*.ext` filters).
pub fn matches_grep_glob_filter(
    matcher: Option<&GlobMatcher>,
    rel_from_ws: &str,
    rel_from_base: &str,
) -> bool {
    let Some(gm) = matcher else {
        return true;
    };
    if gm.is_match(rel_from_base) || gm.is_match(rel_from_ws) {
        return true;
    }
    rel_from_ws
        .rsplit('/')
        .next()
        .is_some_and(|fname| gm.is_match(fname))
}

/// Compiles a ReDoS-bounded regex (or fixed string) for `fs_grep`.
pub fn compile_grep_regex(opts: &FsGrepOptions) -> Result<Regex> {
    if opts.pattern.is_empty() {
        return Err(SandboxError::invalid_arg("grep pattern cannot be empty"));
    }
    let raw = if opts.fixed_strings {
        regex::escape(&opts.pattern)
    } else {
        opts.pattern.clone()
    };
    RegexBuilder::new(&raw)
        .case_insensitive(opts.case_insensitive)
        .size_limit(MAX_REGEX_BYTES)
        .dfa_size_limit(MAX_REGEX_BYTES)
        .build()
        .map_err(|e| SandboxError::invalid_arg(format!("invalid grep pattern: {e}")))
}

/// Heuristic binary detection: checks the first 8 KiB for NUL bytes.
pub fn is_likely_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(8192)];
    sample.contains(&0)
}

/// Scans UTF-8 text bytes for matches and appends up to `remaining` matches to `out`.
/// Returns `true` if `out` hit the `remaining` cap before completing the file.
pub fn grep_text_bytes(
    sbx_path: &str,
    bytes: &[u8],
    regex: &Regex,
    context_before: usize,
    context_after: usize,
    max_matches: usize,
    out: &mut Vec<FsGrepMatch>,
) -> bool {
    if is_likely_binary(bytes) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let ctx_b = context_before.min(MAX_GREP_CONTEXT_LINES);
    let ctx_a = context_after.min(MAX_GREP_CONTEXT_LINES);
    let lines: Vec<&str> = text.lines().collect();

    for (idx, line) in lines.iter().enumerate() {
        if let Some(m) = regex.find(line) {
            if out.len() >= max_matches {
                return true;
            }
            let before = if ctx_b > 0 {
                let start = idx.saturating_sub(ctx_b);
                lines[start..idx].iter().map(|s| (*s).to_string()).collect()
            } else {
                Vec::new()
            };
            let after = if ctx_a > 0 {
                let end = (idx + 1 + ctx_a).min(lines.len());
                lines[idx + 1..end]
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                Vec::new()
            };
            out.push(FsGrepMatch {
                path: sbx_path.to_string(),
                line: idx + 1,
                column: m.start() + 1,
                text: (*line).to_string(),
                context_before: before,
                context_after: after,
            });
        }
    }
    false
}

/// Lightweight magic-byte + file-extension MIME type detector (zero external crates).
pub fn detect_mime_type(path: &str, bytes: &[u8]) -> Option<String> {
    // 1) Binary magic numbers take precedence over extension.
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("image/png".to_string());
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg".to_string());
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif".to_string());
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp".to_string());
    }
    if bytes.starts_with(b"%PDF-") {
        return Some("application/pdf".to_string());
    }
    if bytes.starts_with(b"SQLite format 3\0") {
        return Some("application/vnd.sqlite3".to_string());
    }
    if bytes.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        return Some("application/zip".to_string());
    }
    if bytes.starts_with(&[0x1F, 0x8B]) {
        return Some("application/gzip".to_string());
    }

    // 2) Extension-based detection for text and structured formats.
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    let mime = match ext.as_deref() {
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("pdf") => "application/pdf",
        Some("json") | Some("jsonl") => "application/json",
        Some("md") | Some("markdown") => "text/markdown",
        Some("html") | Some("htm") => "text/html",
        Some("css") => "text/css",
        Some("csv") => "text/csv",
        Some("xml") => "application/xml",
        Some("yaml") | Some("yml") => "application/yaml",
        Some("toml") => "application/toml",
        Some("py") => "text/x-python",
        Some("rs") => "text/x-rust",
        Some("ts") | Some("tsx") => "text/typescript",
        Some("js") | Some("jsx") | Some("mjs") | Some("cjs") => "text/javascript",
        Some("sh") | Some("bash") => "text/x-shellscript",
        Some("sql") => "application/sql",
        Some("txt") | Some("log") => "text/plain",
        Some("db") | Some("sqlite") | Some("sqlite3") => "application/vnd.sqlite3",
        _ => {
            if std::str::from_utf8(bytes).is_ok() && !is_likely_binary(bytes) {
                "text/plain"
            } else {
                "application/octet-stream"
            }
        }
    };
    Some(mime.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_replace_unique_and_conflict() {
        let orig = "fn main() {\n    let x = 1;\n    let y = 2;\n}\n";
        let ok = apply_workspace_patch(
            orig,
            &FsPatchSpec::SearchReplace {
                edits: vec![SearchReplaceEdit {
                    old_string: "let x = 1;".into(),
                    new_string: "let x = 42;".into(),
                    replace_all: false,
                    expected_occurrences: None,
                }],
            },
        )
        .unwrap();
        assert_eq!(ok.replacements, 1);
        assert!(ok.updated.contains("let x = 42;"));
        assert!(ok.diff_preview.contains("-    let x = 1;"));
        assert!(ok.diff_preview.contains("+    let x = 42;"));

        // Ambiguous match fails atomically with PatchConflict.
        let dup = "foo\nbar\nfoo\n";
        let err = apply_workspace_patch(
            dup,
            &FsPatchSpec::SearchReplace {
                edits: vec![SearchReplaceEdit {
                    old_string: "foo".into(),
                    new_string: "baz".into(),
                    replace_all: false,
                    expected_occurrences: None,
                }],
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::PatchConflict);

        // replace_all succeeds.
        let all = apply_workspace_patch(
            dup,
            &FsPatchSpec::SearchReplace {
                edits: vec![SearchReplaceEdit {
                    old_string: "foo".into(),
                    new_string: "baz".into(),
                    replace_all: true,
                    expected_occurrences: Some(2),
                }],
            },
        )
        .unwrap();
        assert_eq!(all.updated, "baz\nbar\nbaz\n");
        assert_eq!(all.replacements, 2);
    }

    #[test]
    fn unified_diff_multi_hunk_and_strict_context() {
        let orig = "a\nb\nc\nd\ne\nf\n";
        let diff = "--- a/f.txt\n+++ b/f.txt\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n@@ -5,2 +5,3 @@\n e\n f\n+g\n";
        let res = apply_workspace_patch(
            orig,
            &FsPatchSpec::UnifiedDiff {
                diff: diff.to_string(),
            },
        )
        .unwrap();
        assert_eq!(res.updated, "a\nB\nc\nd\ne\nf\ng\n");
        assert_eq!(res.hunks_applied, 2);
        assert_eq!(res.lines_added, 2);
        assert_eq!(res.lines_removed, 1);

        // Context mismatch rejects cleanly.
        let bad = "@@ -1,3 +1,3 @@\n a\n-WRONG\n+B\n c\n";
        let err = apply_workspace_patch(
            orig,
            &FsPatchSpec::UnifiedDiff {
                diff: bad.to_string(),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::PatchConflict);
    }

    #[test]
    fn mime_detection_prefers_magic_bytes() {
        assert_eq!(
            detect_mime_type("chart.bin", &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
            Some("image/png".to_string())
        );
        assert_eq!(
            detect_mime_type("data.db", b"SQLite format 3\0rest"),
            Some("application/vnd.sqlite3".to_string())
        );
        assert_eq!(
            detect_mime_type("main.py", b"print('hi')\n"),
            Some("text/x-python".to_string())
        );
        // Dotfiles without an extension should not misclassify as JSON.
        assert_eq!(
            detect_mime_type("/workspace/.json", b"hello\n"),
            Some("text/plain".to_string())
        );
    }

    #[test]
    fn unified_diff_pure_insertion_crlf_and_no_newline() {
        // Standard `diff -U0` insertion after line 1 (`@@ -1,0 +2,1 @@`).
        let orig = "a\nb\n";
        let diff = "@@ -1,0 +2,1 @@\n+X\n";
        let res = apply_workspace_patch(
            orig,
            &FsPatchSpec::UnifiedDiff {
                diff: diff.to_string(),
            },
        )
        .unwrap();
        assert_eq!(res.updated, "a\nX\nb\n");

        // Pure insertion at EOF (`@@ -2,0 +3,1 @@`).
        let eof_diff = "@@ -2,0 +3,1 @@\n+Z\n";
        let res_eof = apply_workspace_patch(
            orig,
            &FsPatchSpec::UnifiedDiff {
                diff: eof_diff.to_string(),
            },
        )
        .unwrap();
        assert_eq!(res_eof.updated, "a\nb\nZ\n");

        // CRLF preservation + git mode header.
        let crlf_orig = "one\r\ntwo\r\nthree\r\n";
        let crlf_diff = "diff --git a/f b/f\nold mode 100644\nnew mode 100755\n--- a/f\n+++ b/f\n@@ -2,1 +2,1 @@\n-two\n+TWO\n";
        let res_crlf = apply_workspace_patch(
            crlf_orig,
            &FsPatchSpec::UnifiedDiff {
                diff: crlf_diff.to_string(),
            },
        )
        .unwrap();
        assert_eq!(res_crlf.updated, "one\r\nTWO\r\nthree\r\n");

        // Removing trailing newline via `\ No newline at end of file`.
        let no_nl_diff = "@@ -1,2 +1,2 @@\n a\n-b\n+b\n\\ No newline at end of file\n";
        let res_no_nl = apply_workspace_patch(
            orig,
            &FsPatchSpec::UnifiedDiff {
                diff: no_nl_diff.to_string(),
            },
        )
        .unwrap();
        assert_eq!(res_no_nl.updated, "a\nb");

        let remove_eof = "@@ -2 +1,0 @@\n-b\n\\ No newline at end of file\n";
        let res_remove_eof = apply_workspace_patch(
            "a\nb",
            &FsPatchSpec::UnifiedDiff {
                diff: remove_eof.to_string(),
            },
        )
        .unwrap();
        assert_eq!(res_remove_eof.updated, "a\n");
    }

    #[test]
    fn diff_summary_utf8_truncation_never_panics_and_search_replace_oom_guard() {
        // Multi-byte CJK line exceeding MAX_DIFF_PREVIEW_BYTES must truncate on char boundary.
        let big_cjk = "中".repeat(15_000);
        let (_, _, preview) = build_diff_summary("old\n", &format!("{big_cjk}\n"));
        assert!(preview.contains("[diff preview truncated]"));

        // Pre-allocation OOM check rejects oversized replace_all expansion before allocating.
        let orig = "a".repeat(100_000);
        let huge_rep = "x".repeat(200);
        let err = apply_workspace_patch(
            &orig,
            &FsPatchSpec::SearchReplace {
                edits: vec![SearchReplaceEdit {
                    old_string: "a".into(),
                    new_string: huge_rep,
                    replace_all: true,
                    expected_occurrences: None,
                }],
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }
}
