//! Seeded, shrinking property-based test suite covering every bug fixed and every
//! hot-path optimization implemented in `rsandbox-orch`.
//!
//! Zero external dev-dependencies (`cargo test --locked` stays offline-compatible).

use axum::http::{HeaderMap, HeaderValue, header};
use base64::Engine;
use chrono::{Duration as ChronoDuration, Utc};
use rsandbox_orch::api::check_origin_and_dns_rebinding;
use rsandbox_orch::controller::redactor::SecretRedactor;
use rsandbox_orch::controller::{
    ControllerConfig, ControllerEngine, check_rw_volume_conflicts, rw_volume_prefixes_overlap,
};
use rsandbox_orch::error::OrchErrorCode;
use rsandbox_orch::kms::{KeyProvider, LocalKeyProvider};
use rsandbox_orch::mcp::{max_bytes_for_allowed_resource, type_allowed_fs_read_rules};
use rsandbox_orch::mcp_schema::is_forbidden_env_key;
use rsandbox_orch::model::{
    AuditListQuery, AuditOutcome, CreateSandboxRequest, ForkSandboxRequest, NodeCapabilities, NodeState,
    SandboxInstance, SandboxProfile, SandboxState, SandboxToolSpec, SandboxType, SessionKind,
    SessionStatus, ShutdownMode, ShutdownSandboxRequest, StartSandboxRequest, SyncStrategy,
    ToolBinding, TypeSessionMode, VolumeKind, VolumeMountRequest, WorkerHeartbeatRequest,
    WorkerRegisterRequest,
};
use rsandbox_orch::session_mgr::{PersistentSessionHandle, RingLogBuffer, SessionMeta};
use rsandbox_orch::state::{AuditEvent, StateStore};
use rsandbox_orch::ticket::TicketSigner;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::Mutex;

// ---------------- Minimal Deterministic PRNG ----------------

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.range(items.len())]
    }

    fn ascii_token(&mut self, min_len: usize, max_len: usize, alphabet: &[u8]) -> String {
        let len = min_len + self.range(max_len - min_len + 1);
        (0..len)
            .map(|_| alphabet[self.range(alphabet.len())] as char)
            .collect()
    }
}

fn dummy_sandbox(id: &str, state: SandboxState, mounts: Vec<VolumeMountRequest>) -> SandboxInstance {
    let now = Utc::now();
    SandboxInstance {
        pending_shutdown: None,
        shutdown_generation: 0,
        is_warm_provisioning: false,
        fork_pending_hibernate: false,
        requires_versioned_blobs: false,
        profile_updated_at: None,
        image_digest: None,
        id: id.to_string(),
        name: None,
        profile: "p".to_string(),
        sandbox_type: None,
        state,
        rsandbox_id: Some(format!("sbx_{id}")),
        assigned_node: Some("node-1".to_string()),
        last_node: Some("node-1".to_string()),
        lease_epoch: 1,
        sync_revision: None,
        encrypted: false,
        sync_strategy: SyncStrategy::WriteBack,
        idle_ttl_secs: 300,
        mounts,
        env: BTreeMap::new(),
        node_selector: BTreeMap::new(),
        created_at: now,
        updated_at: now,
        last_active_at: now,
        last_error: None,
        forked_from: None,
        forked_from_snapshot: None,
        has_vault_keychain: false,
    }
}

fn rw_mount(name: &str, source: &str) -> VolumeMountRequest {
    VolumeMountRequest {
        name: name.to_string(),
        kind: VolumeKind::ObjectStoreRw,
        source: source.to_string(),
        target: Some(format!("/data/{name}")),
        mode: None,
        allow_exec: false,
        plaintext: false,
    }
}

// =========================================================================
// Property 1: ORCH-BUG-13 + Wu-Manber SecretRedactor completeness & equivalence
// =========================================================================
#[test]
fn prop_secret_redactor_completeness_variants_and_no_self_corruption() {
    const SECRET_ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=?&-_\"\\";
    let mut rng = Rng::new(0x02C4_0001);

    for _ in 0..120 {
        let n_secrets = 1 + rng.range(8);
        let mut secrets = Vec::new();
        for k in 0..n_secrets {
            let key = format!("k{k}");
            let val = if k == 0 && rng.bool() {
                // Adversarial: secret literally collides with redaction marker vocabulary!
                (*rng.pick(&["keychain", "REDACTED", "REDACTED:keychain"])).to_string()
            } else {
                rng.ascii_token(6, 28, SECRET_ALPHA)
            };
            secrets.push((key, val));
        }
        let redactor = SecretRedactor::compile(&secrets);

        // Build text containing raw, JSON-escaped, percent-encoded (both safe_slash=false/true),
        // standard/URL-safe base64, AND alignment-shifted base64 (`Basic user:<secret>`)!
        let mut text = String::from("log prefix ");
        for (_, val) in &secrets {
            text.push_str(val);
            text.push(' ');
            if let Ok(jq) = serde_json::to_string(val) {
                text.push_str(&jq[1..jq.len() - 1]);
                text.push(' ');
            }
            text.push_str(&rsandbox_orch::endpoint_pool::percent_encode(val, true, false));
            text.push(' ');
            text.push_str(&rsandbox_orch::endpoint_pool::percent_encode(val, false, true));
            text.push(' ');
            text.push_str(&base64::engine::general_purpose::STANDARD.encode(val.as_bytes()));
            text.push(' ');
            text.push_str(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(val.as_bytes()));
            text.push(' ');
            if val.len() >= 11 {
                let prefix_len = 1 + rng.range(3); // tests offsets 1, 2, 0
                let pref = "u".repeat(prefix_len);
                let combined = format!("{pref}{val}");
                text.push_str(
                    &base64::engine::general_purpose::STANDARD_NO_PAD.encode(combined.as_bytes()),
                );
                text.push(' ');
            }
        }
        text.push_str("benign_tail_12345");

        redactor.redact_text(&mut text);

        // Invariant 1: No raw secret or full base64 secret remains unredacted.
        for (_, val) in &secrets {
            if val != "keychain" && val != "REDACTED" && val != "REDACTED:keychain" {
                assert!(!text.contains(val.as_str()), "raw secret leaked in {text:?}");
            }
            let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(val.as_bytes());
            assert!(!text.contains(&b64), "base64 secret leaked in {text:?}");
        }
        // Invariant 2: No corrupted nested markers like `[REDACTED:[REDACTED:`!
        assert!(
            !text.contains("[REDACTED:[REDACTED:") && !text.contains("[REDACTED:keychain:[REDACTED:"),
            "marker self-corruption detected: {text:?}"
        );
        // Invariant 3: Benign tail untouched.
        assert!(text.ends_with("benign_tail_12345"));
    }

    // FM-09 / OR-03 (1): Wrapped Base64 (`scan_wrapped_b64`) across 64-col (openssl) & 76-col
    // (GNU base64) LF/CRLF breaks with zero residual leakage for 60B secrets, medium-length
    // 32B API keys / 36B UUIDs spanning a line break, and arbitrary long secrets up to 220B!
    for case in 0..90 {
        let secret = match case % 3 {
            0 => rng.ascii_token(60, 60, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"),
            1 => rng.ascii_token(32, 36, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"),
            _ => rng.ascii_token(48, 220, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"),
        };
        let redactor = SecretRedactor::compile(&[("wrapped_tok".into(), secret.clone())]);
        // Choose a prefix length that forces medium-length (32..36B) secrets to straddle a 64/76-col break
        // while covering alignment shifts 0, 1, 2.
        let prefix_len = if secret.len() <= 36 {
            39 + rng.range(9) // 39..47 raw bytes => 52..63 B64 chars before secret -> splits across 64 & 76 cols!
        } else {
            rng.range(3)
        };
        let payload = format!("{}{secret}", "A".repeat(prefix_len));
        let b64_std = base64::engine::general_purpose::STANDARD.encode(payload.as_bytes());
        let b64_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
        // Exact interior alignment-invariant core of `secret` at shift `prefix_len % 3`:
        let lead_trim = (3 - (prefix_len % 3)) % 3;
        let core_len = ((secret.len().saturating_sub(lead_trim)) / 3) * 3;
        let secret_core_raw = &secret.as_bytes()[lead_trim..lead_trim + core_len];
        let core_std = base64::engine::general_purpose::STANDARD_NO_PAD.encode(secret_core_raw);
        let core_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_core_raw);

        for (encoded, core_b64) in [(&b64_std, &core_std), (&b64_url, &core_url)] {
            for width in [64usize, 76usize] {
                let sep = if rng.bool() { "\n" } else { "\r\n" };
                let wrapped = encoded
                    .as_bytes()
                    .chunks(width)
                    .map(|c| std::str::from_utf8(c).unwrap())
                    .collect::<Vec<_>>()
                    .join(sep);
                let mut text = format!("begin\n{wrapped}\nend");
                redactor.redact_text(&mut text);
                assert!(
                    text.contains("[REDACTED:keychain:wrapped_tok]"),
                    "case={case} len={} width={width} failed to redact wrapped base64",
                    secret.len()
                );
                // Strip line breaks from the redacted output and verify ZERO contiguous >=12-char
                // slice of the secret's Base64 core survived across the wrap boundary!
                let folded_out: String = text.chars().filter(|&c| c != '\n' && c != '\r').collect();
                for win in core_b64.as_bytes().chunks(12) {
                    if win.len() == 12 {
                        let frag = std::str::from_utf8(win).unwrap();
                        assert!(
                            !folded_out.contains(frag),
                            "case={case} len={} width={width} leaked wrapped base64 fragment '{frag}'",
                            secret.len()
                        );
                    }
                }
            }
        }
    }

    // FM-09 / OR-03 (1b): Zero false positives on shared PEM/JWT headers (plain AND wrapped Base64)!
    {
        let pem_secret = "-----BEGIN PRIVATE KEY-----\nSECRET_KEY_BODY_ALPHA_99999999999999999999999999999999";
        let jwt_secret = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJTRUNSRVRfOTk5OTk5OTk5OSJ9.SIG_SECRET";
        let redactor = SecretRedactor::compile(&[
            ("pem".into(), pem_secret.into()),
            ("jwt".into(), jwt_secret.into()),
        ]);
        let benign_pem = "-----BEGIN PRIVATE KEY-----\nPUBLIC_OR_OTHER_BODY_00000000000000000000000000000000";
        let benign_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJQVUJMSUNfMTIzNDUifQ.OTHER_SIG";
        let benign_pem_b64 = base64::engine::general_purpose::STANDARD
            .encode(benign_pem.as_bytes())
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let benign_jwt_b64 = base64::engine::general_purpose::STANDARD
            .encode(benign_jwt.as_bytes())
            .as_bytes()
            .chunks(76)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        for sample in [benign_pem, benign_jwt, &benign_pem_b64, &benign_jwt_b64] {
            let mut out = sample.to_string();
            redactor.redact_text(&mut out);
            assert_eq!(
                out, sample,
                "shared PEM/JWT prefix caused false-positive redaction!"
            );
        }
    }

    // FM-09 / OR-03 (2): Pure-numeric secrets in `serde_json::Value::Number` MUST be redacted!
    for _ in 0..40 {
        let num_str = rng.ascii_token(6, 15, b"123456789");
        let num_val: u64 = num_str.parse().unwrap();
        let redactor = SecretRedactor::compile(&[("pin_code".into(), num_str.clone())]);
        let mut v = json!({
            "pin": num_val,
            "nested": [num_val, 42],
            "other": num_val.saturating_add(1),
        });
        redactor.redact_json(&mut v);
        assert_eq!(v["pin"], json!("[REDACTED:keychain:pin_code]"));
        assert_eq!(v["nested"][0], json!("[REDACTED:keychain:pin_code]"));
        assert_eq!(v["nested"][1], json!(42));
    }

    // PE-06 (3): Direct linear scan fast path (<= 4 needles) ≡ Wu-Manber (> 4 needles)!
    for _ in 0..80 {
        let s1 = rng.ascii_token(5, 10, b"abcdef012345");
        let s2 = format!("{}{}", &s1[..3], rng.ascii_token(3, 6, b"abcdef012345"));
        let small_pairs = vec![("k1".into(), s1.clone()), ("k2".into(), s2.clone())];
        let mut big_pairs = small_pairs.clone();
        for pad in 0..6 {
            big_pairs.push((format!("pad{pad}"), format!("ZZZZ_UNUSED_PAD_{pad}_XXXX")));
        }
        let small = SecretRedactor::compile(&small_pairs);
        let big = SecretRedactor::compile(&big_pairs);
        let mut haystack = String::new();
        for _ in 0..16 {
            match rng.range(4) {
                0 => haystack.push_str(&s1),
                1 => haystack.push_str(&s2),
                2 => haystack.push_str(&s1[..3]),
                _ => haystack.push_str(&rng.ascii_token(2, 8, b"ghijkl6789 ")),
            }
        }
        let mut out_small = haystack.clone();
        let mut out_big = haystack;
        small.redact_text(&mut out_small);
        big.redact_text(&mut out_big);
        assert_eq!(
            out_small, out_big,
            "direct-scan fast path diverged from Wu-Manber shift-table matcher"
        );
    }
}

// =========================================================================
// Property 2: `StateStore::list_audit_events` BMH fast path ≡ naive oracle
// =========================================================================
#[test]
fn prop_state_store_audit_filter_fast_path_matches_naive() {
    let mut rng = Rng::new(0x02C4_0002);
    let tmp = TempDir::new().unwrap();
    let store = StateStore::new(tmp.path()).unwrap();

    let sbxs = ["orch_a", "orch_b", "orch_special_1", "orch_quote\"x"];
    let nodes = ["worker-1", "worker-2", "worker-3"];
    let kinds = ["sandbox.exec", "sandbox.create", "node.drain", "sandbox.fork"];
    let actors = ["api-token", "oidc:alice@example.com", "oidc:bob@example.com"];
    let base_ts = Utc::now() - ChronoDuration::seconds(1000);

    let mut all_events = Vec::new();
    let mut lines = Vec::new();
    for i in 0..400usize {
        let ev = AuditEvent {
            outcome: *rng.pick(&[AuditOutcome::Success, AuditOutcome::Failure, AuditOutcome::Unknown]),
            timestamp: base_ts + ChronoDuration::seconds(i as i64),
            kind: (*rng.pick(&kinds)).to_string(),
            actor: if rng.range(4) == 0 {
                None
            } else {
                Some((*rng.pick(&actors)).to_string())
            },
            sandbox_id: if rng.range(5) == 0 {
                None
            } else {
                Some((*rng.pick(&sbxs)).to_string())
            },
            node_id: if rng.range(5) == 0 {
                None
            } else {
                Some((*rng.pick(&nodes)).to_string())
            },
            // Intentionally put another sandbox id inside `detail` to stress false-positive prefilter hits!
            detail: format!("ref={} step={i}", rng.pick(&sbxs)),
        };
        lines.push(serde_json::to_string(&ev).unwrap());
        all_events.push(ev);
    }
    store.append_events_lines(&lines);

    for _ in 0..150 {
        let filter_sbx = if rng.bool() {
            Some((*rng.pick(&sbxs)).to_string())
        } else {
            None
        };
        let filter_node = if rng.bool() {
            Some((*rng.pick(&nodes)).to_string())
        } else {
            None
        };
        let filter_kind = if rng.bool() {
            Some((*rng.pick(&kinds)).to_string())
        } else {
            None
        };
        let limit = 1 + rng.range(30);
        let before_ts = if rng.bool() {
            Some(base_ts + ChronoDuration::seconds(rng.range(420) as i64))
        } else {
            None
        };

        let filter_actor = if rng.bool() {
            Some((*rng.pick(&actors)).to_string())
        } else {
            None
        };
        let since_ts = rng.bool().then(|| base_ts + ChronoDuration::seconds(rng.range(420) as i64));
        let outcome = rng.bool().then(|| *rng.pick(&[AuditOutcome::Success, AuditOutcome::Failure, AuditOutcome::Unknown]));
        let q = AuditListQuery {
            since_ts, outcome,
            sandbox_id: filter_sbx.clone(),
            node_id: filter_node.clone(),
            kind: filter_kind.clone(),
            actor: filter_actor.clone(),
            limit: Some(limit),
            before_ts,
        };
        let got = store.list_audit_events(&q, "ctrl-p").unwrap();

        // Naive reference oracle over `all_events` in reverse order
        let mut exp = Vec::new();
        let mut exp_more = false;
        for ev in all_events.iter().rev() {
            if since_ts.is_some_and(|ts| ev.timestamp < ts)
                || outcome.is_some_and(|o| ev.outcome != o)
                || filter_actor.as_deref().is_some_and(|a| ev.actor.as_deref() != Some(a))
            {
                continue;
            }
            if let Some(ts) = before_ts
                && ev.timestamp >= ts
            {
                continue;
            }
            if let Some(ref s) = filter_sbx
                && ev.sandbox_id.as_deref() != Some(s.as_str())
            {
                continue;
            }
            if let Some(ref n) = filter_node
                && ev.node_id.as_deref() != Some(n.as_str())
            {
                continue;
            }
            if let Some(ref k) = filter_kind
                && ev.kind != *k
            {
                continue;
            }
            if exp.len() >= limit {
                exp_more = true;
                break;
            }
            exp.push(ev);
        }

        assert_eq!(got.has_more, exp_more, "has_more mismatch for q={q:?}");
        assert_eq!(got.events.len(), exp.len(), "len mismatch for q={q:?}");
        for (g, e) in got.events.iter().zip(exp.iter()) {
            assert_eq!(g.timestamp, e.timestamp);
            assert_eq!(g.kind, e.kind);
            assert_eq!(g.sandbox_id, e.sandbox_id);
            assert_eq!(g.node_id, e.node_id);
            assert_eq!(g.detail, e.detail);
        }
    }
}

// =========================================================================
// Property 3: ORCH-BUG-4 — MCP resources respects subpaths, template, enum & cap
// =========================================================================
#[test]
fn prop_mcp_resources_respects_subpaths_template_enum_and_max_bytes() {
    let mut rng = Rng::new(0x02C4_0003);
    for _ in 0..200 {
        let allow_subpaths = rng.bool();
        let has_enum = rng.bool();
        let has_const = rng.bool();
        let restricted_tpl = rng.bool();
        let max_bytes = 64 + rng.range(16_384);
        let base_dir = (*rng.pick(&["/workspace", "/workspace/public", "/workspace/reports"]))
            .to_string();
        let path_template = if restricted_tpl {
            (*rng.pick(&[
                "/workspace/public/{{name}}.md",
                "/workspace/fixed.txt",
                "/workspace/prefix_{{name}}",
            ]))
            .to_string()
        } else {
            format!("{base_dir}/{{{{path}}}}")
        };

        let mut prop_obj = serde_json::Map::new();
        prop_obj.insert("type".into(), json!("string"));
        if has_enum {
            prop_obj.insert("enum".into(), json!(["only_this.txt"]));
        }
        if has_const {
            prop_obj.insert("const".into(), json!("only_this.txt"));
        }
        let stype = SandboxType {
            name: "t".into(),
            description: String::new(),
            profile: "p".into(),
            session_mode: TypeSessionMode::Stateful,
            default_mounts: Vec::new(),
            tools: vec![SandboxToolSpec {
                name: "read".into(),
                description: String::new(),
                input_schema: json!({
                    "type": "object",
                    "properties": { "path": prop_obj },
                    "required": ["path"]
                }),
                binding: ToolBinding::FsRead {
                    base_dir: base_dir.clone(),
                    path_template,
                    max_bytes,
                    allow_subpaths,
                    multimodal: false,
                },
            }],
            updated_at: Utc::now(),
        };

        let rules = type_allowed_fs_read_rules(&stype);
        let should_allow = allow_subpaths && !restricted_tpl && !has_enum && !has_const;
        if should_allow {
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0], (base_dir.clone(), max_bytes));
            let file_inside = format!("{base_dir}/sub/doc.txt");
            assert_eq!(
                max_bytes_for_allowed_resource(&file_inside, &rules),
                Some(max_bytes)
            );
            // Sibling prefix boundary (`/workspace/public_secret/x` must NOT match `/workspace/public`)
            if base_dir != "/workspace" {
                let sibling = format!("{base_dir}_secret/x.txt");
                assert_eq!(max_bytes_for_allowed_resource(&sibling, &rules), None);
            }
        } else {
            assert!(
                rules.is_empty(),
                "restricted FsRead (subpaths={allow_subpaths}, tpl_restricted={restricted_tpl}, enum={has_enum}, const={has_const}) must NOT grant resource base access"
            );
        }
    }
}

// =========================================================================
// Property 4: ORCH-BUG-22 — `FORBIDDEN_ENV_KEYS` blocks hijack vars case-insensitively
// =========================================================================
#[test]
fn prop_mcp_forbidden_env_keys_case_insensitive_blocking() {
    let mut rng = Rng::new(0x02C4_0004);
    let hijack_vars = [
        "HOME",
        "ZDOTDIR",
        "XDG_CONFIG_HOME",
        "PROMPT_COMMAND",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "PERL5DB",
        "MALLOC_CONF",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "RSANDBOX_MASTER_KEY",
    ];
    for _ in 0..300 {
        let base = *rng.pick(&hijack_vars);
        let randomized_case: String = base
            .chars()
            .map(|c| {
                if rng.bool() {
                    c.to_ascii_lowercase()
                } else {
                    c.to_ascii_uppercase()
                }
            })
            .collect();
        assert!(
            is_forbidden_env_key(&randomized_case),
            "'{randomized_case}' must be forbidden"
        );
    }
    assert!(!is_forbidden_env_key("APP_MODE"));
    assert!(!is_forbidden_env_key("LOG_LEVEL"));
}

// =========================================================================
// Property 5: ORCH-BUG-6 — Cross-sandbox `ObjectStoreRw` prefix exclusion
// =========================================================================
#[test]
fn prop_rw_volume_cross_sandbox_prefix_exclusion() {
    let mut rng = Rng::new(0x02C4_0005);
    let active_states = [
        SandboxState::Running,
        SandboxState::Provisioning,
        SandboxState::Migrating,
        SandboxState::Hibernating,
        SandboxState::Stopping,
        SandboxState::Terminating,
        SandboxState::WarmPooled,
    ];
    let inactive_states = [
        SandboxState::Created,
        SandboxState::Hibernated,
        SandboxState::Stopped,
        SandboxState::Failed,
        SandboxState::Terminated,
    ];

    // Reflexive & symmetric prefix overlap invariants (including FM-10.2 empty root prefix `""`)
    let prefixes = ["", "vol/a", "vol/a/", "/vol/a/sub", "vol/ab", "other/x"];
    for a in prefixes {
        assert!(rw_volume_prefixes_overlap(a, a));
        for b in prefixes {
            assert_eq!(
                rw_volume_prefixes_overlap(a, b),
                rw_volume_prefixes_overlap(b, a)
            );
        }
    }
    assert!(rw_volume_prefixes_overlap("", "vol/a"));
    assert!(rw_volume_prefixes_overlap("vol/a", ""));
    assert!(rw_volume_prefixes_overlap("vol/a", "vol/a/sub"));
    assert!(!rw_volume_prefixes_overlap("vol/a", "vol/ab"));

    // OR-02 / FM-04: `Failed` sandbox with an assigned node OR pending shutdown MUST STILL block
    // overlapping RW volume mounts; only a cleanly detached `Failed` sandbox does not conflict!
    let mut failed_detached = dummy_sandbox("sbx_f_detached", SandboxState::Failed, vec![rw_mount("v", "team/repo")]);
    failed_detached.assigned_node = None;
    failed_detached.pending_shutdown = None;
    assert!(check_rw_volume_conflicts(&[rw_mount("v", "team/repo/sub")], &[failed_detached], None).is_ok());

    let mut failed_assigned = dummy_sandbox("sbx_f_assigned", SandboxState::Failed, vec![rw_mount("v", "team/repo")]);
    failed_assigned.assigned_node = Some("node-1".into());
    failed_assigned.pending_shutdown = None;
    assert_eq!(
        check_rw_volume_conflicts(&[rw_mount("v", "team/repo/sub")], &[failed_assigned], None)
            .unwrap_err()
            .code,
        OrchErrorCode::Conflict
    );

    let mut failed_pending_sd = dummy_sandbox("sbx_f_sd", SandboxState::Failed, vec![rw_mount("v", "team/repo")]);
    failed_pending_sd.assigned_node = None;
    failed_pending_sd.pending_shutdown = Some(ShutdownSandboxRequest {
        mode: ShutdownMode::Stop,
        grace_ms: 5000,
        keep_remote: false,
    });
    assert_eq!(
        check_rw_volume_conflicts(&[rw_mount("v", "team/repo/sub")], &[failed_pending_sd], None)
            .unwrap_err()
            .code,
        OrchErrorCode::Conflict
    );

    for _ in 0..200 {
        let base = format!("team_{}/repo", rng.range(10));
        let candidate_src = match rng.range(4) {
            0 => base.clone(),
            1 => format!("{base}/nested"),
            2 => format!("/{base}/"),
            _ => format!("{base}_disjoint"),
        };
        let overlaps = rw_volume_prefixes_overlap(&base, &candidate_src);

        let is_active = rng.bool();
        let st = if is_active {
            *rng.pick(&active_states)
        } else {
            *rng.pick(&inactive_states)
        };
        let mut sbx_existing = dummy_sandbox("sbx_existing", st, vec![rw_mount("v", &base)]);
        if !is_active {
            sbx_existing.assigned_node = None;
            sbx_existing.pending_shutdown = None;
        }
        let existing = vec![sbx_existing];
        let req_mounts = vec![rw_mount("v", &candidate_src)];

        let res = check_rw_volume_conflicts(&req_mounts, &existing, None);
        if is_active && overlaps {
            assert_eq!(res.unwrap_err().code, OrchErrorCode::Conflict);
        } else {
            assert!(res.is_ok(), "unexpected conflict: base={base} cand={candidate_src} st={st:?}");
        }
        // Self-exclusion always succeeds (same sandbox waking/restarting itself).
        assert!(check_rw_volume_conflicts(&req_mounts, &existing, Some("sbx_existing")).is_ok());
    }
}

// =========================================================================
// Property 6: ORCH-BUG-10, 7, 11, 14, 5 — Controller state-machine invariants
// =========================================================================
#[tokio::test]
async fn prop_controller_uncordon_heartbeat_pin_warm_claim_and_fork_profile() {
    let tmp = TempDir::new().unwrap();
    let cfg = ControllerConfig {
        state_dir: tmp.path().join("ctrl"),
        store_url: None,
        s3_endpoint: None,
        s3_region: "us-east-1".into(),
        s3_access_key: None,
        s3_secret_key: None,
        s3_path_style: false,
        api_token: Some("tok".into()),
        mcp_token: None,
        cluster_token: "ctok".into(),
        node_timeout_secs: 30,
        standalone_direct_url: None,
        max_running_sandboxes: None,
        default_idle_ttl_secs: None,
        database_url: None,
        db_max_connections: 4,
        controller_id: Some("ctrl-prop".into()),
        controller_lease_ttl_secs: 15,
    };
    let ctrl = ControllerEngine::new(cfg, Arc::new(LocalKeyProvider::default()), None).unwrap();

    // Register two nodes (node-a Ready, node-b Ready)
    for nid in ["node-a", "node-b"] {
        ctrl.register_node(WorkerRegisterRequest {
            node_id: nid.into(),
            rpc_url: format!("http://127.0.0.1:{}", if nid == "node-a" { 19001 } else { 19002 }),
            direct_url: None,
            capabilities: NodeCapabilities {
                worker_protocol: 2,
                os: "macos".into(),
                arch: "aarch64".into(),
                linux_namespaces: false,
                rootless_overlay: false,
                cgroup_v2: false,
                cgroup_controllers: Vec::new(),
                fs_create_new: true,
                versioned_object_blobs: true,
            },
            max_sandboxes: 8,
            cache_budget_bytes: 1024 * 1024 * 1024,
            labels: BTreeMap::new(),
            images: vec!["tiny".into()],
            image_digests: BTreeMap::new(), // digestless image!
        })
        .await
        .unwrap();
    }

    // 1) ORCH-BUG-10: Uncordoning an Offline node MUST fail with 409 Conflict!
    {
        let mut st = ctrl.local_state().write().await;
        st.nodes.get_mut("node-b").unwrap().state = NodeState::Offline;
    }
    let err = ctrl.uncordon_node("node-b").await.unwrap_err();
    assert_eq!(err.code, OrchErrorCode::Conflict);
    // Restore node-b to Draining -> uncordon succeeds -> Ready!
    {
        let mut st = ctrl.local_state().write().await;
        st.nodes.get_mut("node-b").unwrap().state = NodeState::Draining;
    }
    let rec = ctrl.uncordon_node("node-b").await.unwrap();
    assert_eq!(rec.state, NodeState::Ready);

    // 2) ORCH-BUG-7: Heartbeat MUST preserve `SandboxState::Terminating` leases!
    {
        let mut st = ctrl.local_state().write().await;
        let mut term_sbx = dummy_sandbox("sbx_term", SandboxState::Terminating, Vec::new());
        term_sbx.assigned_node = Some("node-a".into());
        term_sbx.lease_epoch = 7;
        st.sandboxes.insert("sbx_term".into(), term_sbx);
    }
    let hb = ctrl
        .heartbeat_node(WorkerHeartbeatRequest {
            node_id: "node-a".into(),
            active_sandboxes: 1,
            cache_used_bytes: 0,
            images: vec!["tiny".into()],
            image_digests: BTreeMap::new(),
            cached_sandboxes: Vec::new(),
            cached_datasets: Vec::new(),
            held_leases: BTreeMap::from([("sbx_term".to_string(), 7u64)]),
            lease_activity: BTreeMap::new(),
            busy_sandboxes: Vec::new(),
            observed_at: Some(Utc::now()),
        })
        .await
        .unwrap();
    assert_eq!(
        hb.valid_leases.get("sbx_term"),
        Some(&7),
        "Terminating sandbox lease MUST stay in valid_leases until worker completes teardown"
    );

    // 3) ORCH-BUG-11: Local-only Failed/Stopped sandbox with rsandbox_id is pinned to its node
    //    and MUST reject a conflicting `target_node`!
    let prof_a: SandboxProfile = serde_json::from_value(json!({
        "name": "prof-a",
        "image": "tiny",
        "min_warm_pool": 1
    }))
    .unwrap();
    let prof_b: SandboxProfile = serde_json::from_value(json!({
        "name": "prof-b",
        "image": "tiny"
    }))
    .unwrap();
    ctrl.upsert_profile(prof_a.clone()).await.unwrap();
    ctrl.upsert_profile(prof_b).await.unwrap();

    for st_kind in [SandboxState::Stopped, SandboxState::Failed] {
        let id = format!("sbx_pin_{st_kind:?}");
        {
            let mut st = ctrl.local_state().write().await;
            let mut s = dummy_sandbox(&id, st_kind, Vec::new());
            s.profile = "prof-a".into();
            s.assigned_node = if st_kind == SandboxState::Stopped {
                Some("node-a".into())
            } else {
                None
            };
            s.last_node = Some("node-a".into());
            s.rsandbox_id = Some("sbx_local123456".into());
            st.sandboxes.insert(id.clone(), s);
        }
        let err = ctrl
            .start_sandbox(
                &id,
                StartSandboxRequest {
                    mounts: None,
                    target_node: Some("node-b".into()),
                    require_linux_exec: false,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            OrchErrorCode::Conflict,
            "local-only {st_kind:?} sandbox must reject conflicting target_node"
        );
    }

    // 4) ORCH-BUG-14: WarmPooled slot for digestless image (`image_digest: None`) IS claimed!
    let prof_a_fresh = ctrl.get_profile("prof-a").await.unwrap();
    {
        let mut st = ctrl.local_state().write().await;
        let mut warm = dummy_sandbox("sbx_warm_nodigest", SandboxState::WarmPooled, Vec::new());
        warm.profile = "prof-a".into();
        warm.profile_updated_at = Some(prof_a_fresh.updated_at);
        warm.assigned_node = Some("node-a".into());
        warm.image_digest = None;
        st.sandboxes.insert("sbx_warm_nodigest".into(), warm);
    }
    let claimed = ctrl
        .create_sandbox(
            CreateSandboxRequest {
                name: None,
                profile: "prof-a".into(),
                sandbox_type: None,
                mounts: Vec::new(),
                env: BTreeMap::new(),
                node_selector: BTreeMap::new(),
                idle_ttl_secs: None,
                auto_start: true,
                require_linux_exec: false,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        claimed.id, "sbx_warm_nodigest",
        "warm pool slot for digestless image must be claimable!"
    );

    // 5) ORCH-BUG-5: Fork with explicit mismatched `profile` and inherited `sandbox_type` MUST fail!
    let stype = SandboxType {
        name: "typed-a".into(),
        description: String::new(),
        profile: "prof-a".into(),
        session_mode: TypeSessionMode::Stateful,
        default_mounts: Vec::new(),
        tools: Vec::new(),
        updated_at: Utc::now(),
    };
    ctrl.upsert_type(stype).await.unwrap();
    {
        let mut st = ctrl.local_state().write().await;
        let mut typed_src = dummy_sandbox("sbx_typed_src", SandboxState::Running, Vec::new());
        typed_src.profile = "prof-a".into();
        typed_src.sandbox_type = Some("typed-a".into());
        st.sandboxes.insert("sbx_typed_src".into(), typed_src);
    }
    let fork_err = ctrl
        .fork_sandbox(
            "sbx_typed_src",
            ForkSandboxRequest {
                name: None,
                profile: Some("prof-b".into()),
                sandbox_type: None,
                from_snapshot: None,
                copy_keychain: false,
                mounts: None,
                env: BTreeMap::new(),
                node_selector: BTreeMap::new(),
                idle_ttl_secs: None,
                start: true,
                require_linux_exec: false,
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(
        fork_err.code,
        OrchErrorCode::BadRequest,
        "fork with mismatched profile + inherited sandbox_type must be rejected"
    );

    // 6) FM-08: Internal warm-pool placeholder (`is_warm_provisioning == true`) MUST NOT be
    //    hijackable by an external `start_sandbox` call!
    {
        let mut st = ctrl.local_state().write().await;
        let mut warm_ph = dummy_sandbox("sbx_warm_ph", SandboxState::Created, Vec::new());
        warm_ph.profile = "prof-a".into();
        warm_ph.is_warm_provisioning = true;
        warm_ph.assigned_node = None;
        warm_ph.rsandbox_id = None;
        st.sandboxes.insert("sbx_warm_ph".into(), warm_ph);
    }
    let warm_start_err = ctrl
        .start_sandbox(
            "sbx_warm_ph",
            StartSandboxRequest {
                mounts: None,
                target_node: None,
                require_linux_exec: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        warm_start_err.code,
        OrchErrorCode::Conflict,
        "FM-08: external start_sandbox must not hijack an internal warm-pool placeholder"
    );

    // 7) OR-12: Cordoned (`Draining`) node that goes `Offline` and later recovers via
    //    `heartbeat_node` or `register_node` MUST remain `Draining` until explicit `uncordon_node`!
    {
        let mut st = ctrl.local_state().write().await;
        let nb = st.nodes.get_mut("node-b").unwrap();
        nb.state = NodeState::Offline;
        nb.cordoned = true;
    }
    let _ = ctrl
        .heartbeat_node(WorkerHeartbeatRequest {
            node_id: "node-b".into(),
            active_sandboxes: 0,
            cache_used_bytes: 0,
            images: vec!["tiny".into()],
            image_digests: BTreeMap::new(),
            cached_sandboxes: Vec::new(),
            cached_datasets: Vec::new(),
            held_leases: BTreeMap::new(),
            lease_activity: BTreeMap::new(),
            busy_sandboxes: Vec::new(),
            observed_at: Some(Utc::now()),
        })
        .await
        .unwrap();
    {
        let st = ctrl.local_state().read().await;
        let nb = st.nodes.get("node-b").unwrap();
        assert_eq!(
            nb.state,
            NodeState::Draining,
            "OR-12: cordoned Offline node must recover to Draining (not Ready) on heartbeat"
        );
        assert!(nb.cordoned);
    }
    // Also verify `register_node` after `Offline` preserves `Draining` + `cordoned == true`!
    {
        let mut st = ctrl.local_state().write().await;
        st.nodes.get_mut("node-b").unwrap().state = NodeState::Offline;
    }
    let rereg = ctrl
        .register_node(WorkerRegisterRequest {
            node_id: "node-b".into(),
            rpc_url: "http://127.0.0.1:19002".into(),
            direct_url: None,
            capabilities: NodeCapabilities {
                worker_protocol: 2,
                os: "macos".into(),
                arch: "aarch64".into(),
                linux_namespaces: false,
                rootless_overlay: false,
                cgroup_v2: false,
                cgroup_controllers: Vec::new(),
                fs_create_new: true,
                versioned_object_blobs: true,
            },
            max_sandboxes: 8,
            cache_budget_bytes: 1024 * 1024 * 1024,
            labels: BTreeMap::new(),
            images: vec!["tiny".into()],
            image_digests: BTreeMap::new(),
        })
        .await
        .unwrap();
    assert_eq!(
        rereg.state,
        NodeState::Draining,
        "OR-12: cordoned Offline node must remain Draining on register_node"
    );
    assert!(rereg.cordoned);
    let uncordoned = ctrl.uncordon_node("node-b").await.unwrap();
    assert_eq!(uncordoned.state, NodeState::Ready);
    assert!(!uncordoned.cordoned);
}

// =========================================================================
// Property 7: ORCH-BUG-19 — KMS key loading matches crypto.rs & enforces cap
// =========================================================================
#[test]
fn prop_kms_key_loading_preserves_spaces_strips_crlf_and_caps_size() {
    let mut rng = Rng::new(0x02C4_0007);
    let tmp = TempDir::new().unwrap();

    // Preserves leading/trailing spaces (matching `rsandbox::crypto::Kek`), strips only trailing \r/\n.
    for i in 0..60 {
        let core = format!("  key-{}  ", rng.ascii_token(8, 24, b"abcdef0123456789 "));
        let with_eol = format!("{core}\r\n\n");
        let p = tmp.path().join(format!("k_{i}.key"));
        fs::write(&p, with_eol.as_bytes()).unwrap();

        let from_file = LocalKeyProvider::from_sources(Some(&p), None)
            .unwrap()
            .resolve_raw_key(None)
            .unwrap()
            .unwrap();
        let from_env = LocalKeyProvider::from_sources(None, Some(&with_eol))
            .unwrap()
            .resolve_raw_key(None)
            .unwrap()
            .unwrap();
        assert_eq!(from_file.as_slice(), core.as_bytes());
        assert_eq!(from_env.as_slice(), core.as_bytes());
    }

    // Oversized key file (> 64 KiB) MUST be rejected!
    let big = tmp.path().join("huge.key");
    fs::write(&big, vec![b'A'; 65 * 1024]).unwrap();
    assert_eq!(
        LocalKeyProvider::from_sources(Some(&big), None)
            .err()
            .unwrap()
            .code,
        OrchErrorCode::BadRequest
    );

    // Directory path as --key-file MUST be rejected!
    assert_eq!(
        LocalKeyProvider::from_sources(Some(tmp.path()), None)
            .err()
            .unwrap()
            .code,
        OrchErrorCode::BadRequest
    );
}

// =========================================================================
// Property 8: ORCH-BUG-12 — HTTP/1.0 missing `Host` rejected on unauth loopback
// =========================================================================
#[test]
fn prop_http10_missing_host_and_non_loopback_host_rejected() {
    let mut rng = Rng::new(0x02C4_0008);

    // Missing Host on unauthenticated endpoint MUST fail closed with Forbidden!
    let empty_headers = HeaderMap::new();
    let err = check_origin_and_dns_rebinding(&empty_headers, false, true).unwrap_err();
    assert_eq!(err.code, OrchErrorCode::Forbidden);
    // Authenticated endpoint allows missing Host.
    assert!(check_origin_and_dns_rebinding(&empty_headers, false, false).is_ok());

    let loopback_hosts = [
        "127.0.0.1",
        "127.0.0.1:8080",
        "localhost",
        "localhost:3000",
        "[::1]",
        "[::1]:8080",
    ];
    let evil_hosts = [
        "evil.com",
        "127.0.0.1.evil.com",
        "localhost.attacker.io:8080",
        "192.168.1.1:8080",
        "0.0.0.0:8080",
    ];
    for _ in 0..100 {
        let mut ok_h = HeaderMap::new();
        ok_h.insert(
            header::HOST,
            HeaderValue::from_str(rng.pick::<&str>(&loopback_hosts)).unwrap(),
        );
        assert!(check_origin_and_dns_rebinding(&ok_h, false, true).is_ok());

        let mut bad_h = HeaderMap::new();
        bad_h.insert(
            header::HOST,
            HeaderValue::from_str(rng.pick::<&str>(&evil_hosts)).unwrap(),
        );
        assert_eq!(
            check_origin_and_dns_rebinding(&bad_h, false, true)
                .unwrap_err()
                .code,
            OrchErrorCode::Forbidden
        );

        // Multiple Host headers (even both loopback) MUST fail closed!
        let mut dup_h = HeaderMap::new();
        dup_h.append(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
        dup_h.append(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
        assert_eq!(
            check_origin_and_dns_rebinding(&dup_h, false, true)
                .unwrap_err()
                .code,
            OrchErrorCode::Forbidden
        );
    }
}

// =========================================================================
// Property 9: Ticket domain separation (Direct vs PTY) & tamper rejection
// =========================================================================
#[test]
fn prop_ticket_domain_separation_and_tamper_rejection() {
    let mut rng = Rng::new(0x02C4_0009);
    let signer = TicketSigner::new("cluster-secret-key-for-props");
    let other_signer = TicketSigner::new("different-cluster-secret-key");

    for _ in 0..150 {
        let sbx_id = format!("orch_{}", rng.ascii_token(8, 12, b"abcdef0123456789"));
        let rsbx_id = format!("sbx_{}", rng.ascii_token(8, 12, b"abcdef0123456789"));
        let node_id = format!("worker-{}", rng.range(16));
        let epoch = 1 + (rng.next_u64() % 10_000);
        let (direct_tok, _) = signer
            .sign(&sbx_id, &rsbx_id, &node_id, epoch, 300)
            .unwrap();
        let (pty_tok, _) = signer
            .sign_pty(&sbx_id, &rsbx_id, &node_id, epoch, 60)
            .unwrap();

        // Valid verification succeeds
        assert_eq!(signer.verify(&direct_tok).unwrap().sandbox_id, sbx_id);
        assert_eq!(signer.verify_pty(&pty_tok).unwrap().sandbox_id, sbx_id);

        // Strict cross-domain separation: PTY ticket cannot authenticate Direct API and vice versa!
        assert!(signer.verify(&pty_tok).is_err());
        assert!(signer.verify_pty(&direct_tok).is_err());

        // Wrong signing secret always fails
        assert!(other_signer.verify(&direct_tok).is_err());
        assert!(other_signer.verify_pty(&pty_tok).is_err());

        // Single-character mutation in token always fails
        let mut bytes = direct_tok.into_bytes();
        let idx = rng.range(bytes.len());
        bytes[idx] = if bytes[idx] == b'a' { b'b' } else { b'a' };
        let tampered = String::from_utf8(bytes).unwrap();
        assert!(signer.verify(&tampered).is_err());
    }
}

// =========================================================================
// Property 10: `RingLogBuffer::snapshot` O(1) indexing ≡ naive filter oracle
// =========================================================================
#[test]
fn prop_ring_log_buffer_snapshot_matches_naive_filter() {
    let mut rng = Rng::new(0x02C4_0010);
    let mut ring = RingLogBuffer::default();
    let mut history: Vec<(u64, String)> = Vec::new();
    let mut seq = 1u64;

    for _ in 0..300 {
        let pushes = 1 + rng.range(25);
        for _ in 0..pushes {
            let line = format!("msg-{}-{}", seq, rng.ascii_token(4, 30, b"abcdef0123456789 "));
            ring.push("stdout", line.clone());
            history.push((seq, line));
            seq += 1;
        }
        let tail = if rng.bool() { Some(1 + rng.range(80)) } else { None };
        let since_seq = if rng.bool() {
            Some(rng.range((seq as usize) + 10) as u64)
        } else {
            None
        };
        let (out, cursor, _trunc) = ring.snapshot(tail, since_seq);
        let min_seq = since_seq.unwrap_or(0);
        let limit = tail.unwrap_or(200).clamp(1, 4096);
        let tail_kept = history.len().saturating_sub(ring.len());
        let in_ring = &history[tail_kept..];
        let matched: Vec<_> = in_ring.iter().filter(|(s, _)| *s > min_seq).collect();
        let skip = matched.len().saturating_sub(limit);
        let exp: Vec<_> = matched.into_iter().skip(skip).collect();

        assert_eq!(out.len(), exp.len());
        for (got_e, (exp_s, exp_l)) in out.iter().zip(exp.iter()) {
            assert_eq!(got_e.seq, *exp_s);
            assert_eq!(&got_e.line, exp_l);
        }
        let exp_cursor = exp.last().map(|(s, _)| *s).unwrap_or(seq - 1);
        assert_eq!(cursor, exp_cursor);
    }
}

// =========================================================================
// Property 11: ORCH-BUG-9 — Session Busy status never wedges on future cancel
// =========================================================================
#[tokio::test]
async fn prop_session_busy_recovers_to_failed_on_cancellation() {
    let now = Utc::now();
    let meta = Arc::new(Mutex::new(SessionMeta {
        session_id: "sess_cancel".into(),
        sandbox_id: "sbx_cancel".into(),
        kind: SessionKind::Shell,
        status: SessionStatus::Running,
        cwd: "/workspace".into(),
        exec_count: 0,
        idle_timeout_secs: 60,
        created_at: now,
        last_active_at: now,
        exit_code: None,
        error: None,
        keychain_isolated: true,
    }));
    let (sync_ctrl, _child_fd) = rsandbox_orch::session_mgr::create_sync_ctrl_socketpair().unwrap();
    // Hold `io` lock externally so `eval()` transitions `Running -> Busy` and blocks waiting on `io`,
    // then cancel `eval()` mid-flight and verify `BusyCancelGuard` transitions `Busy -> Failed`!
    let io_mtx = Arc::new(Mutex::new(None));
    let io_hold = io_mtx.lock().await;
    let handle = PersistentSessionHandle {
        meta: Arc::clone(&meta),
        io: Arc::clone(&io_mtx),
        sync_ctrl: sync_ctrl.clone(),
        pid: None,
        cgroup_mgr: None,
        cgroup_leaf: None,
        encrypted: false,
        tearing_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };

    let eval_fut = handle.eval("echo hi", 5_000, 4096, None);
    let timed = tokio::time::timeout(std::time::Duration::from_millis(30), eval_fut).await;
    assert!(timed.is_err(), "eval should be cancelled while blocked on io");
    drop(io_hold);
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    let info = handle.info().await;
    assert_eq!(
        info.status,
        SessionStatus::Failed,
        "cancelled session MUST transition Busy -> Failed instead of wedging in Busy"
    );
    assert!(info.keychain_isolated);
    let _ = sync_ctrl;

    // FM-06 / OR-07: On an encrypted session, cancelling `eval()` MUST synchronously set
    // `tearing_down = true` BEFORE `status = Failed` is observable, so a concurrent
    // `flush_encrypted()` waits for teardown to release `io` rather than returning early!
    let enc_meta = Arc::new(Mutex::new(SessionMeta {
        session_id: "sess_cancel_enc".into(),
        sandbox_id: "sbx_cancel_enc".into(),
        kind: SessionKind::Shell,
        status: SessionStatus::Running,
        cwd: "/workspace".into(),
        exec_count: 0,
        idle_timeout_secs: 60,
        created_at: now,
        last_active_at: now,
        exit_code: None,
        error: None,
        keychain_isolated: true,
    }));
    let (enc_sync_ctrl, _enc_child_fd) =
        rsandbox_orch::session_mgr::create_sync_ctrl_socketpair().unwrap();
    let enc_io_mtx = Arc::new(Mutex::new(None));
    let enc_io_hold = enc_io_mtx.lock().await;
    let enc_handle = Arc::new(PersistentSessionHandle {
        meta: Arc::clone(&enc_meta),
        io: Arc::clone(&enc_io_mtx),
        sync_ctrl: enc_sync_ctrl.clone(),
        pid: None,
        cgroup_mgr: None,
        cgroup_leaf: None,
        encrypted: true,
        tearing_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    });

    let enc_eval = enc_handle.eval("echo enc", 5_000, 4096, None);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(30), enc_eval).await.is_err());
    // Synchronously armed on Drop before `enc_io_hold` is released!
    assert!(
        enc_handle.tearing_down.load(std::sync::atomic::Ordering::Acquire),
        "FM-06: BusyCancelGuard::drop must set tearing_down synchronously"
    );

    let flush_task = {
        let h = Arc::clone(&enc_handle);
        tokio::spawn(async move { h.flush_encrypted().await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert!(
        !flush_task.is_finished(),
        "FM-06: flush_encrypted() MUST block on teardown barrier while io is still held"
    );

    drop(enc_io_hold);
    let flush_res = tokio::time::timeout(std::time::Duration::from_secs(2), flush_task)
        .await
        .expect("flush_encrypted must unblock after teardown finishes")
        .unwrap();
    assert!(flush_res.is_ok(), "flush_encrypted after completed teardown must return Ok: {flush_res:?}");
    assert!(!enc_handle.tearing_down.load(std::sync::atomic::Ordering::Acquire));
    assert_eq!(enc_handle.info().await.status, SessionStatus::Failed);
    let _ = enc_sync_ctrl;
}

// =========================================================================
// Property 12 (V-BUG-7): Exact `has_vault_keychain` state-machine invariant
// across randomized set(literal), set(vault_ref), overwrite, custom --db, delete
// =========================================================================
#[tokio::test]
async fn prop_vbug7_controller_has_vault_keychain_flag_exact_invariant_and_no_wire_leak() {
    use rsandbox::config::{CgroupMode, NetworkPolicy, ResourceLimits, StorageDriverKind};
    use rsandbox::secret::{ResolverConfig, SecretResolver};
    use rsandbox_orch::controller::ControllerVaultOptions;
    use rsandbox_orch::model::KeychainSetRequest;
    use rsandbox_orch::worker::{WorkerConfig, WorkerEngine};
    use std::path::PathBuf;
    use std::time::Duration;

    let tmp = TempDir::new().unwrap();
    let wk_home = tmp.path().join("wk-home");
    let rootfs_src = tmp.path().join("rootfs-src");
    fs::create_dir_all(rootfs_src.join("bin")).unwrap();
    fs::write(rootfs_src.join("bin/sh"), "#!/bin/sh\n").unwrap();
    let app_ctx = rsandbox::config::AppContext {
        home_dir: wk_home.clone(),
        sync_mode: rsandbox::config::SyncMode::Manual,
        object_store_cfg: None,
        master_kek: None,
    };
    rsandbox::image::import::import_image(&app_ctx, "default", &rootfs_src, true, None).unwrap();

    let resolver = Arc::new(
        SecretResolver::from_config(ResolverConfig {
            vault_client_cfg: None,
            vault_config_error: None,
            secret_path: None,
            secret_file: None,
            cache_ttl: Duration::from_secs(60),
            keychain_allowed_prefixes: vec!["secret/sandboxes/".into()],
        })
        .unwrap(),
    );
    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "wk-prop-v7".into(),
            rsandbox_bin: PathBuf::from("/bin/echo"),
            home_dir: wk_home,
            store: None,
            max_sandboxes: 4,
            cache_budget_bytes: 64 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 60,
            cgroup_root: None,
            cgroup_mode: CgroupMode::Off,
        })
        .unwrap(),
    );
    let kms: Arc<dyn KeyProvider> = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let ctrl = ControllerEngine::new_with_options(
        ControllerConfig {
            state_dir: tmp.path().join("ctrl-state"),
            store_url: None,
            s3_endpoint: None,
            s3_region: "us-east-1".into(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: None,
            mcp_token: None,
            cluster_token: "cluster-tok-v7".into(),
            node_timeout_secs: 30,
            standalone_direct_url: Some("http://127.0.0.1:1".into()),
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 4,
            controller_id: Some("ctrl-prop-v7".into()),
            controller_lease_ttl_secs: 6,
        },
        kms,
        Some(Arc::clone(&worker)),
        ControllerVaultOptions {
            secret_resolver: Some(Arc::clone(&resolver)),
            ..Default::default()
        },
    )
    .unwrap();

    ctrl.upsert_profile(SandboxProfile {
        name: "plain".into(),
        image: "default".into(),
        writable_rootfs: false,
        storage_driver: StorageDriverKind::Vfs,
        allow_cmds: None,
        network_policy: NetworkPolicy::Isolated,
        bind_cli_net: vec![],
        max_net_mb: 16,
        allow_private_net: false,
        limits: ResourceLimits::default(),
        encrypted: false,
        key_ref: None,
        sync_strategy: SyncStrategy::WriteBack,
        checkpoint_interval_secs: 30,
        idle_ttl_secs: 300,
        min_warm_pool: 0,
        env: BTreeMap::new(),
        default_mounts: vec![],
        node_selector: BTreeMap::new(),
        updated_at: Utc::now(),
    })
    .await
    .unwrap();

    let sbx = ctrl
        .create_sandbox(
            CreateSandboxRequest {
                profile: "plain".into(),
                sandbox_type: None,
                name: Some("sbx-v7".into()),
                mounts: vec![],
                env: BTreeMap::new(),
                idle_ttl_secs: None,
                auto_start: true,
                node_selector: BTreeMap::new(),
                require_linux_exec: false,
            },
            None,
        )
        .await
        .unwrap();
    assert!(!sbx.has_vault_keychain);

    let mut rng = Rng::new(0x5641_0007);
    let keys = ["k_alpha", "k_beta", "k_gamma", "k_delta"];
    // Ground-truth shadow map for DEFAULT keychain DB: key -> is_vault_ref
    let mut default_shadow: BTreeMap<String, bool> = BTreeMap::new();

    for step in 0..40 {
        let key = (*rng.pick(&keys)).to_string();
        let resp = match rng.range(5) {
            // 0: Set Vault ref in DEFAULT db
            0 => {
                let r = ctrl
                    .keychain_set(
                        &sbx.id,
                        &key,
                        KeychainSetRequest {
                            value: None,
                            vault_ref: Some(format!("vault://secret/sandboxes/s{step}#tok")),
                            db_path: rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH.into(),
                            auto_wake: true,
                        },
                    )
                    .await
                    .unwrap();
                default_shadow.insert(key.clone(), true);
                r
            }
            // 1: Set literal value in DEFAULT db (can overwrite an existing Vault ref!)
            1 => {
                let r = ctrl
                    .keychain_set(
                        &sbx.id,
                        &key,
                        KeychainSetRequest {
                            value: Some(format!("lit-val-{step}")),
                            vault_ref: None,
                            db_path: rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH.into(),
                            auto_wake: true,
                        },
                    )
                    .await
                    .unwrap();
                default_shadow.insert(key.clone(), false);
                r
            }
            // 2: Delete from DEFAULT db (may clear the last Vault ref!)
            2 => {
                let r = ctrl.keychain_delete(&sbx.id, &key, None, true).await.unwrap();
                default_shadow.remove(&key);
                r
            }
            // 3: Set Vault ref in CUSTOM db — MUST NOT affect `sbx.has_vault_keychain`!
            3 => ctrl
                .keychain_set(
                    &sbx.id,
                    &key,
                    KeychainSetRequest {
                        value: None,
                        vault_ref: Some("vault://secret/sandboxes/custom#tok".into()),
                        db_path: "custom.db".into(),
                        auto_wake: true,
                    },
                )
                .await
                .unwrap(),
            // 4: Delete from CUSTOM db — MUST NOT affect `sbx.has_vault_keychain`!
            _ => ctrl
                .keychain_delete(&sbx.id, &key, Some("custom.db".into()), true)
                .await
                .unwrap(),
        };

        // Internal worker wire field MUST be stripped before returning to callers!
        assert!(
            resp.get("_has_vault_refs").is_none(),
            "internal _has_vault_refs leaked in response at step {step}: {resp}"
        );

        let cur = ctrl.get_sandbox(&sbx.id).await.unwrap();
        let expected_flag = default_shadow.values().any(|&v| v);
        assert_eq!(
            cur.has_vault_keychain, expected_flag,
            "step {step}: has_vault_keychain mismatch (got {}, expected {}, shadow={default_shadow:?})",
            cur.has_vault_keychain, expected_flag
        );
    }

    // Finally delete every remaining default key and verify flag returns to `false`!
    for k in keys {
        let _ = ctrl.keychain_delete(&sbx.id, k, None, true).await.unwrap();
    }
    assert!(
        !ctrl.get_sandbox(&sbx.id).await.unwrap().has_vault_keychain,
        "after deleting all default keys, has_vault_keychain MUST be false"
    );
}
