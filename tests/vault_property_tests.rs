//! Deterministic seeded property-based tests converting every fixed Vault bug
//! (V-BUG-1 .. V-BUG-6, V-BUG-8; V-BUG-7 lives in `crates/rsandbox-orch/tests/property_tests.rs`)
//! into executable invariants. Zero external dev-dependencies.

use base64::Engine;
use hmac::{Hmac, Mac};
use rsandbox::config::{S3ConnectionConfig, S3Credentials, S3CredentialsProvider};
use rsandbox::error::SandboxError;
use rsandbox::secret::{
    CompiledVaultAllowlist, FileSecretRef, FileSecretStore, MAX_SECRET_FILE_BYTES, ResolverConfig,
    SecretEncoding, SecretResolver, VaultAuthConfig, VaultClient, VaultClientConfig,
    VaultKvVersion, VaultTlsConfig, compute_renew_after, decode_secret_bytes,
    is_lease_decayed_near_max_ttl, validate_and_normalize_vault_addr,
    vault_ref_matches_allowed_prefixes,
};
use rsandbox::storage::object_store::s3::S3ObjectStore;
use serde_json::json;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use zeroize::Zeroizing;

#[derive(Clone)]
struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self { Self(seed) }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn range(&mut self, n: usize) -> usize { if n == 0 { 0 } else { (self.next_u64() as usize) % n } }
    fn bool(&mut self) -> bool { (self.next_u64() & 1) == 1 }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T { &items[self.range(items.len())] }
    fn token(&mut self, min: usize, max: usize, alpha: &[u8]) -> String {
        let len = min + self.range(max - min + 1);
        (0..len).map(|_| alpha[self.range(alpha.len())] as char).collect()
    }
}

// =========================================================================
// Property 1 (V-BUG-1): VAULT_ADDR strict authority & path canonicality
// =========================================================================
#[test]
fn prop_vbug1_vault_addr_rejects_userinfo_backslash_empty_host_port0_traversal() {
    let mut rng = Rng::new(0x5641_0001);
    const HOST_ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
    const SEG_ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_";

    for _ in 0..300 {
        let scheme = *rng.pick(&["http", "https", "HTTP", "HTTPS"]);
        let host = match rng.range(4) {
            0 => format!("{}.vault.local", rng.token(2, 10, HOST_ALPHA)),
            1 => format!("10.{}.{}.{}", rng.range(255), rng.range(255), 1 + rng.range(254)),
            2 => "[::1]".to_string(),
            _ => "[2001:db8::42]".to_string(),
        };
        let port = if rng.bool() { format!(":{}", 1 + rng.range(65534)) } else { String::new() };
        let path = if rng.bool() {
            format!("/{}/{}", rng.token(1, 6, SEG_ALPHA), rng.token(1, 6, SEG_ALPHA))
        } else {
            String::new()
        };
        let trailing = if rng.bool() { "///" } else { "" };
        let good = format!("{scheme}://{host}{port}{path}{trailing}");
        let norm = validate_and_normalize_vault_addr(&good)
            .unwrap_or_else(|e| panic!("valid addr {good:?} rejected: {e}"));
        assert!(norm.starts_with("http://") || norm.starts_with("https://"));
        assert!(!norm.ends_with('/'));

        // Adversarial mutations — every single one MUST be rejected:
        let bad_cases = [
            format!("http://user:pass@{host}:8200"),
            format!("https://trusted.local@{host}:8200"),
            format!("http://{host}\\@evil.local:8200"),
            format!("http://{host}:0"),
            format!("http://{host}:70000"),
            format!("http://{host}:abc"),
            "http://:8200".to_string(),
            "https://".to_string(),
            "http://[::1:8200".to_string(),
            "http://[not-ipv6]:8200".to_string(),
            "http://[::1]8200".to_string(),
            format!("http://{host}:8200/v1/../admin"),
            format!("http://{host}:8200/a//b"),
            format!("http://{host}:8200/a/%2e%2e/b"),
            format!("http://{host}:8200?foo=bar"),
            format!("http://{host}:8200#frag"),
            format!("http://{host}:8200\r\nX-Inject: 1"),
            format!("ftp://{host}:8200"),
        ];
        for bad in &bad_cases {
            assert!(
                validate_and_normalize_vault_addr(bad).is_err(),
                "adversarial VAULT_ADDR MUST be rejected: {bad:?}"
            );
        }
    }
}

// =========================================================================
// Property 2 (V-BUG-2): KV-version-aware allowlist confinement & compiled eq
// =========================================================================
fn naive_validate_segments(raw: &str) -> Option<Vec<&str>> {
    let clean = raw.trim().trim_matches('/');
    if clean.is_empty() { return None; }
    let mut segs = Vec::new();
    for s in clean.split('/') {
        if s.is_empty() || s == "." || s == ".." { return None; }
        if s.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'@' | b'%' | b'\\' | b'?' | b'#')) {
            return None;
        }
        segs.push(s);
    }
    Some(segs)
}

fn naive_normalize_segs<'a>(mut segs: Vec<&'a str>, explicit_mount: Option<&str>, strip_data: bool) -> Vec<&'a str> {
    if !strip_data { return segs; }
    let m_len = explicit_mount
        .map(|m| m.trim().trim_matches('/').split('/').filter(|s| !s.is_empty()).count())
        .filter(|&c| c > 0 && segs.len() > c && segs[..c].iter().copied().eq(explicit_mount.unwrap().trim().trim_matches('/').split('/').filter(|s| !s.is_empty())))
        .unwrap_or(1);
    if segs.len() > m_len && segs[m_len] == "data" {
        segs.remove(m_len);
    }
    segs
}

fn is_kv2_ctrl_seg(seg: &str) -> bool {
    matches!(seg, "metadata" | "config" | "subkeys" | "delete" | "undelete" | "destroy")
}

fn naive_mount_len(segs: &[&str], explicit_mount: Option<&str>) -> usize {
    explicit_mount
        .map(|m| m.trim().trim_matches('/').split('/').filter(|s| !s.is_empty()).collect::<Vec<_>>())
        .filter(|m| !m.is_empty() && segs.len() > m.len() && segs[..m.len()] == m[..])
        .map_or(1, |m| m.len())
}

fn naive_allowlist_oracle(raw_path: &str, kv: VaultKvVersion, explicit_mount: Option<&str>, prefixes: &[String]) -> bool {
    if prefixes.is_empty() { return false; }
    let Some(t_raw) = naive_validate_segments(raw_path) else { return false; };
    let match_v1 = || {
        prefixes.iter().any(|p| {
            naive_validate_segments(p).is_some_and(|p_raw| {
                t_raw.len() >= p_raw.len() && t_raw[..p_raw.len()] == p_raw[..]
            })
        })
    };
    let match_v2 = || {
        let tm_len = naive_mount_len(&t_raw, explicit_mount);
        let t_is_ctrl = t_raw.len() > tm_len && is_kv2_ctrl_seg(t_raw[tm_len]);
        let t = naive_normalize_segs(t_raw.clone(), explicit_mount, true);
        prefixes.iter().any(|p| {
            naive_validate_segments(p).is_some_and(|p_raw| {
                let pm_len = naive_mount_len(&p_raw, explicit_mount);
                let p_is_mount_data = p_raw.len() == pm_len + 1 && p_raw[pm_len] == "data";
                if t_is_ctrl && p_is_mount_data {
                    return false;
                }
                let pn = naive_normalize_segs(p_raw, explicit_mount, true);
                t.len() >= pn.len() && t[..pn.len()] == pn[..]
            })
        })
    };
    match kv {
        VaultKvVersion::V1 => match_v1(),
        VaultKvVersion::V2 => match_v2(),
        VaultKvVersion::Auto => match_v2() || match_v1(),
    }
}

#[test]
fn prop_vbug2_allowlist_kv1_vs_kv2_data_confinement_and_compiled_equivalence() {
    let mut rng = Rng::new(0x5641_0002);
    let mounts = ["secret", "kv", "ops/kv"];
    let segs_pool = ["data", "metadata", "config", "admin", "app", "app2", "prod", "sandboxes", "sbx-1", "team-a"];

    // Deterministic V-BUG-2 + RT-05/FM-01 regression assertions:
    // 1. KV v1 MUST NOT strip `/data/` from target: `secret/data/admin` != `secret/admin`!
    let admin_pfx = vec!["secret/admin".to_string()];
    assert!(!vault_ref_matches_allowed_prefixes("secret/data/admin", VaultKvVersion::V1, None, &admin_pfx));
    assert!(vault_ref_matches_allowed_prefixes("secret/data/admin", VaultKvVersion::V2, None, &admin_pfx));
    assert!(vault_ref_matches_allowed_prefixes("secret/data/admin", VaultKvVersion::Auto, None, &admin_pfx));

    // 2. Trailing `/data/` prefix MUST normalize to mount `secret`, matching data children
    //    while REJECTING KV v2 control endpoints (`metadata`, `config`, `subkeys`, `delete`, `undelete`, `destroy`)!
    let mount_data_pfx = vec!["secret/data/".to_string()];
    assert!(vault_ref_matches_allowed_prefixes("secret/app/db", VaultKvVersion::V2, None, &mount_data_pfx));
    assert!(vault_ref_matches_allowed_prefixes("secret/data/app/db", VaultKvVersion::V2, None, &mount_data_pfx));
    assert!(!vault_ref_matches_allowed_prefixes("secret2/app/db", VaultKvVersion::V2, None, &mount_data_pfx));
    for ctrl in ["secret/metadata/app", "secret/config", "secret/subkeys/app", "secret/delete/app", "secret/undelete/app", "secret/destroy/app"] {
        assert!(!vault_ref_matches_allowed_prefixes(ctrl, VaultKvVersion::V2, None, &mount_data_pfx), "{ctrl} must be denied by secret/data/");
        assert!(!vault_ref_matches_allowed_prefixes(ctrl, VaultKvVersion::Auto, None, &mount_data_pfx), "{ctrl} must be denied under Auto");
    }

    // 3. 400 randomized equivalence checks across KV v1/v2/Auto + explicit multi-segment mount + compiled matcher
    for _ in 0..400 {
        let mount = *rng.pick(&mounts);
        let explicit_mount = if mount.contains('/') || rng.bool() { Some(mount) } else { None };
        let kv = *rng.pick(&[VaultKvVersion::Auto, VaultKvVersion::V1, VaultKvVersion::V2]);

        let n_pfx = rng.range(5);
        let mut prefixes = Vec::with_capacity(n_pfx);
        for _ in 0..n_pfx {
            let pm = *rng.pick(&mounts);
            let k = rng.range(4);
            let mut s = pm.to_string();
            for _ in 0..k {
                s.push('/');
                s.push_str(rng.pick::<&str>(&segs_pool));
            }
            if rng.bool() { s.push('/'); }
            prefixes.push(s);
        }

        let compiled = CompiledVaultAllowlist::compile(&prefixes, explicit_mount);

        for _ in 0..5 {
            let tm = *rng.pick(&mounts);
            let k = 1 + rng.range(4);
            let mut target = tm.to_string();
            for _ in 0..k {
                target.push('/');
                target.push_str(rng.pick::<&str>(&segs_pool));
            }
            let oracle = naive_allowlist_oracle(&target, kv, explicit_mount, &prefixes);
            let direct = vault_ref_matches_allowed_prefixes(&target, kv, explicit_mount, &prefixes);
            let fast = compiled.matches(&target, kv, explicit_mount);
            assert_eq!(direct, oracle, "direct mismatch target={target} kv={kv:?} em={explicit_mount:?} pfxs={prefixes:?}");
            assert_eq!(fast, oracle, "compiled mismatch target={target} kv={kv:?} em={explicit_mount:?} pfxs={prefixes:?}");
        }

        // Poisoned targets must ALWAYS fail closed
        for bad in ["secret/../admin", "secret//admin", "secret/app%2fadmin", "secret/app\\admin", ""] {
            assert!(!vault_ref_matches_allowed_prefixes(bad, kv, explicit_mount, &prefixes));
            assert!(!compiled.matches(bad, kv, explicit_mount));
        }
    }
}

// =========================================================================
// Property 2b (RT-05 / FM-01): Live HTTP KV v1/v2 Auto allowlist & cache confinement
// =========================================================================
#[test]
fn prop_rt05_fm01_auto_kv1_kv2_http_allowlist_confinement() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let requested_paths = Arc::new(Mutex::new(Vec::<String>::new()));

    let stop_bg = Arc::clone(&stop);
    let paths_bg = Arc::clone(&requested_paths);
    let srv = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if stop_bg.load(Ordering::SeqCst) { break; }
            let paths = Arc::clone(&paths_bg);
            thread::spawn(move || {
                let mut s = stream;
                let mut r = BufReader::new(&mut s);
                let mut line = String::new();
                let _ = r.read_line(&mut line);
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" { break; }
                }
                drop(r);
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (code, body) = if path.contains("lookup-self") {
                    (200, br#"{"data":{"ttl":3600,"renewable":false}}"#.to_vec())
                } else {
                    paths.lock().unwrap().push(path.clone());
                    match path.as_str() {
                        // KV v1 mount `kv1/` has BOTH `kv1/admin` AND `kv1/data/admin` as separate KV v1 secrets!
                        "/v1/kv1/admin" => (200, br#"{"data":{"k":"KV1_REAL_ADMIN"}}"#.to_vec()),
                        "/v1/kv1/data/admin" => (200, br#"{"data":{"k":"KV1_DATA_ADMIN"}}"#.to_vec()),
                        // KV v2 mount `secret/` has data + metadata/config control endpoints
                        "/v1/secret/data/app" => (200, br#"{"data":{"data":{"v":"KV2_APP"},"metadata":{"version":1}}}"#.to_vec()),
                        "/v1/secret/metadata/other" => (200, br#"{"data":{"v":"LEAK_METADATA"}}"#.to_vec()),
                        "/v1/secret/config" => (200, br#"{"data":{"v":"LEAK_CONFIG"}}"#.to_vec()),
                        _ => (404, br#"{"errors":[]}"#.to_vec()),
                    }
                };
                let hdr = format!("HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(&body);
            });
        }
    });

    let mk_resolver = |prefixes: Vec<String>| {
        SecretResolver::from_config(ResolverConfig {
            vault_client_cfg: Some(VaultClientConfig {
                addr: format!("http://127.0.0.1:{port}"),
                namespace: None,
                auth: VaultAuthConfig::Token { token: Zeroizing::new("prop-tok".into()) },
                tls: VaultTlsConfig::default(),
                default_kv_version: VaultKvVersion::Auto,
                explicit_kv_mount: None,
                timeout: Duration::from_secs(5),
            }),
            vault_config_error: None,
            secret_path: None,
            secret_file: None,
            cache_ttl: Duration::from_secs(60),
            keychain_allowed_prefixes: prefixes,
        }).unwrap()
    };

    // 1. `allowed = ["kv1/admin"]` under Auto on a KV v1 mount:
    //    - `vault://kv1/data/admin#k` MUST NOT leak KV v1 `kv1/data/admin`!
    //    - `vault://kv1/admin#k` MUST NOT unpack `/v1/kv1/data/admin` as KV v1; MUST return `KV1_REAL_ADMIN`!
    let r_admin = mk_resolver(vec!["kv1/admin".into()]);
    assert!(
        r_admin.resolve_keychain_vault_ref("vault://kv1/data/admin#k").is_err(),
        "Auto must not read KV v1 kv1/data/admin when only kv1/admin is allowed"
    );
    assert_eq!(
        r_admin.resolve_keychain_vault_ref("vault://kv1/admin#k").unwrap().as_str(),
        "KV1_REAL_ADMIN"
    );

    // 2. `allowed = ["kv1/data/admin"]` under Auto on a KV v1 mount:
    //    - `vault://kv1/admin#k` MUST NOT fall back to `/v1/kv1/admin`!
    //    - `vault://kv1/data/admin#k` MUST return `KV1_DATA_ADMIN`!
    let r_data_admin = mk_resolver(vec!["kv1/data/admin".into()]);
    assert!(
        r_data_admin.resolve_keychain_vault_ref("vault://kv1/admin#k").is_err(),
        "Auto must not fall back to KV v1 kv1/admin when only kv1/data/admin is allowed"
    );
    assert_eq!(
        r_data_admin.resolve_keychain_vault_ref("vault://kv1/data/admin#k").unwrap().as_str(),
        "KV1_DATA_ADMIN"
    );

    // 3. Cache isolation under Auto: unchecked read of `kv1/data/admin` MUST NOT poison checked `kv1/admin`!
    let r_shared = mk_resolver(vec![]);
    assert_eq!(r_shared.resolve_str("vault://kv1/data/admin#k").unwrap().as_str(), "KV1_DATA_ADMIN");
    assert_eq!(
        r_shared.resolve_vault_ref_checked("vault://kv1/admin#k", &["kv1/admin".into()], "test").unwrap().as_str(),
        "KV1_REAL_ADMIN"
    );

    // 4. `allowed = ["secret/data/"]` MUST allow `secret/app` & `secret/data/app`,
    //    and reject KV v2 control paths before sending ANY HTTP request!
    requested_paths.lock().unwrap().clear();
    let r_v2_data = mk_resolver(vec!["secret/data/".into()]);
    assert!(r_v2_data.resolve_keychain_vault_ref("vault://secret/metadata/other#v").is_err());
    assert!(r_v2_data.resolve_keychain_vault_ref("vault://secret/config#v").is_err());
    assert!(
        requested_paths.lock().unwrap().is_empty(),
        "denied KV v2 control paths must not trigger any HTTP requests: {:?}",
        requested_paths.lock().unwrap()
    );
    assert_eq!(r_v2_data.resolve_keychain_vault_ref("vault://secret/app#v").unwrap().as_str(), "KV2_APP");
    assert_eq!(r_v2_data.resolve_keychain_vault_ref("vault://secret/data/app#v").unwrap().as_str(), "KV2_APP");

    stop.store(true, Ordering::SeqCst);
    let _ = std::net::TcpStream::connect(format!("127.0.0.1:{port}"));
    let _ = srv.join();
}

// =========================================================================
// Property 3 (V-BUG-3 & V-BUG-5): Canonical KV cache, Singleflight, Non-cliff eviction, Base64
// =========================================================================
#[test]
fn prop_vbug3_vbug5_canonical_cache_singleflight_eviction_and_base64() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let kv_hits = Arc::new(AtomicUsize::new(0));
    let delay_ms = Arc::new(AtomicUsize::new(0));

    let stop_bg = Arc::clone(&stop);
    let hits_bg = Arc::clone(&kv_hits);
    let delay_bg = Arc::clone(&delay_ms);
    let srv = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if stop_bg.load(Ordering::SeqCst) { break; }
            let hits = Arc::clone(&hits_bg);
            let dly = delay_bg.load(Ordering::SeqCst) as u64;
            thread::spawn(move || {
                let mut s = stream;
                let mut r = BufReader::new(&mut s);
                let mut line = String::new();
                let _ = r.read_line(&mut line);
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" { break; }
                }
                drop(r);
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let body = if path.contains("lookup-self") {
                    br#"{"data":{"ttl":3600,"renewable":false}}"#.to_vec()
                } else {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if dly > 0 { thread::sleep(Duration::from_millis(dly)); }
                    if path.starts_with("/v1/secret/data/") {
                        serde_json::to_vec(&json!({ "data": { "data": { "k": format!("v2:{path}") }, "metadata": { "version": 1 } } })).unwrap()
                    } else {
                        serde_json::to_vec(&json!({ "data": { "k": format!("v1:{path}") } })).unwrap()
                    }
                };
                let hdr = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(&body);
            });
        }
    });

    let resolver = Arc::new(SecretResolver::from_config(ResolverConfig {
        vault_client_cfg: Some(VaultClientConfig {
            addr: format!("http://127.0.0.1:{port}"),
            namespace: None,
            auth: VaultAuthConfig::Token { token: Zeroizing::new("prop-tok".into()) },
            tls: VaultTlsConfig::default(),
            default_kv_version: VaultKvVersion::V2,
            explicit_kv_mount: None,
            timeout: Duration::from_secs(5),
        }),
        vault_config_error: None,
        secret_path: None,
        secret_file: None,
        cache_ttl: Duration::from_secs(60),
        keychain_allowed_prefixes: Vec::new(),
    }).unwrap());

    // 1. Canonical KV cache key: `secret/app/one` and `secret/data/app/one` MUST hit Vault exactly ONCE
    let v_a = resolver.resolve_str("vault://secret/app/one#k").unwrap();
    let v_b = resolver.resolve_str("vault://secret/data/app/one#k").unwrap();
    assert_eq!(v_a.as_str(), v_b.as_str());
    assert_eq!(kv_hits.load(Ordering::SeqCst), 1, "canonical KV v2 paths must share cache entry");

    // KV v1 on `kv1/data/app/one` MUST NOT collide with KV v2 cache key (`secret/app/one`) and must preserve `/data/`!
    let v_v1 = resolver.resolve_str("vault+kv1://kv1/data/app/one#k").unwrap();
    assert_eq!(v_v1.as_str(), "v1:/v1/kv1/data/app/one");
    assert_eq!(kv_hits.load(Ordering::SeqCst), 2);

    // 2. Singleflight coalescing: 64 concurrent threads on cold key => EXACTLY 1 Vault HTTP hit!
    resolver.invalidate_cache();
    kv_hits.store(0, Ordering::SeqCst);
    delay_ms.store(20, Ordering::SeqCst);
    let mut handles = Vec::new();
    for _ in 0..64 {
        let r = Arc::clone(&resolver);
        handles.push(thread::spawn(move || {
            r.resolve_str("vault://secret/storm/key#k").unwrap()
        }));
    }
    for h in handles {
        assert_eq!(h.join().unwrap().as_str(), "v2:/v1/secret/data/storm/key");
    }
    assert_eq!(kv_hits.load(Ordering::SeqCst), 1, "64-thread cold storm must coalesce into 1 Vault fetch");

    // 3. Bounded non-cliff eviction: fill 512 entries + 16 more; newest 200 entries MUST remain cached!
    delay_ms.store(0, Ordering::SeqCst);
    resolver.invalidate_cache();
    kv_hits.store(0, Ordering::SeqCst);
    for i in 0..528 {
        let uri = format!("vault://secret/evict/k{i}#k");
        assert_eq!(resolver.resolve_str(&uri).unwrap().as_str(), format!("v2:/v1/secret/data/evict/k{i}"));
    }
    assert_eq!(kv_hits.load(Ordering::SeqCst), 528);
    // Re-read the most recent 200 entries (`k328..k528`) via `resolve_vault_ref` (bypassing uri_cache to prove kv_cache retained them!):
    for i in 328..528 {
        let vref = rsandbox::secret::VaultSecretRef::parse(&format!("vault://secret/evict/k{i}#k")).unwrap();
        let _ = resolver.resolve_vault_ref(&vref).unwrap();
    }
    assert_eq!(kv_hits.load(Ordering::SeqCst), 528, "oldest-25% eviction must NOT wipe hot recent KV cache entries");

    // 4. Randomized base64 / utf8 decoding roundtrips (V-BUG-3)
    let mut rng = Rng::new(0x5641_0003);
    for _ in 0..150 {
        let len = 1 + rng.range(128);
        let raw: Vec<u8> = (0..len).map(|_| (rng.next_u64() & 0xff) as u8).collect();
        let mut b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
        if b64.len() > 8 {
            b64.insert(4, '\n');
            b64.insert(2, ' ');
        }
        let dec = decode_secret_bytes(&b64, SecretEncoding::Base64, "prop").unwrap();
        assert_eq!(&*dec, &raw);
    }

    stop.store(true, Ordering::SeqCst);
    let _ = std::net::TcpStream::connect(format!("127.0.0.1:{port}"));
    let _ = srv.join();
}

// =========================================================================
// Property 4 (V-BUG-4): Token lifecycle bounds, decay detection & mock Vault FSM
// =========================================================================
#[test]
fn prop_vbug4_token_lifecycle_renew_bounds_decay_and_fsm() {
    let mut rng = Rng::new(0x5641_0004);
    let now = Instant::now();

    // 1. 300 random lease durations: `now < renew_after < now + lease` ALWAYS
    for _ in 0..300 {
        let secs = 1 + (rng.next_u64() % 86_400);
        let lease = Duration::from_secs(secs);
        let ra = compute_renew_after(now, lease);
        assert!(ra > now, "renew_after must be strictly after now for lease={secs}s");
        assert!(ra < now + lease, "renew_after must be strictly before expiry for lease={secs}s");
    }

    // 2. 200 random lease decay pairs
    for _ in 0..200 {
        let init = Duration::from_secs(1 + (rng.next_u64() % 7200));
        let renewed = Duration::from_secs(rng.next_u64() % 7200);
        let expected = renewed.is_zero()
            || (init >= Duration::from_secs(120) && renewed < Duration::from_secs(30))
            || (init >= Duration::from_secs(12) && renewed < init / 4);
        assert_eq!(is_lease_decayed_near_max_ttl(Some(init), renewed), expected);
        assert_eq!(is_lease_decayed_near_max_ttl(None, renewed), renewed.is_zero());
    }

    // 3. Live mock Vault FSM proving all 4 V-BUG-4 edge cases:
    //    (a) renew-self omitting `auth.client_token` preserves active token
    //    (b) non-renewable static Token never re-enters `lookup-self` on `maintain_auth()`
    //    (c) expired static Token returns error instead of infinite lifetime
    //    (d) TokenFile recovering from transient 503 on initial `lookup-self`
    #[derive(Default)]
    struct MockState {
        lookup_hits: usize,
        renew_hits: usize,
        lookup_status: u16,
        lookup_ttl: u64,
        lookup_renewable: bool,
        omit_client_token_on_renew: bool,
        renew_lease_duration: u64,
    }
    let state = Arc::new(Mutex::new(MockState {
        lookup_status: 200,
        lookup_ttl: 60,
        lookup_renewable: false,
        omit_client_token_on_renew: true,
        renew_lease_duration: 60,
        ..Default::default()
    }));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let st_bg = Arc::clone(&state);
    let srv = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if stop_bg.load(Ordering::SeqCst) { break; }
            let st_m = Arc::clone(&st_bg);
            thread::spawn(move || {
                let mut s = stream;
                let mut r = BufReader::new(&mut s);
                let mut line = String::new();
                let _ = r.read_line(&mut line);
                let mut seen_tok = String::new();
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" { break; }
                    if let Some((k, v)) = h.split_once(':') && k.eq_ignore_ascii_case("X-Vault-Token") {
                        seen_tok = v.trim().to_string();
                    }
                }
                drop(r);
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let (code, body) = {
                    let mut g = st_m.lock().unwrap();
                    if path.contains("lookup-self") {
                        g.lookup_hits += 1;
                        if g.lookup_status != 200 {
                            (g.lookup_status, br#"{"errors":["unavailable"]}"#.to_vec())
                        } else {
                            (200, serde_json::to_vec(&json!({"data":{"ttl":g.lookup_ttl,"renewable":g.lookup_renewable}})).unwrap())
                        }
                    } else if path.contains("renew-self") {
                        g.renew_hits += 1;
                        let next_lease = g.renew_lease_duration;
                        if g.omit_client_token_on_renew {
                            // OMITS `client_token` completely!
                            (200, serde_json::to_vec(&json!({"auth":{"lease_duration":next_lease,"renewable":true}})).unwrap())
                        } else {
                            (200, serde_json::to_vec(&json!({"auth":{"client_token":seen_tok,"lease_duration":next_lease,"renewable":true}})).unwrap())
                        }
                    } else {
                        (200, serde_json::to_vec(&json!({"data":{"data":{"tok":seen_tok},"metadata":{"version":1}}})).unwrap())
                    }
                };
                let hdr = format!("HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(&body);
            });
        }
    });

    let addr = format!("http://127.0.0.1:{port}");
    let mk_client = |auth| VaultClient::new(VaultClientConfig {
        addr: addr.clone(), namespace: None, auth, tls: VaultTlsConfig::default(),
        default_kv_version: VaultKvVersion::V2, explicit_kv_mount: None, timeout: Duration::from_secs(5),
    }).unwrap();

    // (b) Non-renewable static token MUST NOT loop `lookup-self` on `maintain_auth()`
    let c_nonren = mk_client(VaultAuthConfig::Token { token: Zeroizing::new("static-nonren".into()) });
    c_nonren.warm_auth().unwrap();
    let hits_after_warm = state.lock().unwrap().lookup_hits;
    for _ in 0..5 { c_nonren.maintain_auth().unwrap(); }
    assert_eq!(state.lock().unwrap().lookup_hits, hits_after_warm, "non-renewable static token must not spin maintain_auth");

    // (a) Renewable static token where `renew-self` OMITS `auth.client_token` MUST succeed and preserve token!
    {
        let mut g = state.lock().unwrap();
        g.lookup_ttl = 2;
        g.lookup_renewable = true;
        g.renew_hits = 0;
    }
    let c_ren = mk_client(VaultAuthConfig::Token { token: Zeroizing::new("keep-my-token".into()) });
    c_ren.warm_auth().unwrap();
    thread::sleep(Duration::from_millis(1150)); // past `compute_renew_after(2s) = 1s`, before expiry `2s`
    c_ren.maintain_auth().unwrap();
    assert_eq!(state.lock().unwrap().renew_hits, 1);
    let doc = c_ren.read_kv_secret("secret/check", VaultKvVersion::V2, None).unwrap();
    assert_eq!(doc["tok"], "keep-my-token", "renew-self omitting client_token must preserve existing token");

    // (c) Expired static token MUST return explicit error instead of infinite lifetime!
    {
        let mut g = state.lock().unwrap();
        g.lookup_ttl = 1;
        g.lookup_renewable = false;
        g.lookup_status = 200;
    }
    let c_exp = mk_client(VaultAuthConfig::Token { token: Zeroizing::new("expiring-tok".into()) });
    c_exp.warm_auth().unwrap();
    thread::sleep(Duration::from_millis(1150));
    let err = c_exp.read_kv_secret("secret/check", VaultKvVersion::V2, None).unwrap_err();
    assert!(err.message.contains("expired"), "expired static token must fail explicitly, got: {}", err.message);

    // (d) TokenFile recovering from transient 503 on initial lookup-self
    let tmp = TempDir::new().unwrap();
    let tf = tmp.path().join("tok");
    fs::write(&tf, "file-tok-1\n").unwrap();
    {
        let mut g = state.lock().unwrap();
        g.lookup_status = 503;
    }
    let c_tf = mk_client(VaultAuthConfig::TokenFile { path: tf.clone() });
    c_tf.warm_auth().unwrap();
    let d1 = c_tf.read_kv_secret("secret/check", VaultKvVersion::V2, None).unwrap();
    assert_eq!(d1["tok"], "file-tok-1");

    // (e) FM-07: Static finite-TTL token whose `renew-self` returns `lease_duration: 0`
    //     MUST renew on-demand via `ensure_valid_token`, MUST retain its original finite expiry
    //     (never become immortal), and MUST fail with `"expired"` once that TTL elapses!
    {
        let mut g = state.lock().unwrap();
        g.lookup_status = 200;
        g.lookup_ttl = 2;
        g.lookup_renewable = true;
        g.renew_lease_duration = 0;
        g.renew_hits = 0;
    }
    let c_decay = mk_client(VaultAuthConfig::Token { token: Zeroizing::new("decaying-static-tok".into()) });
    c_decay.warm_auth().unwrap();
    thread::sleep(Duration::from_millis(1150)); // past renew_after (1s), before original 2s expiry
    let d_pre = c_decay.read_kv_secret("secret/check", VaultKvVersion::V2, None).unwrap();
    assert_eq!(d_pre["tok"], "decaying-static-tok");
    assert_eq!(state.lock().unwrap().renew_hits, 1, "ensure_valid_token must trigger on-demand renewal at renew_after");
    thread::sleep(Duration::from_millis(1050)); // past original 2s expiry
    let err_decay = c_decay.read_kv_secret("secret/check", VaultKvVersion::V2, None).unwrap_err();
    assert!(
        err_decay.message.contains("expired"),
        "FM-07: static token with renew lease_duration=0 must expire on schedule, got: {}",
        err_decay.message
    );
    assert_eq!(state.lock().unwrap().renew_hits, 1, "decayed static token must stop re-attempting renew-self");

    stop.store(true, Ordering::SeqCst);
    let _ = std::net::TcpStream::connect(format!("127.0.0.1:{port}"));
    let _ = srv.join();
}

// =========================================================================
// Property 5 (V-BUG-6): FileSecretStore dotenv/JSON oracle, size cap & symlink swap
// =========================================================================
#[test]
fn prop_vbug6_file_secret_store_dotenv_json_raw_and_symlink_rotation() {
    let mut rng = Rng::new(0x5641_0006);
    let tmp = TempDir::new().unwrap();
    let store = FileSecretStore::new();

    // 1. 120 randomized dotenv files covering escapes, quotes, internal `#`, inline `# comment`, `export `, CRLF
    const KEY_ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz_0123456789";
    const VAL_ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_/:=@";
    for iter in 0..120 {
        let mut expected = BTreeMap::new();
        let mut lines = vec!["# header comment".to_string(), "".to_string()];
        let n = 1 + rng.range(10);
        for k_i in 0..n {
            let key = format!("k{k_i}_{}", rng.token(2, 6, KEY_ALPHA));
            let base_val = rng.token(1, 20, VAL_ALPHA);
            let export_pfx = if rng.bool() { "export " } else { "" };
            let (raw_val, exp_val) = match rng.range(4) {
                0 => {
                    // Single-quoted value containing internal `"` and `#`
                    let v = format!("{base_val}\"inner#notcomment");
                    (format!("'{v}' # trailing"), v)
                }
                1 => {
                    // Double-quoted value with escapes `\"`, `\\`, `\n`, `\t`, `#`
                    let v = format!("{base_val}\"\n\t\\#x");
                    let esc = v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\t', "\\t");
                    (format!("\"{esc}\"   # trailing comment"), v)
                }
                2 => {
                    // Unquoted value with internal `"` and `#` (no preceding whitespace!) + trailing ` # comment`
                    let v = format!("{base_val}\"mid#keep");
                    (format!("{v}  # strip me"), v)
                }
                _ => (base_val.clone(), base_val),
            };
            expected.insert(key.clone(), exp_val);
            lines.push(format!("{export_pfx}{key}={raw_val}"));
        }
        let sep = if iter % 2 == 0 { "\r\n" } else { "\n" };
        let path = tmp.path().join(format!("env_{iter}.env"));
        fs::write(&path, lines.join(sep)).unwrap();
        let loaded = store.load_bundle(&path).unwrap();
        assert_eq!(loaded.len(), expected.len());
        for (k, v) in &expected {
            assert_eq!(loaded.get(k).map(|z| z.as_str()), Some(v.as_str()), "dotenv mismatch key={k} iter={iter}");
        }
    }

    // 2. Oversized file (> MAX_SECRET_FILE_BYTES) rejected cleanly
    let big_path = tmp.path().join("oversized.txt");
    fs::write(&big_path, vec![b'A'; (MAX_SECRET_FILE_BYTES as usize) + 1]).unwrap();
    let fref_big = FileSecretRef::parse(&format!("file://{}", big_path.display())).unwrap();
    assert!(store.resolve_str(&fref_big).is_err());

    // 3. Atomic symlink rotation (v0 -> v1 -> ... -> v9) never serves stale content
    #[cfg(unix)]
    {
        let link = tmp.path().join("live.json");
        let fref = FileSecretRef::parse(&format!("file://{}#tok", link.display())).unwrap();
        for v in 0..10 {
            let target = tmp.path().join(format!("v{v}.json"));
            fs::write(&target, serde_json::to_vec(&json!({ "tok": format!("secret-v{v}") })).unwrap()).unwrap();
            let staged = tmp.path().join(format!("live.tmp.{v}"));
            std::os::unix::fs::symlink(&target, &staged).unwrap();
            fs::rename(&staged, &link).unwrap();
            assert_eq!(store.resolve_str(&fref).unwrap().as_str(), format!("secret-v{v}"));
        }
    }
}

// =========================================================================
// Property 6 (V-BUG-8): S3 CachedS3Auth SigV4 eq, TTL cache, backoff, singleflight & 403 refresh
// =========================================================================
fn oracle_sigv4_key(secret: &str, date: &str, region: &str) -> [u8; 32] {
    fn hm(key: &[u8], msg: &[u8]) -> [u8; 32] {
        let mut m = Hmac::<Sha256>::new_from_slice(key).unwrap();
        m.update(msg);
        m.finalize().into_bytes().into()
    }
    let k_date = hm(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hm(&k_date, region.as_bytes());
    let k_service = hm(&k_region, b"s3");
    hm(&k_service, b"aws4_request")
}

#[test]
fn prop_vbug8_s3_auth_cache_sigv4_equivalence_backoff_singleflight_and_403_refresh() {
    let mut rng = Rng::new(0x5641_0008);
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/+";
    let regions = ["us-east-1", "eu-west-1", "ap-northeast-1", "cn-north-1"];

    // 1. 100 randomized (secret_key, date, region) triples: cached SigV4 key === fresh HMAC oracle
    for i in 0..100 {
        let region = (*rng.pick(&regions)).to_string();
        let sk = rng.token(16, 40, ALPHA);
        let date = format!("2026{:02}{:02}", 1 + (i % 12), 1 + (i % 28));
        let cfg = S3ConnectionConfig {
            bucket: "b".into(), prefix: String::new(), endpoint: Some("http://127.0.0.1:9000".into()),
            region: region.clone(), access_key: "AK_INIT".into(), secret_key: sk.clone(), session_token: None, path_style: true,
        };
        let store = S3ObjectStore::new(cfg).unwrap();
        let (_, key1) = store.snapshot_auth_for_date(&date, false);
        let (_, key2) = store.snapshot_auth_for_date(&date, false);
        let expected = oracle_sigv4_key(&sk, &date, &region);
        assert_eq!(key1, expected, "SigV4 key mismatch on first call");
        assert_eq!(key2, expected, "SigV4 key mismatch on cached hit");
    }

    // 2. Fast-path caching (0 provider calls within TTL) + forced 403 refresh rotates immediately
    let calls = Arc::new(AtomicUsize::new(0));
    let fail_mode = Arc::new(AtomicBool::new(false));
    let version = Arc::new(AtomicUsize::new(1));
    let delay_ms = Arc::new(AtomicUsize::new(0));

    let (c_bg, f_bg, v_bg, d_bg) = (Arc::clone(&calls), Arc::clone(&fail_mode), Arc::clone(&version), Arc::clone(&delay_ms));
    let provider: S3CredentialsProvider = Arc::new(move || {
        c_bg.fetch_add(1, Ordering::SeqCst);
        let d = d_bg.load(Ordering::SeqCst) as u64;
        if d > 0 { thread::sleep(Duration::from_millis(d)); }
        if f_bg.load(Ordering::SeqCst) {
            return Err(SandboxError::vault("simulated Vault outage"));
        }
        let ver = v_bg.load(Ordering::SeqCst);
        Ok(S3Credentials {
            access_key: format!("AK_V{ver}"),
            secret_key: format!("SK_SECRET_V{ver}"),
            session_token: Some(format!("ST_V{ver}")),
        })
    });

    let base_cfg = S3ConnectionConfig {
        bucket: "b".into(), prefix: String::new(), endpoint: Some("http://127.0.0.1:9000".into()),
        region: "us-east-1".into(), access_key: "AK_V0".into(), secret_key: "SK_SECRET_V0".into(),
        session_token: Some("ST_V0".into()), path_style: true,
    };
    let store_long = S3ObjectStore::new_with_credentials_provider_and_ttl(
        base_cfg.clone(), Some(Arc::clone(&provider)), Duration::from_secs(30),
    ).unwrap();
    for _ in 0..1000 {
        let (cr, _) = store_long.snapshot_auth_for_date("20261208", false);
        assert_eq!(cr.access_key, "AK_V0");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0, "within TTL, S3 auth fast path must make 0 provider calls");

    // Simulate HTTP 403 forced refresh:
    version.store(2, Ordering::SeqCst);
    let (cr_rot, k_rot) = store_long.snapshot_auth_for_date("20261208", true);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(cr_rot.access_key, "AK_V2");
    assert_eq!(k_rot, oracle_sigv4_key("SK_SECRET_V2", "20261208", "us-east-1"));

    // 3. Outage backoff: under expired TTL + failing provider, 50 calls trigger ONLY 1 refresh attempt!
    calls.store(0, Ordering::SeqCst);
    fail_mode.store(true, Ordering::SeqCst);
    let store_short = Arc::new(S3ObjectStore::new_with_credentials_provider_and_ttl(
        base_cfg, Some(Arc::clone(&provider)), Duration::from_millis(5),
    ).unwrap());
    thread::sleep(Duration::from_millis(12));
    for _ in 0..50 {
        let (cr, _) = store_short.snapshot_auth_for_date("20261208", false);
        assert_eq!(cr.access_key, "AK_V0", "must retain last-known-good creds during Vault outage");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1, "Vault outage backoff must prevent per-request stall storm");

    // 4. Concurrent singleflight refresh: 32 threads hitting expired TTL coalesce into 1 provider call!
    fail_mode.store(false, Ordering::SeqCst);
    version.store(3, Ordering::SeqCst);
    delay_ms.store(25, Ordering::SeqCst);
    calls.store(0, Ordering::SeqCst);
    let store_sf = Arc::new(S3ObjectStore::new_with_credentials_provider_and_ttl(
        S3ConnectionConfig {
            bucket: "b".into(), prefix: String::new(), endpoint: Some("http://127.0.0.1:9000".into()),
            region: "us-east-1".into(), access_key: "AK_V0".into(), secret_key: "SK_SECRET_V0".into(),
            session_token: Some("ST_V0".into()), path_style: true,
        },
        Some(Arc::clone(&provider)),
        Duration::from_millis(250),
    ).unwrap());
    thread::sleep(Duration::from_millis(280));
    let barrier = Arc::new(std::sync::Barrier::new(32));
    let mut handles = Vec::new();
    for _ in 0..32 {
        let st = Arc::clone(&store_sf);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            st.snapshot_auth_for_date("20261208", false).0.access_key.clone()
        }));
    }
    for h in handles {
        assert_eq!(h.join().unwrap(), "AK_V3");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1, "32 concurrent S3 refresh threads must coalesce into 1 provider call");
}
