use rsandbox::config::{S3ConnectionConfig, S3Credentials, S3CredentialsProvider};
use rsandbox::secret::{
    CompiledVaultAllowlist, FileSecretRef, FileSecretStore, ResolverConfig, SecretResolver,
    VaultAuthConfig, VaultClientConfig, VaultKvVersion, VaultTlsConfig,
    vault_path_matches_allowed_prefixes,
};
use rsandbox::storage::object_store::s3::S3ObjectStore;
use serde_json::json;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[test]
#[ignore]
fn bench_vault_hot_paths() {
    // 1. Mock Vault serving a realistic 64-key bundle JSON
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let http_hits = Arc::new(AtomicUsize::new(0));
    let mut big_obj = serde_json::Map::new();
    for i in 0..64 {
        big_obj.insert(
            format!("service_{i}_credential_key"),
            json!(format!("super-secret-value-payload-number-{i:04}-abcdef0123456789")),
        );
    }
    big_obj.insert("target_secret".into(), json!("live-target-value-1234567890"));
    let body_bytes = serde_json::to_vec(&json!({
        "data": { "data": big_obj, "metadata": { "version": 1 } }
    }))
    .unwrap();
    let stop_bg = Arc::clone(&stop);
    let hits_bg = Arc::clone(&http_hits);
    let body_bg = body_bytes.clone();
    let srv_handle = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let hits = Arc::clone(&hits_bg);
            let body = body_bg.clone();
            thread::spawn(move || {
                let mut s = stream;
                let mut reader = BufReader::new(&mut s);
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                        break;
                    }
                }
                drop(reader);
                let resp_body = if line.contains("lookup-self") {
                    br#"{"data":{"ttl":3600,"renewable":false}}"#.to_vec()
                } else {
                    hits.fetch_add(1, Ordering::SeqCst);
                    // Simulate realistic 1ms local-network Vault RTT on cold misses
                    thread::sleep(Duration::from_millis(1));
                    body
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(&resp_body);
            });
        }
    });

    let addr = format!("http://127.0.0.1:{port}");
    let resolver = Arc::new(
        SecretResolver::from_config(ResolverConfig {
            vault_client_cfg: Some(VaultClientConfig {
                addr: addr.clone(),
                namespace: None,
                auth: VaultAuthConfig::Token { token: zeroize::Zeroizing::new("bench-tok".into()) },
                tls: VaultTlsConfig::default(),
                default_kv_version: VaultKvVersion::V2,
                explicit_kv_mount: None,
                timeout: Duration::from_secs(5),
            }),
            vault_config_error: None,
            secret_path: Some("secret/rsandbox/prod".into()),
            secret_file: None,
            cache_ttl: Duration::from_secs(60),
            keychain_allowed_prefixes: vec![
                "secret/rsandbox/sandboxes/".into(),
                "secret/team-a/apps/".into(),
                "secret/team-b/apps/".into(),
                "secret/team-c/apps/".into(),
            ],
        })
        .unwrap(),
    );

    // Bench A: Cached Vault field resolve (50,000 iterations on 64-key doc)
    let _ = resolver.resolve_str("vault://secret/rsandbox/prod#target_secret").unwrap();
    let n_kv = 200_000usize;
    let t0 = Instant::now();
    for _ in 0..n_kv {
        let v = resolver.resolve_str("vault://secret/rsandbox/prod#target_secret").unwrap();
        std::hint::black_box(v);
    }
    let dt_kv = t0.elapsed();

    // Bench A2: Zero-clone cached Vault field resolve_str_arc (200,000 iterations on 64-key doc)
    let t0b = Instant::now();
    for _ in 0..n_kv {
        let v = resolver.resolve_str_arc("vault://secret/rsandbox/prod#target_secret").unwrap();
        std::hint::black_box(v);
    }
    let dt_kv_arc = t0b.elapsed();

    // Bench B: FileSecretStore JSON bundle field lookup (20,000 iterations on 64-key JSON file)
    let tmp = TempDir::new().unwrap();
    let json_path = tmp.path().join("bundle.json");
    fs::write(&json_path, serde_json::to_vec(&serde_json::Value::Object(
        serde_json::from_slice::<serde_json::Value>(&body_bytes).unwrap()["data"]["data"]
            .as_object()
            .unwrap()
            .clone(),
    )).unwrap()).unwrap();
    let fstore = FileSecretStore::new();
    let fref = FileSecretRef::parse(&format!("file://{}#target_secret", json_path.display())).unwrap();
    let _ = fstore.resolve_str(&fref).unwrap();
    let n_file = 20_000usize;
    let t1 = Instant::now();
    for _ in 0..n_file {
        let v = fstore.resolve_str(&fref).unwrap();
        std::hint::black_box(v);
    }
    let dt_file = t1.elapsed();

    // Bench C: Prefix allowlist matching (200,000 iterations across 4 prefixes)
    let prefixes = vec![
        "secret/team-a/apps/".to_string(),
        "secret/team-b/apps/".to_string(),
        "secret/team-c/apps/".to_string(),
        "secret/rsandbox/sandboxes/".to_string(),
    ];
    let n_pfx = 200_000usize;
    let t2 = Instant::now();
    for _ in 0..n_pfx {
        let m = vault_path_matches_allowed_prefixes("secret/data/rsandbox/sandboxes/sbx-1", None, &prefixes);
        std::hint::black_box(m);
    }
    let dt_pfx = t2.elapsed();

    // Bench C2: Pre-compiled allowlist matcher (200,000 iterations across 4 prefixes)
    let compiled_pfx = CompiledVaultAllowlist::compile(&prefixes, None);
    let t2b = Instant::now();
    for _ in 0..n_pfx {
        let m = compiled_pfx.matches("secret/data/rsandbox/sandboxes/sbx-1", VaultKvVersion::Auto, None);
        std::hint::black_box(m);
    }
    let dt_pfx_comp = t2b.elapsed();

    // Bench D: Concurrent cold-miss storm (64 threads hitting same cold Vault path simultaneously)
    resolver.invalidate_cache();
    http_hits.store(0, Ordering::SeqCst);
    let t3 = Instant::now();
    let mut handles = Vec::new();
    for _ in 0..64 {
        let r = Arc::clone(&resolver);
        handles.push(thread::spawn(move || {
            let v = r.resolve_str("vault://secret/rsandbox/prod#target_secret").unwrap();
            assert_eq!(v.as_str(), "live-target-value-1234567890");
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let dt_storm = t3.elapsed();
    let storm_hits = http_hits.load(Ordering::SeqCst);

    // Bench D2: Concurrent cold-miss storm (128 threads hitting same cold Vault path simultaneously)
    resolver.invalidate_cache();
    http_hits.store(0, Ordering::SeqCst);
    let t3b = Instant::now();
    let mut handles128 = Vec::new();
    for _ in 0..128 {
        let r = Arc::clone(&resolver);
        handles128.push(thread::spawn(move || {
            let v = r.resolve_str("vault://secret/rsandbox/prod#target_secret").unwrap();
            assert_eq!(v.as_str(), "live-target-value-1234567890");
        }));
    }
    for h in handles128 {
        h.join().unwrap();
    }
    let dt_storm128 = t3b.elapsed();
    let storm128_hits = http_hits.load(Ordering::SeqCst);

    // Bench E: Dynamic S3 credentials lookup (raw provider vs CachedS3Auth + pre-derived SigV4 key)
    let r_s3 = Arc::clone(&resolver);
    let s3_prov: S3CredentialsProvider = Arc::new(move || {
        Ok(S3Credentials {
            access_key: r_s3.resolve_str("vault://secret/rsandbox/prod#service_0_credential_key")?.to_string(),
            secret_key: r_s3.resolve_str("vault://secret/rsandbox/prod#service_1_credential_key")?.to_string(),
            session_token: Some(r_s3.resolve_str("vault://secret/rsandbox/prod#service_2_credential_key")?.to_string()),
        })
    });
    let s3_store = S3ObjectStore::new_with_credentials_provider(
        S3ConnectionConfig {
            bucket: "bench-bucket".into(),
            prefix: "pfx".into(),
            endpoint: Some("http://127.0.0.1:9000".into()),
            region: "us-east-1".into(),
            access_key: "init-ak".into(),
            secret_key: "init-sk".into(),
            session_token: None,
            path_style: true,
        },
        Some(Arc::clone(&s3_prov)),
    )
    .unwrap();
    let n_s3 = 50_000usize;
    let t4 = Instant::now();
    for _ in 0..n_s3 {
        let c = s3_prov().unwrap();
        std::hint::black_box(c);
    }
    let dt_s3 = t4.elapsed();

    let _ = s3_store.snapshot_auth_for_date("20261208", false);
    let n_s3_cached = 200_000usize;
    let t4b = Instant::now();
    for _ in 0..n_s3_cached {
        let snap = s3_store.snapshot_auth_for_date("20261208", false);
        std::hint::black_box(snap);
    }
    let dt_s3_cached = t4b.elapsed();

    stop.store(true, Ordering::SeqCst);
    let _ = std::net::TcpStream::connect(format!("127.0.0.1:{port}"));
    let _ = srv_handle.join();

    println!("=== VAULT BENCHMARK ===");
    println!("A.  Cached KV resolve_str (64-key doc):      {:.1} ns/op ({} ops in {:?})", dt_kv.as_nanos() as f64 / n_kv as f64, n_kv, dt_kv);
    println!("A2. Cached KV resolve_str_arc (64-key doc):  {:.1} ns/op ({} ops in {:?})", dt_kv_arc.as_nanos() as f64 / n_kv as f64, n_kv, dt_kv_arc);
    println!("B.  File JSON resolve (64-key file, w/stat): {:.1} ns/op ({} ops in {:?})", dt_file.as_nanos() as f64 / n_file as f64, n_file, dt_file);
    println!("C.  Allowlist prefix match (4 pfxs, raw):    {:.1} ns/op ({} ops in {:?})", dt_pfx.as_nanos() as f64 / n_pfx as f64, n_pfx, dt_pfx);
    println!("C2. Allowlist prefix match (4 pfxs, comp):   {:.1} ns/op ({} ops in {:?})", dt_pfx_comp.as_nanos() as f64 / n_pfx as f64, n_pfx, dt_pfx_comp);
    println!("D.  64-thread cold-miss storm:               {:?}, vault HTTP hits = {}", dt_storm, storm_hits);
    println!("D2. 128-thread cold-miss storm:              {:?}, vault HTTP hits = {}", dt_storm128, storm128_hits);
    println!("E.  Dynamic S3 creds provider (3x resolve):  {:.1} ns/op ({} ops in {:?})", dt_s3.as_nanos() as f64 / n_s3 as f64, n_s3, dt_s3);
    println!("E2. S3 CachedS3Auth + SigV4 key snapshot:    {:.1} ns/op ({} ops in {:?})", dt_s3_cached.as_nanos() as f64 / n_s3_cached as f64, n_s3_cached, dt_s3_cached);
}
