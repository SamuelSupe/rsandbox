//! Reproducible release-mode orchestrator benchmarks (`cargo test -p rsandbox-orch --release --test perf_benchmark -- --ignored --nocapture`).
use chrono::Utc;
use rsandbox_orch::model::AuditListQuery;
use rsandbox_orch::state::{AuditEvent, StateStore};
use std::time::Instant;
use tempfile::TempDir;

#[test]
#[ignore]
fn bench_all_orch() {
    println!("=== RSANDBOX-ORCH BENCHMARKS (release) ===");

    // 1. StateStore::list_audit_events filtering 15,000 events (~3.5 MiB) for a specific sandbox_id
    {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::new(tmp.path()).unwrap();
        let mut lines = Vec::with_capacity(15_000);
        let now = Utc::now();
        for i in 0..15_000 {
            let sbx = if i % 2000 == 0 {
                "orch_needle_target".to_string()
            } else {
                format!("orch_other_{:05}", i % 500)
            };
            let ev = AuditEvent {
                timestamp: now,
                outcome: Default::default(),
                kind: "sandbox.exec".into(),
                actor: None,
                sandbox_id: Some(sbx),
                node_id: Some(format!("worker-{}", i % 16)),
                detail: format!("exec completed in {}ms with exit_code=0 payload_padding_abcdef0123456789", i % 100),
            };
            lines.push(serde_json::to_string(&ev).unwrap());
        }
        store.append_events_lines(&lines);

        let q = AuditListQuery {
            sandbox_id: Some("orch_needle_target".into()),
            node_id: None,
            kind: None,
            limit: Some(50),
            ..Default::default()
        };
        let t0 = Instant::now();
        for _ in 0..20 {
            let out = store.list_audit_events(&q, "ctrl-1").unwrap();
            assert_eq!(out.events.len(), 8);
        }
        let elapsed = t0.elapsed();
        println!(
            "1. state_store_list_audit_15k_filtered (20 runs): {:.3} ms ({:.3} ms/op)",
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e3 / 20.0
        );
    }
}
