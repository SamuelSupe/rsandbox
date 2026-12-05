use rsandbox::crypto::random_token_hex;
use rsandbox::error::ErrorCode;
use rsandbox::storage::object_store::{build_object_store, parse_object_store_config};
use std::io::Write;
use std::sync::Barrier;

#[test]
#[ignore = "requires an expressly configured, writable S3 test prefix"]
fn live_s3_conditional_mutations() {
    let url = std::env::var("RSANDBOX_TEST_S3_URL").expect("provide s3://bucket/test-prefix");
    assert!(
        url.strip_prefix("s3://")
            .and_then(|s| s.split_once('/'))
            .is_some_and(|(b, p)| !b.is_empty() && !p.trim_matches('/').is_empty())
    );
    let config = parse_object_store_config(
        &url,
        std::env::var("RSANDBOX_S3_ENDPOINT").ok(),
        std::env::var("AWS_REGION").unwrap_or_else(|_| "us-east-1".into()),
        None,
        None,
        true,
    )
    .unwrap();
    let store = build_object_store(&config).unwrap();
    let store = store.as_ref();
    let key = format!("cas-{}", random_token_hex(16).unwrap());
    let first = store
        .put_conditional(&key, b"original", None)
        .unwrap()
        .etag
        .unwrap();
    // Clean only the object this invocation created.
    struct TestObject<'a>(
        &'a dyn rsandbox::storage::object_store::ObjectStore,
        &'a str,
    );
    impl Drop for TestObject<'_> {
        fn drop(&mut self) {
            if matches!(self.0.head(self.1), Ok(Some(_))) {
                self.0.delete(self.1).expect("clean up live S3 test key");
            }
        }
    }
    let _cleanup = TestObject(store, &key);
    assert_eq!(
        store
            .put_conditional(&key, b"duplicate", None)
            .unwrap_err()
            .code,
        ErrorCode::SyncConflict
    );
    let gate = Barrier::new(8);
    let key = key.as_str();
    let first = first.as_str();
    let (winner, tag) = std::thread::scope(|scope| {
        let mut writers = Vec::new();
        for byte in 0..8u8 {
            let gate = &gate;
            writers.push(scope.spawn(move || {
                gate.wait();
                (byte, store.put_conditional(key, &[byte], Some(first)))
            }));
        }
        let mut winners = Vec::new();
        for writer in writers {
            let (byte, result) = writer.join().unwrap();
            match result {
                Ok(m) => winners.push((byte, m.etag.unwrap())),
                Err(e) => assert_eq!(e.code, ErrorCode::SyncConflict),
            }
        }
        assert_eq!(winners.len(), 1);
        winners.pop().unwrap()
    });
    assert_eq!(store.get(key).unwrap().unwrap(), vec![winner]);
    let mut source = tempfile::NamedTempFile::new().unwrap();
    source.write_all(b"streamed").unwrap();
    assert_eq!(
        store
            .put_file_conditional(key, source.path(), Some(first))
            .unwrap_err()
            .code,
        ErrorCode::SyncConflict
    );
    let tag = store
        .put_file_conditional(key, source.path(), Some(&tag))
        .unwrap()
        .etag
        .unwrap();
    let stale = store.delete_conditional(key, first).unwrap_err();
    assert_eq!(
        store.get(key).unwrap().as_deref(),
        Some(b"streamed".as_slice())
    );
    if std::env::var_os("RSANDBOX_TEST_UNSUPPORTED_DELETE").is_some() {
        assert_eq!(stale.code, ErrorCode::ObjectStoreError);
        assert!(store.delete_conditional(key, &tag).is_err());
        assert_eq!(
            store.get(key).unwrap().as_deref(),
            Some(b"streamed".as_slice())
        );
    } else {
        assert_eq!(stale.code, ErrorCode::SyncConflict);
        store.delete_conditional(key, &tag).unwrap();
        assert!(store.head(key).unwrap().is_none());
    }
}
