# Formal Specification, Proofs, and Counterexamples of Implicit Invariants in `rsandbox`

> **Scope (`v0.5.8`)**: Exhaustive formal analysis of **44 implicit safety, security, concurrency, crash-recovery, cryptographic, and algorithmic invariants** across `rsandbox` (`src/`), `rsandbox-orch` (`crates/rsandbox-orch/src/`), the Vault/OpenBao secret subsystem (`src/secret/`), the TypeScript/Python SDKs (`sdks/`), and the Web UI (`ui/`), extended with the `v0.5.8` deep review security, crash-durability, and generalization guarantees (`RT-01`..`RT-10`, `ST-01`..`ST-12`, `OR-01`..`OR-12`, `SU-01`..`SU-14`). Verified via deterministic property-based test suites (39/39), bounded finite-state model checkers, Z3 4.13.3 `QF_BV` SMT proofs (23/23 `unsat`) over actual emitted Seccomp-BPF bytecode, and the dedicated `v0.5.8` deep review regression suites (`tests/review_runtime_regressions.rs`, `tests/review_storage_regressions.rs`, `crates/rsandbox-orch/tests/review_orch_regressions.rs`; 415/415 tests passed in OrbStack Linux).
>
> **Status Taxonomy**:
> - **PROVEN**: Holds in the codebase; accompanied by a formal proof and property-based verification.
> - **RESTORED & PROVEN**: Violated in baseline `97dea76` (concrete minimal counterexample given), fixed in this revision, formally proven over the repaired transition system, and guarded by a deterministic property test.
> - **REFUTED / BOUNDED (Architectural Counterexample)**: Proven to admit a counterexample under an unconstrained adversary due to an OS, cloud-API, or information-theoretic boundary; exact residual precondition / trust boundary is formally characterized.

---

## Master Invariant Matrix

| ID | Domain | Invariant Name | Baseline (`97dea76`) | Current Status | Executable Verification |
|---|---|---|---|---|---|
| **I-01** | Crypto | AEAD Chunk Framing Integrity & Cross-Context Non-Transferability | Holds | **PROVEN** | `tests/property_tests.rs::prop_aead_roundtrip_tamper_and_aad_swap_defense` |
| **I-02** | Crypto | Framed Wire-Length Monotonicity & Non-Overflow | Violated | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_encrypted_framed_size_no_overflow_and_exact_wire_len` |
| **I-03** | Crypto/FS | Stage 1 Live Tmpfs Confinement (`SYNC_IN` / `FLUSH_NOW`) | Violated (CRITICAL) | **RESTORED & PROVEN** | `src/storage/encrypted_ws.rs` anchored `openat(O_DIRECTORY\|O_NOFOLLOW)` + `(dev,ino)` |
| **I-04** | Crypto/FS | Delta In-Place Flush Equivalence, POSIX Durability & Crash-Recovery Atomicity | Violated (power-loss `FM-02`) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_enc_delta_flush_equivalence_and_crash_recovery` + 24-state crash MC |
| **I-05** | Crypto/Sync | Encrypted Sandbox Anti-Downgrade & `sandbox_id` Binding | Violated (HIGH) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_sync_rejects_sandbox_id_mismatch_and_encryption_downgrade` |
| **I-06** | Crypto/Sync | Encrypted Index / Sync Blob Completeness (`.rsbx_*` Filenames) | Violated (HIGH) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_encrypted_ws_rsbx_prefixed_filenames_survive_sync` |
| **I-07** | Kernel | Seccomp-BPF 64-bit Non-Bypass (`prctl`, `ioctl` TTY & `socket`/`socketpair` Domains) | Violated (CRITICAL + `RT-08`) | **RESTORED & PROVEN** | `prop_seccomp_prctl_dumpable_*`, `prop_seccomp_ioctl_tty_and_socket_domain_guards_64bit_non_bypass` + 23/23 Z3 `QF_BV` |
| **I-08** | Kernel | `CliBound` Executable Mapping Allowlist & OpenSSL Config Masking | Violated (HIGH) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_caller_id_exec_mapping_allowlist_blocks_writable_paths` |
| **I-09** | Kernel | Per-CLI Socket Ownership Authenticity (`CallerVerifier`) | Violated (CRITICAL) | **REFUTED (Counterexample C1)** | Architectural OS boundary (`SCM_RIGHTS` in-flight FD hiding) |
| **I-10** | Network | L7 Host/SNI Canonicality, ECH/ESNI Blocking & RFC 6890 SSRF | Violated (HIGH) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_net_rule_l7_and_ssrf_reject_multidot_ech_and_special_ipv6` |
| **I-11** | Network/OCI | Registry Redirect Origin Equivalence & Credential Confinement | Violated (HIGH) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_oci_url_origin_rejects_backslash_userinfo_and_malformed_authority` |
| **I-12** | Filesystem | Workspace Symlink Confinement Under `fs_cp_in` | Violated (HIGH) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_fs_cp_in_symlink_confinement_never_escapes_workspace` |
| **I-13** | Filesystem | In-Workspace Symlink Preservation on `fs_write` / `fs_patch` | Violated (HIGH) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_fs_write_and_patch_preserve_in_workspace_symlinks` |
| **I-14** | Filesystem | Unified Diff EOF Newline Roundtrip & SIMD Grep Equivalence | Violated (EDGE) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_unified_diff_eof_newline_and_grep_fast_path_equivalence` |
| **I-15** | Archive/Img | Tar Stream Decompression Budget & Self-Hardlink Safety | Violated (HIGH) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_tar_unpack_handles_self_hardlink_without_deleting_file` |
| **I-16** | Image | Local-vs-Remote Pinned `image_digest` Consistency | Violated (HIGH) | **REFUTED (Counterexample C3)** | Dual digest semantics (`RSBX_TREE_V1` vs `tar.gz` SHA-256) |
| **I-17** | Snapshot | Point-in-Time Snapshot Fork Isolation (`vfs_rootfs` Non-Leak) | Violated (MED-HIGH) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_fork_from_snapshot_never_leaks_post_snapshot_vfs_rootfs` |
| **I-18** | SQLite | SQLite Sandbox Confinement, `TEMP` Quota & Catalog Non-Exposure | Violated (MED-HIGH) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_sqlite_blocks_pragma_tvf_view_catalog_and_temp_quota` |
| **I-19** | Storage | `LocalBucketStore` Prefix-Pruning Exactness | N/A (new fast path) | **PROVEN** | `tests/property_tests.rs::prop_local_bucket_prefix_pruning_matches_full_scan` |
| **I-20** | Storage | Strict `DataMountSpec` `enc=` Prefix Parsing | Violated (MED) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_data_mount_parse_strict_enc_prefix` |
| **I-21** | Distributed | Monotonic `lease_epoch` Fencing & Non-Resurrection After Delete | Violated (HIGH) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_sync_check_fence_blocks_post_delete_resurrection` |
| **I-22** | Distributed | Cross-Sandbox `ObjectStoreRw` Prefix Exclusion & Storage-Level Volume Fencing (`_volumes/`) | Violated (HIGH + `FM-04`) | **RESTORED & BOUNDED (C2)** | `prop_rw_volume_cross_sandbox_prefix_exclusion`, `prop_volume_write_fence_cross_sandbox_exclusion_and_epoch_monotonicity` |
| **I-23** | Distributed | Cluster Lifecycle Safety (Fork Singleflight, `Terminating` Lease, Offline Uncordon, Local Pin, Warm Digest, Fork Profile) | Violated (CRIT/HIGH) | **RESTORED & PROVEN** | `crates/rsandbox-orch/tests/property_tests.rs::prop_controller_uncordon_heartbeat_pin_warm_claim_and_fork_profile` |
| **I-24** | Auth/Crypto | HMAC Ticket Domain Separation (`LeaseTicket` vs `PtyTicket`) & KMS File Hygiene | Holds / Violated (KMS) | **RESTORED & PROVEN** | `prop_ticket_domain_separation_and_tamper_rejection`, `prop_kms_key_loading_preserves_spaces_strips_crlf_and_caps_size` |
| **I-25** | Redaction | Wu-Manber Leftmost-Longest Equivalence, Non-Self-Corruption & Base64 Core Bound | Violated (MED) | **RESTORED & BOUNDED (C4)** | `crates/rsandbox-orch/tests/property_tests.rs::prop_secret_redactor_completeness_variants_and_no_self_corruption` |
| **I-26** | MCP Security | MCP `keychain_isolated` Boundary, `display_command` Masking & `FsRead` Resource Soundness | Violated (HIGH) | **RESTORED & PROVEN** | `prop_mcp_resources_respects_subpaths_template_enum_and_max_bytes`, `prop_mcp_forbidden_env_keys_case_insensitive_blocking` |
| **I-27** | HTTP/Sec | Loopback DNS-Rebinding Enforcement Across HTTP/1.0 & HTTP/1.1 | Violated (MED) | **RESTORED & PROVEN** | `crates/rsandbox-orch/tests/property_tests.rs::prop_http10_missing_host_and_non_loopback_host_rejected` |
| **I-28** | Concurrency | Persistent Session `Busy` Liveness & `RingLogBuffer` Snapshot Equivalence | Violated (HIGH) | **RESTORED & PROVEN** | `prop_session_busy_recovers_to_failed_on_cancellation`, `prop_ring_log_buffer_snapshot_matches_naive_filter` |
| **I-29** | Observability | Audit Log Indexed Filter Equivalence (`StateStore`) | N/A (new fast path) | **PROVEN** | `crates/rsandbox-orch/tests/property_tests.rs::prop_state_store_audit_filter_fast_path_matches_naive` |
| **I-30** | Clients | Non-Idempotent Direct Fallback Safety (TS SDK), Keychain Path Normalization (Py/UI) & Quote-Aware Prometheus Parsing (UI) | Violated (MED-HIGH) | **RESTORED & PROVEN** | `sdks/typescript/tests/unit.test.mjs`, `sdks/python/tests/test_unit.py`, `ui/tests/unit.test.mjs` |
| **I-31** | Vault/Sec | `VAULT_ADDR` Authority Canonicality & Zero-Redirect Token Confinement | Violated (V-BUG-1) | **RESTORED & PROVEN** | `tests/vault_property_tests.rs::prop_vbug1_vault_addr_rejects_userinfo_backslash_empty_host_port0_traversal` |
| **I-32** | Vault/Sec | KV-Version-Aware Segment-Boundary Allowlist Confinement & Compiled Equivalence | Violated (V-BUG-2) | **RESTORED & PROVEN** | `tests/vault_property_tests.rs::prop_vbug2_allowlist_kv1_vs_kv2_data_confinement_and_compiled_equivalence` |
| **I-33** | Vault/Mem | Zero-Disk Token Custody, `ZeroizingDoc` Heap Hygiene & Child Env Scrubbing | Violated (V-BUG-3) | **RESTORED & BOUNDED (C6)** | `tests/vault_property_tests.rs::prop_vbug3_vbug5_canonical_cache_singleflight_eviction_and_base64` |
| **I-34** | Vault/Auth | Vault Token Lifecycle Liveness, Decay Re-Login & Static-Token Expiry Soundness | Violated (V-BUG-4) | **RESTORED & PROVEN** | `tests/vault_property_tests.rs::prop_vbug4_token_lifecycle_renew_bounds_decay_and_fsm` |
| **I-35** | Vault/Conc | Canonical KV Cache Equivalence, Singleflight Coalescing & Non-Cliff Eviction | Violated (V-BUG-5) | **RESTORED & BOUNDED (C7)** | `tests/vault_property_tests.rs::prop_vbug3_vbug5_canonical_cache_singleflight_eviction_and_base64` |
| **I-36** | Vault/FS | TOCTOU-Free Single-FD File Secret Reading, Symlink Rotation & Dotenv/JSON Equivalence | Violated (V-BUG-6) | **RESTORED & PROVEN** | `tests/vault_property_tests.rs::prop_vbug6_file_secret_store_dotenv_json_raw_and_symlink_rotation` |
| **I-37** | Vault/Orch | `RSBKV1` AEAD Domain Separation & Exact `has_vault_keychain` State-Machine Invariant | Violated (V-BUG-7) | **RESTORED & PROVEN** | `crates/rsandbox-orch/tests/property_tests.rs::prop_vbug7_controller_has_vault_keychain_flag_exact_invariant_and_no_wire_leak` |
| **I-38** | Vault/S3 | S3 Live Credential Cache Freshness, Outage Backoff, Singleflight & SigV4 Equivalence | Violated (V-BUG-8) | **RESTORED & PROVEN** | `tests/vault_property_tests.rs::prop_vbug8_s3_auth_cache_sigv4_equivalence_backoff_singleflight_and_403_refresh` |
| **I-39** | OIDC/Crypto | OIDC BFF PKCE/Nonce Integrity, Pure-`ring` JWS/JWKS & HKDF Stateless Cookies | N/A (`v0.5.0`) | **PROVEN** | `crates/rsandbox-orch/tests/oidc_e2e.rs`, `oidc::tests::*` |
| **I-40** | OIDC/RBAC | Fail-Closed Console RBAC, Strict Same-Origin/CSRF & Auth-Header Precedence | N/A (`v0.5.0`) | **PROVEN** | `crates/rsandbox-orch/tests/oidc_e2e.rs::oidc_hardened_origin_auth_headers_cooldown_concurrency_and_cli_validation` |
| **I-41** | Storage/Sync | Crash-Atomic Multi-Layer Commits, Versioned Object GC, Snapshot Generation Isolation & Fail-Closed Deletion Markers | Violated (`v0.5.0` audits R1–R4) | **RESTORED & PROVEN** | `tests/p1_audit_regressions.rs`, `tests/p1_round2_regressions.rs`, `tests/p1_round3_regressions.rs`, `tests/p1_round4_regressions.rs` |
| **I-42** | Orch/Sessions | Mixed-Version Compatibility, Idempotent Fork Recovery, Snapshot Session Invalidation & Causal REPL Output Draining | Violated (`v0.5.0` audits R1–R4) | **RESTORED & PROVEN** | `crates/rsandbox-orch/tests/p1_orch_regressions.rs`, `crates/rsandbox-orch/tests/pg_ha_e2e.rs` |
| **I-43** | Concurrency/Sync | Interactive Subprocess Startup-Lock Synchronization & Teardown/Cancellation Flush Mutual Exclusion | Violated (`FM-05`/`FM-06`/`OR-05`/`OR-07`) | **RESTORED & PROVEN** | `prop_session_busy_recovers_to_failed_on_cancellation`, `p1_orch_regressions.rs` + bounded FSM MC |
| **I-44** | Clients/API | Client URL Single-Segment Path & Keychain Key Canonicalization + Scoped 403 Direct-Worker Fallback | Violated (`OR-01`/`OR-10`/`OR-13`) | **RESTORED & PROVEN** | `sdks/typescript/tests/unit.test.mjs`, `sdks/python/tests/test_unit.py`, `ui/tests/unit.test.mjs`, `ctl.rs` |

---

## Domain A — Cryptography & Zero-Plaintext Storage (I-01 .. I-06)

### I-01: AEAD Chunk Framing Integrity & Cross-Context Non-Transferability — **PROVEN**

**Formal Specification**:
Let $K \in \{0,1\}^{256}$ be a sandbox DEK, $C = (\text{sandbox\_id}, \text{domain}, \text{rel\_path})$ a context triple, and $P \in \{0,1\}^*$ a plaintext split into $n = \max(1, \lceil |P| / B \rceil)$ chunks ($B = 65536$). Let $\text{Enc}_K(C, P)$ emit header $H = (\text{MAGIC}, \text{version}, N_0 \xleftarrow{\$} \{0,1\}^{96})$ followed by framed chunks $F_0, \dots, F_{n-1}$ where chunk $i$ is authenticated with:
- Derived nonce $N_i = N_0 \oplus \text{BE96}(i)$ (strictly distinct for all $0 \le i < 2^{64}$).
- AAD $A_i = \text{Encode}(C, i, \mathbb{1}[i = n - 1])$.

**Theorem 1 (INT-CTXT across chunks and contexts)**: Under the IND-CPA and INT-CTXT security of AES-256-GCM (NIST SP 800-38D):
1. *(No silent truncation)* Any strict prefix $F_0 \dots F_{k-1}$ ($k < n$) lacks a valid chunk with `is_final = 1` and fails decryption.
2. *(No trailing garbage)* Any suffix appended after $F_{n-1}$ fails `finish_auth()` / trailing-EOF verification.
3. *(No chunk reorder/duplication)* Replacing $F_i$ with $F_j$ ($i \ne j$) mismatches both $N_i$ and $i \in A_i$.
4. *(No cross-file / cross-sandbox swap)* For any $C' \ne C$, length-prefixed encoding of $C$ guarantees $A_i(C) \ne A_i(C')$, so $\text{Dec}_K(C', \text{Enc}_K(C, P)) = \bot$ except with negligible probability $\le n \cdot 2^{-128}$.

**Proof Sketch**: Length-prefixed AAD serialization is injective over $(\text{sandbox\_id}, \text{domain}, \text{rel\_path}, i, \text{final})$. For a fixed random 96-bit $N_0$, the XOR mapping $i \mapsto N_0 \oplus \text{BE96}(i)$ is bijective on $i \in [0, 2^{64}-1]$, preventing nonce reuse within a stream. Both the single-chunk fast path and streaming `EncryptWriter`/`DecryptReader` in `src/crypto.rs` compute identical $H, N_0, A_0$ and identical cached `LessSafeKey`, preserving bit-for-bit wire compatibility. $\square$

---

### I-02: Framed Wire-Length Monotonicity & Non-Overflow — **RESTORED & PROVEN**

**Formal Specification**:
$$\forall L \in [0, 2^{64}-1]: \quad \text{encrypted\_framed\_size}(L) \text{ terminates without panic/wrap}, \quad \text{and } \forall L \le 2^{64}-1-H-O(L): \text{encrypted\_framed\_size}(L) = |\text{Enc}_K(C, 0^L)|.$$

**Counterexample (Baseline `97dea76`, `src/crypto.rs:25-34`)**:
For $L = 2^{64} - 1$, `plain_len + header_overhead` wrapped / panicked on arithmetic overflow in debug builds and wrapped to a tiny value in release builds (breaking quota pre-checks).

**Fix & Proof**:
Replaced unchecked `+` with `saturating_add` across chunk-count computation and overhead accumulation. For every practical plaintext size $L$, let $c = \max(1, \lceil L / B \rceil)$ ($B = 65536$). The exact wire length is $22 + L + 20c$ (header 22B = 8B magic + 2B ver + 12B nonce; per-chunk 20B = 4B len + 16B GCM tag). Because $c$ is monotonically non-decreasing in $L$ and `saturating_add` is monotone on $[0, 2^{64}-1]$, monotonicity holds globally without overflow. $\square$

---

### I-03: Stage 1 Live Tmpfs Confinement (`SYNC_IN` / `FLUSH_NOW`) — **RESTORED & PROVEN**

**Formal Specification**:
Let $R_{\text{tmpfs}}$ be the RAM `tmpfs` mountpoint created by Stage 1 in `mnt_ns_1` (where host `/` remains visible) and bind-mounted as `/workspace` in live untrusted Stage 2 (`mnt_ns_2`). Let $P_{\text{host}}$ denote any filesystem inode outside mount device $\text{dev}(R_{\text{tmpfs}})$.
$$\forall \text{op} \in \{\text{SYNC\_IN}, \text{FLUSH\_NOW}\}, \forall \text{concurrent guest symlink swaps}: \quad \text{InodeAccessed}(\text{op}) \subseteq \{ x \mid \text{dev}(x) = \text{dev}(R_{\text{tmpfs}}) \}.$$

**Counterexample (Baseline `97dea76`, `src/storage/encrypted_ws.rs:380-484, 649-661`)**:
1. `ensure_confined_tmpfs_dir` returned an unanchored `PathBuf`. Between validation and `decrypt_file_atomic` / `set_permissions` / `force_remove_dir_all`, live Stage 2 executed `rename("/workspace/d", "/workspace/old"); symlink("/home/user/.ssh", "/workspace/d")`. Stage 1 resolved `/workspace/d/target` via host `/` and wrote/deleted arbitrary host files.
2. In `FLUSH_NOW` backdating, Stage 1 opened `tmpfs_dir.join(rel)` with `O_WRONLY | O_NOFOLLOW` (which still follows intermediate directory symlinks) and checked only `wm.ino() == recorded_meta.ino()` without `wm.dev() == recorded_meta.dev()`.

**Fix & Proof**:
1. `open_anchored_tmpfs_dir` (`src/storage/encrypted_ws.rs`) opens `tmpfs_root` via `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, then descends strictly one path component at a time via `openat(cur_fd, comp, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` (rejecting `.`, `..`, NUL, and symlinks at the kernel VFS layer). Because every step holds an open kernel `struct file` referencing a directory inode strictly inside `tmpfs_root`, renaming any ancestor directory cannot redirect subsequent `openat`/`unlinkat`/`renameat` operations outside the tmpfs subtree.
2. Backdating verifies **both** `wm.dev() == recorded_meta.dev()` and `wm.ino() == recorded_meta.ino()` on the opened FD before `futimens`, eliminating cross-mount inode collision.
3. Furthermore, in `src/runtime/linux/mod.rs`, `*prev_enc_index = Some(next_idx)` is updated **immediately** after `flush_tmpfs_to_encrypted_cache_returning_index` commits to disk (before upper/volume flushes), proving that partial downstream flush errors (`ENOSPC`) can never cause a subsequent `SYNC_IN` to mistake the just-flushed state for an external host edit (**CORE-BUG-16**).
4. *(v0.5.8 `RT-01` Stage 1 Overlay Packing)* Linux `append_dir_deterministic` in `src/image/mod.rs` is strictly `dirfd`-anchored (`openat(O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)`, `fstatat(AT_SYMLINK_NOFOLLOW)`, `openat(O_NOFOLLOW)`, `readlinkat`, and `st_dev == root_dev` verification prior to any `fchmod`), closing live `upper` tmpfs symlink-swap TOCTOU host file exfiltration; benign concurrent `EINVAL`/`ENOENT`/`ELOOP` on `read_link` are handled in `src/runtime/linux/mod.rs`. $\square$

---

### I-04: Delta In-Place Flush Equivalence, POSIX Durability & Crash-Recovery Atomicity — **RESTORED & PROVEN**

**Formal Specification**:
Let $W$ be the plaintext workspace tree in `tmpfs`, $E_t$ the encrypted on-disk workspace directory (`ct_root`), and $I_t = \text{Index}(E_t)$ the authenticated `.encrypted_index.json` at step $t$. Let $\text{FullFlush}(W)$ be the reference full re-encryption, and $\text{DeltaFlush}(W, E_t, I_t)$ be the O($M$) incremental flush for $M$ changed paths (`flush_tmpfs_to_encrypted_dir_returning_index` and `commit_encrypted_delta_with_deletes` in `src/storage/encrypted_ws.rs`).
1. *(Functional Equivalence)* For any mutation sequence $W_0 \to W_1 \to \dots \to W_k$, decrypting $\text{DeltaFlush}(W_k, E_{k-1}, I_{k-1})$ yields a tree bit-for-bit identical (content, mode, symlink targets, directory structure) to decrypting $\text{FullFlush}(W_k)$.
2. *(SIGKILL & Power-Loss Crash Atomicity)* If `SIGKILL` or host power loss occurs at any atomic step during $\text{DeltaFlush}$ (or during a full-swap fallback using `.previous` + `.staging`) — or even partway through a prior `recover_flush_paths` attempt (double-crash):
   - Before durable commit of `.encrypted_index.json.pending` $\to$ `.encrypted_index.json`: `recover_flush_paths` validates the full `.delta_added.json` manifest before unlinking newly added uncommitted blobs, restores replaced/deleted blobs from `.delta_bak` (or swaps `.previous` back to `ct_root`), propagates I/O errors without discarding backups, and yields valid committed state $E_{t-1}$ with zero orphan artifacts.
   - After durable commit of `.encrypted_index.json`: every entry in $I_t$ already has its fsynced ciphertext blob durably renamed into `ct_root`, and `recover_flush_paths` removes leftover `.delta_bak` / `.delta_added.json` / `.previous` / `.staging`, leaving valid state $E_t$.

**Counterexample (`v0.5.6` — `FM-02`)**:
In `v0.5.6`, `flush_tmpfs_to_encrypted_dir_returning_index` encrypted staged blobs without calling `sync_data()` and renamed `.encrypted_index.json.pending` over `.encrypted_index.json` without `sync_dir` barriers on modified ciphertext directories or the index parent directory. Under host power loss (reordered ext4/XFS metadata/data writeback), the renamed index could survive pointing to an unpersisted or zero-length ciphertext inode (`CryptoAuthFailed`).

**Fix & Proof**:
Both `flush_tmpfs_to_encrypted_dir_returning_index` and `commit_encrypted_delta_with_deletes` (`src/storage/encrypted_ws.rs`) enforce the strict POSIX durability commit protocol:
1. Stage all new/modified blobs into `ct_root.staging` via `encrypt_reader_to_stage_synced` (calling `File::sync_data()` before close).
2. Persist `.encrypted_index.json.pending` via `save_encrypted_index_at` (`atomic_write_file(..., fsync=true)`).
3. Back up every overwritten/deleted pre-existing blob into `ct_root.delta_bak` (`hard_link` or `copy_file_atomic(..., fsync=true)`), persist newly added relative paths in `ct_root.delta_added.json` (`atomic_write_file(..., fsync=true)`), and call `sync_dirs_for_rels(&delta_bak, ...)`.
4. Rename staged blobs into `ct_root`, unlink deleted blobs, and issue `sync_dirs_for_rels(ct_root, ...)` + `sync_dir(index_parent)` before the commit point.
5. **Commit point**: atomic `rename(.encrypted_index.json.pending, .encrypted_index.json)` followed by `sync_dir(index_parent)`.
6. Clean up `.delta_bak`, `.delta_added.json`, and `.staging`.
Full-swap fallback likewise calls `sync_dirs_for_rels(&stage_path, ...)`, swaps `ct_root -> .previous` and `.staging -> ct_root`, issues `sync_dir(ct_parent)` / `sync_dir(index_parent)`, commits `.pending -> index_path`, and calls `sync_dir(index_parent)`. Exhaustive bounded model checking over all 24 power-loss & mid-recovery crash states yields **0 violations**; verified with double-crash recovery idempotency in `prop_enc_delta_flush_equivalence_and_crash_recovery`. $\square$

---

### I-05: Encrypted Sandbox Anti-Downgrade & `sandbox_id` Binding — **RESTORED & PROVEN**

**Formal Specification**:
For any local sandbox $S$ with ID `id` and local config `prev_cfg`, and remote `(remote_cfg, remote_manifest)` fetched from `sandboxes/{id}/_meta/*`:
1. `remote_manifest.sandbox_id == id` $\land$ `remote_cfg.id == id`.
2. `remote_manifest.encrypted == remote_cfg.encryption.is_some()`.
3. `prev_cfg.encryption.is_some()` $\implies$ `remote_cfg.encryption.is_some()` (monotonic encryption — never downgrade).
4. `finish_mirror(expected_id, ...)` always addresses `sandboxes/{expected_id}/...`, never trusting `manifest.sandbox_id`.

**Counterexample (Baseline `97dea76`, `src/storage/object_store/sync.rs:443-455, 1070, 1352-1429`)**:
- Setting `"encrypted": false` with plaintext `entries` in a remote manifest bypassed AEAD manifest authentication during pull into an encrypted sandbox.
- Placing `"sandbox_id": "sbx_A", "mirror_pending": true` inside `sandboxes/sbx_B/_meta/manifest.json` caused pushing `sbx_B` to target `sandboxes/sbx_A/...` in `finish_mirror`.

**Proof**: `fetch_remote_manifest_with_etag` rejects `manifest.sandbox_id != sandbox_id`; `pull_if_needed_inner` checks all three conditions (1)–(3) prior to extracting or swapping any entry; `finish_mirror` takes explicit `expected_id: &str` and refuses mismatch. Verified by `prop_sync_rejects_sandbox_id_mismatch_and_encryption_downgrade`. $\square$

---

### I-06: Encrypted Index / Sync Blob Completeness — **RESTORED & PROVEN**

**Formal Specification**:
$$\forall p \in \text{Entries}(\text{.encrypted\_index.json}): \quad p \in \text{UploadedBlobs}(\text{sync\_push}(W)).$$

**Counterexample (Baseline `97dea76`, `src/storage/object_store/sync.rs:2322-2328`)**:
Creating a valid guest file `/workspace/.rsbx_tmp_foo` (or `.rsbx_enc_*`, `.rsbx_pull_*`) added it to `.encrypted_index.json`, but `scan_ws_recursive` unconditionally skipped filenames with those prefixes, bricking the sandbox with `CryptoAuthFailed` after sync pull.

**Fix & Proof**: `scan_ws_recursive` loads the active `EncryptedWorkspaceIndex` path set $P_{\text{idx}}$ and skips internal temp prefixes **iff** `rel_path ∉ P_idx`. Hence every indexed entry $p \in P_{\text{idx}}$ is included in the scan, uploaded, and materialized on pull. Verified by `prop_encrypted_ws_rsbx_prefixed_filenames_survive_sync`. $\square$

---

## Domain B — Kernel & Network Isolation (I-07 .. I-11)

### I-07: Seccomp-BPF 64-bit Non-Bypass (`prctl`, `ioctl` TTY & `socket`/`socketpair` Domains) — **RESTORED & PROVEN**

**Formal Specification**:
Let `struct seccomp_data { nr, arch, instruction_pointer, args[6] }` represent an `x86_64` or `aarch64` syscall invocation evaluated by the installed Seccomp-BPF filter (`src/runtime/linux/seccomp.rs`):
1. *(Architecture & ABI Confinement)* Any `arch != EXPECTED_AUDIT_ARCH` (or `x32` ABI `nr >= 0x4000_0000` on `x86_64`) terminates immediately with `SECCOMP_RET_KILL_PROCESS`.
2. *(`prctl(PR_SET_DUMPABLE, arg1)` 64-bit Non-Bypass)* Matching `SYSCALL_DEFINE5(prctl, int, option, unsigned long, arg2, ...)`:
   $$\forall a_0, a_1 \in [0, 2^{64}-1]: \quad ((a_0 \bmod 2^{32}) = \text{PR\_SET\_DUMPABLE} \land a_1 \ne 1) \implies \text{BPF}(SYS\_prctl, a_0, a_1) = \text{SECCOMP\_RET\_ERRNO}(\text{EPERM}).$$
3. *(`ioctl` Host-TTY Injection Guard — `RT-08`)* Matching `SYSCALL_DEFINE3(ioctl, unsigned int, fd, unsigned int, cmd, unsigned long, arg)`:
   $$\forall a_0, a_1 \in [0, 2^{64}-1]: \quad (a_1 \bmod 2^{32}) \in \{\texttt{TIOCSTI}=0\text{x}5412,\; \texttt{TIOCLINUX}=0\text{x}541\text{C}\} \implies \text{BPF}(SYS\_ioctl, a_0, a_1) = \text{SECCOMP\_RET\_ERRNO}(\text{EPERM}).$$
4. *(`socket`/`socketpair` Address-Family Allowlist — `RT-08`)* Matching 32-bit `int family` on `args[0]`:
   $$\forall \text{nr} \in \{SYS\_socket, SYS\_socketpair\}, \forall a_0 \in [0, 2^{64}-1]: \quad (a_0 \bmod 2^{32}) \notin \{1, 2, 10, 16\} \implies \text{BPF}(\text{nr}, a_0, \dots) = \text{SECCOMP\_RET\_ERRNO}(\text{EPERM}),$$
   blocking non-netns-isolated families (`AF_VSOCK = 40`, `AF_PACKET = 17`, `AF_ALG = 38`, `AF_BLUETOOTH = 31`, `AF_XDP = 44`, etc.) while allowing `AF_UNIX` (1), `AF_INET` (2), `AF_INET6` (10), and `AF_NETLINK` (16).
5. *(Structural Soundness & Accumulator Preservation)* Every jump offset stays within filter bounds, no guard rule collides with `blocked_syscalls`, and every guard snippet leaves accumulator `A == nr` intact on fallthrough.

**Counterexamples**:
- *(Baseline `97dea76`, `src/runtime/linux/seccomp.rs:154-165`)*: `a_0 = (1u64 << 32) | 4`, `a_1 = 0` bypassed the old `prctl` BPF check on `args[0].hi != 0`.
- *(`v0.5.6`, `RT-08`)*: `ioctl(fd, TIOCSTI/TIOCLINUX)` and `socket(AF_VSOCK/AF_PACKET/...)` were not filtered by seccomp, permitting TTY keystroke injection or non-netns socket creation.

**Fix & Proof**:
`seccomp_prctl_dumpable_guard`, `seccomp_ioctl_tty_guard`, and `seccomp_socket_domain_guard` (`src/runtime/linux/seccomp.rs`) all match the kernel's exact 32-bit `lo`-word truncation semantics on `int`/`unsigned int` arguments and check full 64-bit `(hi, lo)` for `unsigned long arg1` on `prctl`. Symbolic execution of the complete assembled filter bytecode in Z3 4.13.3 (`QF_BV`) proves **23/23 properties `unsat`** (12 `x86_64` over 147 instructions / 51 blocked syscalls + 11 `aarch64` over 137 instructions / 47 blocked syscalls). Verified by `prop_seccomp_prctl_dumpable_blocks_high_bits_and_non_one_arg1` and `prop_seccomp_ioctl_tty_and_socket_domain_guards_64bit_non_bypass`. $\square$

---

### I-08: `CliBound` Executable Mapping Allowlist & OpenSSL Config Masking — **RESTORED & PROVEN**

**Formal Specification**:
In rootless `--writable-rootfs` + `CliBound` mode:
1. Every executable mapping path $m$ observed in `/proc/<pid>/maps` when `/proc/<pid>/map_files` returns `EACCES` satisfies $m \in \text{RO\_ALLOWLIST} \cup \{ \text{bound\_binary\_path} \}$.
2. `/etc/ssl/openssl.cnf` is read-only masked in Stage 2 even if absent in the base image.

**Counterexample (Baseline `97dea76`, `src/runtime/net_gateway/caller_id.rs:656-678`, `src/runtime/linux/mount.rs:603-746`)**:
Writing `/etc/libevil.so` + `/etc/ssl/openssl.cnf` in a rootless `--writable-rootfs` image without a pre-existing `openssl.cnf` caused `curl` to load `/etc/libevil.so`; `map_files` returned `EACCES` (fail-open) and `/etc/` was absent from the denylist.

**Fix & Proof**:
`is_allowed_cli_exec_mapping` switches from denylist to a strict prefix allowlist of read-only-locked library directories (`/lib/`, `/lib64/`, `/usr/lib/`, `/usr/lib64/`, `/usr/libexec/`, `/usr/local/lib/`, `/usr/local/lib64/`, plus exact `bound_binary_path` and `[vdso]`/`[vsyscall]` kernel mappings, rejecting `..`, `(deleted)`, `/memfd:`, and `/upper/`), complemented by `/proc/<pid>/smaps` (`Anonymous`/`Swap` non-zero detection for writable/COW-patched code pages) and `/proc/<pid>/mountinfo` read-only mount checks in `caller_id.rs`. `mount.rs` + `landlock.rs` recursively lock `/usr`, `/etc/ssl`, and all `extra_locked_system_paths` (non-standard `--allow-cmds` `PATH` directories and non-`/usr` sealed CLI ancestor trees) read-only while excluding them from Landlock `full_rw`, sanitize writable `PATH` entries, and unconditionally mask `/etc/ssl/openssl.cnf` with an empty read-only bind mount. Verified by `prop_caller_id_exec_mapping_allowlist_blocks_writable_paths` and `tests/linux_isolation.rs`. $\square$

---

### I-09: Per-CLI Socket Ownership Authenticity (`CallerVerifier`) — **REFUTED (Counterexample C1)**

**Implicit Invariant**:
Only a verified, untampered bound CLI process may send/receive bytes over a gateway proxy connection authorized under that CLI's `bind_cli_net` allowlist.

**Formal Counterexample C1 (OS Architectural Boundary)**:
Let $P$ be an arbitrary unbound malicious guest process and $C$ a sealed bound binary (e.g., `/usr/bin/curl`). Consider the trace:
1. $P$ opens TCP socket $s$ to gateway `127.0.0.1:3128` and creates `socketpair(AF_UNIX, SOCK_STREAM)` $(u_0, u_1)$.
2. $P$ sends $s$ into $u_0$ via `sendmsg(SCM_RIGHTS)` — $s$ now resides solely in kernel socket queue `sk_receive_queue(u_1)` and appears in **zero** `/proc/*/fd` entries.
3. $P$ forks child $C$ inheriting $s$, closes $P$'s own FD for $s$, and $C$ `execve`s `/usr/bin/curl` (passing all sealed `(dev, ino)`, SHA-256, `argv`, `environ`, and `/proc/pid/maps` checks) while sending the HTTP `CONNECT` header on $s$.
4. `CallerVerifier::verify_caller` scans `/proc/*/fd`, finds **only** $C$ holding $s$'s socket inode, and authorizes the tunnel (`200 Connection Established`).
5. $P$ calls `recvmsg(u_1, SCM_RIGHTS)` to retrieve live authorized socket $s$ and exchanges arbitrary bidirectional traffic through `pump_bidirectional` without $C$ ever inspecting the payload.

**Why Userspace `/proc` Scanning Cannot Close C1**:
Linux does not expose in-flight `SCM_RIGHTS` FDs or per-`struct file` open-file reference counts (`f_count`) in `/proc/<pid>/fd`. Closing C1 completely requires either:
- (a) A `seccomp_unotify` supervisor intercepting `connect`/`sendmsg(SCM_RIGHTS)` synchronously at syscall time, OR
- (b) Blocking `AF_UNIX` `sendmsg` with `msg_controllen != 0` via seccomp + verifying no post-auth `execve` / FD inheritance (or cgroup/eBPF socket tagging bound to exec identity).

This is an honest architectural trust boundary documented explicitly for operators relying on `CliBound` against hostile local guest code.

---

### I-10: L7 Host/SNI Canonicality, ECH/ESNI Blocking & RFC 6890 SSRF — **RESTORED & PROVEN**

**Formal Specification**:
1. *(DNS Trailing Dot)* `NetRule` normalizes at most **one** trailing `.` (`strip_suffix('.')`), rejecting multi-dot labels (`example.com..`) and empty labels (`a..b`).
2. *(TLS ECH/ESNI)* TLS `ClientHello` parser rejects extension IDs `0xfe0d` (RFC ECH), `0xfe0c` (draft ECH), and `0xffce` (ESNI) so hidden inner SNIs cannot bypass domain filtering.
3. *(RFC 6890 IPv4/IPv6 SSRF)* `is_private_or_special_ip(ip)` returns `true` for every non-globally-reachable IPv4/IPv6 range per IANA RFC 6890, including IPv4-mapped `::ffff:0:0:0/96`, discard `100::/64`, benchmarking `2001:2::/48`, and documentation `2001:db8::/32`.

**Counterexample (Baseline `97dea76`)**:
- `NetRule` used `trim_end_matches('.')`, matching `example.com...`; TLS parser missed draft ECH `0xfe0c` and ESNI `0xffce`; `is_private_or_special_ip` allowed `100::1`, `2001:db8::1`, `2001:2::1`, and delegated `::ffff:8.8.8.8` instead of rejecting all RFC 6890 non-globally-reachable IPv6 prefixes.

**Proof**: Exhaustive branch partition over IPv6 16-bit segment tuples and TLS ClientHello extension headers. In `v0.5.8` (`RT-02`), `is_private_or_special_ip` (`src/config.rs`) is extended with RFC 5737 documentation ranges and 6to4 relay `192.88.99.0/24`, replacing the incomplete duplicate in `oci.rs`, and a dial-time single-resolution `PublicOnlyResolver` (`ureq::Resolver`) is attached to OCI (`src/image/oci.rs`) and bootstrap (`src/image/bootstrap.rs`) HTTP clients across initial URLs, bearer realms, and redirects (including `//...` scheme-relative redirects) to close DNS-rebinding TOCTOU. Verified across randomized inputs (including generated TLS ClientHello packets) in `prop_net_rule_l7_and_ssrf_reject_multidot_ech_and_special_ipv6` and `tests/review_runtime_regressions.rs::rt02_oci_and_bootstrap_ssrf_blocks_rfc6890_and_initial_urls`. $\square$

---

### I-11: OCI Registry Redirect Origin Confinement — **RESTORED & PROVEN**

**Formal Specification**:
$$\forall u_1, u_2 \in \text{URL}: \quad \text{SameOrigin}(u_1, u_2) = \text{true} \implies \text{WHATWG\_Origin}(u_1) = \text{WHATWG\_Origin}(u_2) \land \neg\text{HasUserinfo}(u_2).$$

**Counterexample (Baseline `97dea76`, `src/image/oci.rs:1862-1874`)**:
$u_1 = \texttt{https://registry.internal/v2/blob}$, $u_2 = \texttt{https://evil.example\\@registry.internal/steal}$.
`parse_url_origin` split authority on `['/', '?', '#']` (omitting `\`), then split on `@` to get `"registry.internal"`, returning `SameOrigin = true` and leaking the `Authorization` header to `evil.example` because `ureq`/`url` normalizes `\` to `/`.

**Fix & Proof**:
`parse_url_origin` rejects any URL containing `\`, `@`, ASCII whitespace, or control bytes (`<= 0x20` or `0x7f`), splits authority at `['/', '?', '#']`, strictly parses IPv6 brackets (rejecting trailing garbage after `]`), and validates non-empty host and numeric port. Thus any accepted URL has an unambiguous RFC 3986 / WHATWG authority agreeing on `(scheme, host, effective_port)`. Verified by `prop_oci_url_origin_rejects_backslash_userinfo_and_malformed_authority`. $\square$

---

## Domain C — Filesystem, Archive, Snapshot & SQLite Confinement (I-12 .. I-20)

### I-12: Workspace Symlink Confinement Under `fs_cp_in` — **RESTORED & PROVEN**

**Formal Specification**:
Let $W$ be the canonical workspace root. For every symlink $s$ created at canonical path $W/p$ with target $t$:
$$\forall \text{prefix } q \text{ of } \text{Resolve}(p, t): \quad \text{depth}(q) \ge 0 \quad (\text{never traverses above } W).$$

**Counterexample (Baseline `97dea76`, `src/storage/fs_ops.rs:945-954`)**:
Workspace has confined symlink `a/b/c/root -> ../../..` (lexical depth 3, canonical depth 0). `fs_cp_in(src, "/workspace/a/b/c/root")` checked `escape -> ../../host_secret` against lexical depth 4 instead of canonical depth 0, writing `/workspace/escape -> ../../host_secret`.

**Fix & Proof**:
`fs_cp_in` computes `rel_prefix` from `dst_host.strip_prefix(&canon_ws_root)` (canonical resolved relative path) before calling `validate_confined_tree_in` and `copy_confined_tree_in`. By induction on tree depth $d = \text{depth}(\text{rel\_prefix}) + \text{depth}(\text{entry})$, every relative target $t$ accepted by `validate_safe_symlink_target` maintains running depth $\ge 0$ at every component. Verified by `prop_fs_cp_in_symlink_confinement_never_escapes_workspace`. $\square$

---

### I-13: In-Workspace Symlink Preservation on `fs_write` / `fs_patch` — **RESTORED & PROVEN**

**Formal Specification**:
If `/workspace/link -> real.txt` is a confined symlink inside `/workspace`, then `fs_write("/workspace/link", data, append=false)` and `fs_patch("/workspace/link", spec)` preserve `is_symlink("/workspace/link") == true` and atomically update `/workspace/real.txt`.

**Counterexample (Baseline `97dea76`, `src/storage/fs_ops.rs:752-763, 1239-1253`)**:
Linux codepath resolved `parent_rel` and `leaf` from unresolved `rel`, atomically renaming a regular file over `link` and leaving `real.txt` stale.

**Fix & Proof**:
Linux `fs_write` and `fs_patch` derive `(parent_rel, leaf)` from `target.strip_prefix(&canon_ws_root)` (the canonical target resolved by `resolve_confined_in_workspace`). Thus the atomic rename targets `real.txt` inside its confined parent directory while leaving `link` untouched. Verified by `prop_fs_write_and_patch_preserve_in_workspace_symlinks`. $\square$

---

### I-14: Unified Diff EOF Newline Roundtrip & SIMD Grep Equivalence — **RESTORED & PROVEN**

**Formal Specification**:
1. For any pair of texts $(A, B)$ with arbitrary trailing-newline presence (`(true/false, true/false)`), applying a valid unified diff $\Delta(A \to B)$ yields **exact** byte equality $B$.
2. The SIMD whole-buffer `regex.find` prefilter and zero-context scan in `grep_lines` produce the exact same match `(line_no, line, before, after)` output as naive line-by-line regex matching.

**Counterexample (Discovered by Property Test #16!)**:
When $A = \texttt{"x"} $ (no trailing newline) and $B = \texttt{"x\ny"} $ (appended line, with trailing newline or without): the unified diff contains context `" x"`, `"\ No newline at end of file"`, then `"+y"`. Baseline `parse_unified_diff` (`src/storage/patch.rs:406-438`) set both `old_no_newline = true` and `new_no_newline = true` on the context line and **failed to clear `new_no_newline`** when pushing subsequent `+y`, dropping the newline after `y`!

**Fix & Proof**:
Reset `h.old_no_newline = false` whenever a subsequent `Context`/`Remove` op is pushed, and `h.new_no_newline = false` whenever a subsequent `Context`/`Add` op is pushed. For `grep_lines`, any regex without multi-line anchors matches some line $\iff$ it matches somewhere in the whole buffer; non-matching files skip line splitting completely, and matching files run the exact same per-line matcher. Verified by `prop_unified_diff_eof_newline_and_grep_fast_path_equivalence`. $\square$

---

### I-15: Tar Stream Decompression Budget & Self-Hardlink Safety — **RESTORED & PROVEN**

**Formal Specification**:
1. Unpacking any tar/OCI stream with byte budget $B$ reads at most $B$ decompressed bytes total across **all** entry types (including `GNUSparse`, `Fifo`, `Block`, `Char`, PAX/GNULongName headers, and unknown types).
2. A hardlink entry whose resolved source and destination paths are identical (`target == dst`) preserves the file instead of unlinking it.

**Counterexample (Baseline `97dea76`, `src/image/import.rs:254-302`)**:
- A gzip-compressed `GNUSparse` or `Fifo` tar entry with declared `size = 10 GiB` bypassed `budget.bytes_used`.
- A self-hardlink entry (`dst == target`) unlinked `dst` before `hard_link(target, dst)`, failing with `ENOENT` and destroying the file.

**Fix & Proof**:
`BudgetedTarReader<R>` wraps the decompressed `Read` stream **below** `tar::Archive::new(...)`, monotonically summing every byte returned by `read()` and failing with `QuotaExceeded` the instant `read_bytes > budget`. Thus no entry type or header extension can ever bypass the cap. Self-hardlinks check `if target == dst { continue; }`. Verified by `prop_tar_unpack_handles_self_hardlink_without_deleting_file`. $\square$

---

### I-16: Local-vs-Remote Pinned `image_digest` Consistency — **REFUTED (Counterexample C3)**

**Implicit Invariant**:
A sandbox created locally with pinned `cfg.image_digest = Some(d)` can later be hydrated from an object store where the same image was pushed.

**Formal Counterexample C3**:
In `src/image/mod.rs`:
- Local `publish_from_rootfs` (`store = None`) computes $d_{\text{local}} = \text{SHA256}(\text{"RSBX\_TREE\_V1\0"} \mathbin{\|} \text{canonical\_tree})$.
- Remote `publish_from_rootfs` (`store = Some(_)`) computes $d_{\text{remote}} = \text{SHA256}(\text{rootfs.tar.gz})$.
Because the inputs have distinct domain prefixes (raw tree serialization vs gzip-framed tar archive), under collision resistance of SHA-256, $\Pr[d_{\text{local}} = d_{\text{remote}}] \le 2^{-256}$. Hydrating on a remote node searches for `images/_versions/<d_local>.tar.gz`, which cannot exist.

**Required Architectural Resolution**: Separate `tree_digest` and `archive_sha256` fields in `ImageManifest` (schema-level evolution) so local and remote references can be verified independently without breaking existing manifests.

---

### I-17: Point-in-Time Snapshot Fork Isolation (`vfs_rootfs` Non-Leak) — **RESTORED & PROVEN**

**Formal Specification**:
For any sandbox $S$, snapshot $s_1$ taken at time $t_1$, and mutation $m$ written to `vfs_rootfs_dir` at time $t_2 > t_1$:
$$\text{Fork}(S, \text{from\_snapshot} = s_1) \text{ contains zero bytes from } m.$$

**Counterexample (Baseline `97dea76`, `src/storage/fork.rs:272-282`)**:
`populate_fork_storage` copied `parent_layout.vfs_rootfs_dir()` unconditionally even when `from_snapshot.is_some()`.

**Fix & Proof**:
Guarded the live `vfs_rootfs_dir()` copy with `if from_snapshot.is_none()`. When `from_snapshot.is_some()`, fork storage is materialized strictly from snapshot artifacts (never reading live `parent_layout.vfs_rootfs_dir()`). Verified by `prop_fork_from_snapshot_never_leaks_post_snapshot_vfs_rootfs`. $\square$

---

### I-18: SQLite Sandbox Confinement, `TEMP` Quota & Catalog Non-Exposure — **RESTORED & PROVEN**

**Formal Specification**:
For any untrusted SQL executed via `db_query` / `db_exec` with quota $Q$:
1. Hardening (`SQLITE_DBCONFIG_DEFENSIVE`, `TRUSTED_SCHEMA = false`, `SQLITE_LIMIT_LENGTH`, `ProgressTimeoutGuard`) is installed **before** any SQL/PRAGMA runs (including `PRAGMA journal_mode = DELETE`).
2. Both `main.max_page_count` and `temp.max_page_count` are bounded by remaining quota $Q$.
3. No `pragma_*` table-valued function with parameterized `None` value, nor `CREATE VIEW` / `TRIGGER` reading `sqlite_master`/`sqlite_schema`, can disclose `__rsandbox_*` internal tables.
4. WAL checkpoint directory traversal depth is bounded ($\le 64$).

**Counterexample (Baseline `97dea76`, `src/storage/sqlite.rs:810-819, 1011-1029`)**:
- `CREATE TEMP TABLE t(b BLOB); INSERT INTO t VALUES (zeroblob(30000000));` bypassed a 4 MiB quota.
- `SELECT * FROM pragma_table_info(?1)` with `params = ["__rsandbox_keychain"]` passed `pragma_value: None` to the authorizer, bypassing the internal-table check.
- `CREATE VIEW v AS SELECT hex(name), sql FROM sqlite_master; SELECT * FROM v;` bypassed top-level catalog filtering.

**Fix & Proof**:
`with_rw_conn` installs connection hardening + timeout before `PRAGMA journal_mode = DELETE`; `apply_precommit_page_limit` caps both `main.max_page_count` and `temp.max_page_count`; the authorizer rejects `AuthAction::Pragma` when `pragma_value.is_none()` on arg-taking pragmas and rejects `CreateView`/`CreateTempView`/`CreateTrigger` referencing `sqlite_master`/`sqlite_schema`/`sqlite_temp_master`/`sqlite_temp_schema`; `rewrite_catalog_references` uses a parenthesized scope FSM to filter `__rsandbox_*` strictly at table-reference positions (including single-quoted `'sqlite_master'` / `main.'sqlite_master'` while preserving aliases, column names, DDL, and CTE shadowing — hardened in `v0.5.8` `ST-01` to ignore clause-ending keywords after `AS`/`.` and require `WINDOW <ident> AS (`, closing `AS window` / `t.window` / `CREATE TABLE ... AS` bypasses); `bytes_to_sqlite_owned_data_normalized` installs `ensure_sqlite_heap_limits()` prior to `sqlite3_malloc64` (`v0.5.8` `ST-01`); Linux `open_ro_conn` resolves workspace symlinks via `resolve_confined_leaf_beneath` before locating `-wal`/`-shm` sidecars (`ST-06`/`ST-07`); and `checkpoint_sqlite_wals_in_dir` enforces `depth <= 64`. Verified by `prop_sqlite_blocks_pragma_tvf_view_catalog_and_temp_quota`, `tests/storage_and_fs.rs`, and `tests/review_storage_regressions.rs::st01_manager_sqlite_hides_keychain_against_window_alias_bypass`. $\square$

---

### I-19: `LocalBucketStore` Prefix-Pruning Exactness — **PROVEN**

**Formal Specification**:
For any directory tree $T$ of keys under `LocalBucketStore` root and any prefix $p \in \Sigma^*$:
$$\text{list\_pruned}(T, p) = \text{sort}(\{ k \in \text{FullScan}(T) \mid k.\text{starts\_with}(p) \}).$$

**Proof**:
Let $d$ be the relative path of a subdirectory (with trailing `/`). Every key inside $d$ has the form $d \mathbin{\|} r$ for some $r \ne \varepsilon$. Then $d \mathbin{\|} r$ starts with $p$ only if either:
- $d$ is a prefix of $p$ (`p.starts_with(d)`), meaning $p$ descends into $d$, OR
- $p$ is a prefix of $d$ (`d.starts_with(p)`), meaning every key under $d$ starts with $p$.
`dir_can_match_prefix(d, p)` returns `d.starts_with(p) || p.starts_with(d)`. By contraposition, if `dir_can_match_prefix(d, p) == false`, there exists a first mismatch index $i < \min(|d|, |p|)$ with $d[i] \ne p[i]$, so **no** key $d \mathbin{\|} r$ can start with $p$. Hence pruning never drops a matching key and yields a set identical to full scan (129x faster on 10k objects). Verified by `prop_local_bucket_prefix_pruning_matches_full_scan`. $\square$

---

### I-20: Strict `DataMountSpec` `enc=` Prefix Parsing — **RESTORED & PROVEN**

**Formal Specification**:
For `enc=<id>`, `parse` strips **exactly one** leading `"enc="` prefix (and `/data/` strips **exactly one** leading `"/data/"`).

**Counterexample (Baseline `97dea76`, `src/config.rs:68`)**:
`trim_start_matches("enc=")` silently turned `"enc=enc=vol1"` into `"vol1"`. Fixed with `strip_prefix("enc=")` and `strip_prefix("/data/")`. Verified by `prop_data_mount_parse_strict_enc_prefix`. $\square$

---

## Domain D — Distributed Lease Fencing, Sync & Cluster State Machine (I-21 .. I-24)

### I-21: Monotonic `lease_epoch` Fencing & Non-Resurrection After Delete — **RESTORED & PROVEN**

**Formal Specification**:
Let `epoch` be the monotonically increasing lease counter for sandbox $S$, written to remote object storage via conditional CAS before any managed worker mutates $S$.
$$\forall e_{\text{stale}} < e_{\text{current}} \text{ and } \forall S \text{ deleted from remote store}: \quad \text{check\_fence}(S, \text{Some}(e_{\text{stale}})) = \text{Err}(\text{LeaseFenced}).$$

**Counterexamples**:
- *(Baseline `97dea76`, `src/storage/object_store/sync.rs:324-346`)*: After `delete_remote_sandbox` removed all objects under `sandboxes/{id}/` (including `workspace_manifest.json` and `fence.json`), a partitioned worker calling `sync_push_with_fence(..., Some(old_epoch))` saw `fence == None`, passed `check_fence`, and recreated `workspace_manifest.json` via `put_conditional(..., None)` — resurrecting zombie data in S3.
- *(`v0.5.6`, `FM-03` / `ST-05`)*: `sync_push_with_fence` passed `require_existing_fence = local_state.is_some()`. If a sandbox had received `write_fence` from the controller and was destroyed *before* its first successful push (`local_state == None`), a stale worker passed `require_existing_fence = false` and resurrected the deleted sandbox.

**Fix & Proof**:
`sync_push_with_fence` now passes `require_existing_fence = true` unconditionally whenever `expected_epoch.is_some()` (managed fenced pushes always establish a fence via `write_fence` first). When `fence.is_none()`, `check_fence` fails closed with `ErrorCode::LeaseFenced` regardless of whether `.sync_state.json` exists locally. Bounded FSM verification across all 25 reachable lease/delete/push states yields **0 resurrections**; both `local_state == Some` and `local_state == None` branches are verified by `prop_sync_check_fence_blocks_post_delete_resurrection`. $\square$

---

### I-22: Cross-Sandbox `ObjectStoreRw` Prefix Exclusion & Storage-Level Volume Fencing — **RESTORED & BOUNDED (Counterexample C2)**

**Formal Specification**:
1. *(Cluster-level Exclusion — **RESTORED & PROVEN**)* Let $\text{Active}(t)$ be the set of sandboxes holding or draining an RW volume (`Provisioning | Running | WarmPooled | Hibernating | Stopping | Migrating | Terminating`, plus `Failed` whenever `assigned_node.is_some() || pending_shutdown.is_some()`) at time $t$, and $\text{RwPrefixes}(s)$ the normalized `ObjectStoreRw` prefixes mounted by sandbox $s$.
$$\forall s_1 \ne s_2 \in \text{Active}(t), \forall p_1 \in \text{RwPrefixes}(s_1), \forall p_2 \in \text{RwPrefixes}(s_2): \quad \neg\text{Overlap}(p_1, p_2),$$
where $\text{Overlap}(a, b) \iff a = \varepsilon \lor b = \varepsilon \lor a = b \lor a \text{ is a path-segment prefix of } b \lor b \text{ is a path-segment prefix of } a$ (so empty root `""` overlaps every prefix).
2. *(Storage-level Volume Fencing — **RESTORED & PROVEN (`FM-04` / `OR-02`)**)* Each mounted RW volume prefix $p$ carries an object-store CAS fence record at `_volumes/{sha256(norm(p))}/fence.json` storing `(prefix, owner_sandbox_id, owner_lease_epoch)`.
   - On sandbox start/wake/handoff, `write_volume_fence` pre-checks overlapping fences against same-sandbox epoch regression (`ErrorCode::LeaseFenced`), atomically CAS-writes the new fence at `_volumes/{sha256(norm(p))}/fence.json`, and scans all strict ancestor (direct hash lookup) and strict descendant (`_volumes/` listing with segment-boundary match) overlapping fences: for any superseded distinct owner whose sandbox manifest/fence exists remotely, it advances `SyncEngine::write_fence(old_owner, ..., old_epoch + 1)` (globally fencing the partitioned prior owner in `publish`) before conditionally deleting the superseded `_volumes/*/fence.json`. This guarantees clean parent$\to$child, concurrent-siblings, and child$\to$parent handoffs without permanent false fencing.
   - `volume_write::publish` collects all candidate directory prefixes of every uploaded/deleted key and verifies `check_volume_fences` **both** before staging and again immediately before committing the volume plan, rejecting any partitioned prior owner (even on a nested subpath!) with `ErrorCode::LeaseFenced`.
   - Bounded multi-node partition model checking confirms **0 dual-writes** across 4 partition/handoff states; verified across exact, child$\to$parent, and parent$\to$child/concurrent-siblings handoffs by `prop_rw_volume_cross_sandbox_prefix_exclusion`, `prop_volume_write_fence_cross_sandbox_exclusion_and_epoch_monotonicity`, and `tests/lease_fencing_and_mounts.rs`.
3. *(Storage-level Conditional Delete / External-Writer ABA — **BOUNDED: Counterexample C2**)*:
   - **Counterexample C2 (Cloud Storage API Boundary)**: On S3-compatible stores that do **not** support `DELETE If-Match`, `volume_write::apply` falls back to `etag(manifest) -> etag(key) -> unconditional delete(key)`. Against an *external* uncoordinated S3 writer (outside `rsandbox` volume fencing), an irreducible TOCTOU window remains between `etag(key)` and `delete(key)`, and per-key `If-None-Match: *` conditional PUT admits an external ABA resurrection trace.
   - **Trust Boundary**: Across all orchestrator-managed sandboxes (including partitioned workers whose node went `Offline`), cluster exclusion (Part 1) + `_volumes/{sha256}/fence.json` storage fencing (Part 2) mutually exclude overlapping RW writes. Full protection against external uncoordinated S3 writers requires S3 backends with native conditional `DELETE If-Match` plus a CAS-versioned volume manifest.

---

### I-23: Cluster Lifecycle State Machine Safety — **RESTORED & PROVEN**

Six distinct state-machine invariants in `crates/rsandbox-orch` were violated in baseline `97dea76`, fixed, and proven:

1. **Fork Singleflight Exclusivity (`ORCH-BUG-1`)**:
   - *Counterexample*: In PG mode, `fork_sandbox` called `backend_begin_wake` without registering in `in_flight_wakes`; a concurrent `start_sandbox` on the same controller saw empty `in_flight_wakes`, assumed the `Provisioning` row was stale, bumped `lease_epoch`, and provisioned an empty sandbox over the fork.
   - *Fix & Proof*: `fork_sandbox` acquires the `in_flight_wakes` singleflight leader slot before `spawn_traced`, runs `backend_begin_wake` + `transport.fork` + `backend_complete_wake` inside the detached task, and idempotent retries await `Provisioning` completion. Thus no concurrent `start_sandbox` on the same controller can observe an unregistered in-flight fork.
2. **Terminating Lease Retention (`ORCH-BUG-7`)**:
   - *Counterexample*: `heartbeat_node` omitted `SandboxState::Terminating` from `lease_valid_state`, causing worker heartbeat acks mid-`grace_ms` destroy to quarantine and `SIGKILL` the slot prematurely.
   - *Fix & Proof*: Added `SandboxState::Terminating` to `lease_valid_state` in both `controller/mod.rs` and `pg_store.rs`. Every active graceful-shutdown window retains its valid lease until completion.
3. **Offline Node Non-Uncordonability (`ORCH-BUG-10`)**:
   - *Counterexample*: `uncordon_node` unconditionally set `node.state = NodeState::Ready` even on `NodeState::Offline` nodes, allowing placement on dead workers.
   - *Fix & Proof*: `uncordon_node` (local + PG) strictly permits `Draining -> Ready` (and idempotent `Ready -> Ready`) and rejects `Offline` with `409 Conflict`.
4. **Local-Only Node Pinning Across `Stopped` & `Failed` (`ORCH-BUG-11`)**:
   - *Counterexample*: With `has_store == false`, `start_sandbox` allowed `req.target_node` to move a `Stopped` or `Failed` sandbox (with `rsandbox_id.is_some()`) to a different node, orphaning local disk data.
   - *Fix & Proof*: Whenever `!has_store && sbx.rsandbox_id.is_some()`, scheduling pins unconditionally to `last_node`/`assigned_node` across both `Stopped` and `Failed`, returning `409 Conflict` on conflicting `target_node`.
5. **Warm-Pool Digest Exactness (`ORCH-BUG-14`)**:
   - *Counterexample*: `is_some_and(...)` evaluated to `false` whenever `expected_digest == None` (digest-less local images), making warm pools permanently unclaimable; PG wake passed `None` instead of `published_image_digest`.
   - *Fix & Proof*: Claim predicate checks `s.image_digest.as_ref() == expected_digest` (reflexive on both `Some(d) == Some(d)` and `None == None`), and PG wake passes resolved `published_image_digest`.
6. **Fork Target-Profile Policy Completeness (`ORCH-BUG-5`)**:
   - *Counterexample*: Cross-profile fork kept `source.sandbox_type` under a mismatched profile, retained parent `cfg.cli_net_bindings` (`bind_cli_net`, `max_net_mb`, `allow_private_net`), and merged rather than replaced `cfg.env`.
   - *Fix & Proof*: Controller enforces `pname == stype.profile` when `source.sandbox_type` is present; worker replaces `cfg.env` from `target_profile` and clears/rebuilds `cfg.cli_net_bindings` from `target_profile.bind_cli_net` / `max_net_mb` / `allow_private_net`.
7. **Warm-Pool Placeholder Non-Hijackability (`FM-08`)**:
   - *Counterexample*: An internal warm-pool placeholder (`is_warm_provisioning == true`) inserted in `Created` state could be started directly by an external `POST /v1/sandboxes/{id}/start`, bypassing warm-pool accounting and running-limit ownership.
   - *Fix & Proof*: Both local (`local_backend.rs`) and PG (`pg_store.rs`) `begin_wake` reject `sbx.is_warm_provisioning && enforce_running_limit` with `409 Conflict`.
8. **Cordoned Node Persistence Across `Offline` Recovery (`OR-12`)**:
   - *Counterexample*: A `Draining` node that timed out to `Offline` lost its drained intent and silently reverted to `NodeState::Ready` on its next `heartbeat_node` or `register_node`, accepting new placements before operator uncordon.
   - *Fix & Proof*: `NodeRecord` persists explicit `cordoned: bool` in both local `state.json` (with legacy `StateStore::load` backfill) and PostgreSQL (migrations v5/v6 backfilling both the SQL `cordoned` column and `spec` JSONB + defensive backfill in `reconcile_housekeeping_tx` / `heartbeat_node`); `heartbeat_node` and `register_node` recover an `Offline` node to `NodeState::Draining` whenever `cordoned == true`, reverting to `Ready` **only** upon explicit `uncordon_node`.

All 8 transitions are verified jointly in `prop_controller_uncordon_heartbeat_pin_warm_claim_and_fork_profile`. $\square$

---

### I-24: HMAC Ticket Domain Separation & KMS Key Loading — **RESTORED & PROVEN**

**Formal Specification**:
1. *(Domain Separation & First-Frame PTY Transport — **PROVEN**)* `LeaseTicket` uses HMAC domain tag `rsandbox-lease-ticket-v1`; `PtyTicket` uses `rsandbox-pty-ticket-v1`. Both verify MAC in constant time (`subtle::ConstantTimeEq`), validate expiry, and bind `(sandbox_id, rsandbox_id, node_id, lease_epoch)`. Cross-verifying a valid `LeaseTicket` as a `PtyTicket` (or vice versa) fails with probability $1 - 2^{-256}$ under PRF security of HMAC-SHA256. Since `v0.5.8` (`SU-05`), `/v1/sandboxes/{id}/pty` and `/worker/v1/sandboxes/{id}/pty` reject `?ticket=` query parameters with `400 Bad Request` (eliminating URL/proxy-log leakage) and authenticate exclusively via a bounded first WebSocket text frame `{"type":"auth","ticket":"..."}` (`<= 8192` bytes, `5s` timeout, origin/node/sandbox/single-use `jti` verification) before spawning any PTY subprocess (`crates/rsandbox-orch/src/pty.rs`, `api.rs`).
2. *(KMS Key Hygiene — **RESTORED & PROVEN**)* `load_key_file` verifies regular file metadata (rejecting FIFOs/sockets/devices), caps file size at 64 KiB, and strips **only** trailing `\r`/`\n` (`trim_end_matches(['\r', '\n'])`), preserving intentional spaces identically to `src/crypto.rs`.

Verified by `prop_ticket_domain_separation_and_tamper_rejection` and `prop_kms_key_loading_preserves_spaces_strips_crlf_and_caps_size`. $\square$

---

## Domain E — MCP Security, Redaction, Session Lifecycle & Clients (I-25 .. I-30)

### I-25: Wu-Manber / Direct-Scan Redactor Equivalence, Non-Self-Corruption, Wrapped Base64 & JSON Number Redaction — **RESTORED & BOUNDED (Counterexample C4)**

**Formal Specification**:
Let $\mathcal{N}$ be the deduplicated needle set expanded from secrets $\mathcal{S}$ (raw, JSON-escaped, URL percent-encoded both full and `safe='/'`, form-urlencoded `+`, standard/URL-safe/unpadded Base64, and alignment-shifted Base64 cores, tagged with `is_b64`) and $M_k = \texttt{"[REDACTED:keychain:\{key\}]"}$ the per-key replacement marker.
1. *(Leftmost-Longest & Dual-Engine Equivalence — **PROVEN**)* For every input $X \in \{0,1\}^*$, both the direct linear-scan fast path (`|N| <= DIRECT_SCAN_MAX_NEEDLES = 4`, skipping the 64 KiB shift table allocation — `PE-06`) and the Wu-Manber 2-byte shift-table matcher (`|N| > 4`, `crates/rsandbox-orch/src/controller/redactor.rs`) output the **exact** byte sequence produced by the naive leftmost-longest greedy matcher: at each position $i$, if any needle in $\mathcal{N}$ starts at $i$, replace the longest matching needle $n^*$ with $M_{k(n^*)}$ and advance to $i + |n^*|$; otherwise emit $X[i]$ and advance to $i + 1$.
2. *(Single-Pass Non-Self-Corruption — **PROVEN**)* If a needle $n \in \mathcal{N}$ is a substring of $M_k$ (e.g., secret `"REDACT"`, `"keychain"`, `"REDACTED:keychain"`), emitted markers $M_k$ are **never** re-scanned, so output contains exact `[REDACTED:keychain:<key>]` rather than nested corruption.
3. *(Wrapped Base64 & JSON Number Coverage — **RESTORED & PROVEN (`FM-09` / `OR-03`)**)*:
   - *Counterexample*: Base64 secrets wrapped at 64 columns (`openssl base64`) or 76 columns (GNU `base64`) contained `\n`/`\r\n` line breaks inside the Base64 sequence, evading contiguous single-line needles (while short fixed sub-chunks risked splitting across 76-col boundaries, missing 12..37B secrets such as 32B API keys / 36B UUIDs, or false-positiving on shared PEM/JWT prefixes); pure-numeric secrets stored as JSON `Value::Number` bypassed `redact_json` which only scanned `Value::String`.
   - *Fix & Proof*: `SecretRedactor` tags Base64 needles with `is_b64` and tracks `min_b64_len`; in `redact_text` (and `contains_match` for JSON keys), inputs containing `\r`/`\n` run `scan_wrapped_b64` over contiguous multi-line Base64 segments ($\ge \texttt{min\_b64\_len}$), folding only Base64 alphabet characters into a reused buffer with an exact `folded_idx -> orig_byte_idx` offset map and reusing the existing full and alignment-shifted Base64 needles (via both Wu-Manber and direct-scan engines). Pass 1 (single-line) and Pass 2 (wrapped Base64) original-text spans are sorted, merged, and replaced in one pass — giving **0-byte cross-line leakage** across any wrap width (64/76-col, LF/CRLF) for all secrets $L \ge 11$B, **0 false positives** on shared PEM/JWT headers, and **0 overhead** on single-line inputs. `redact_json` additionally stringifies and redacts matching `Value::Number` leaves into `Value::String(M_k)`.
4. *(Information-Theoretic Boundary — **Counterexample C4**)*:
   Consider secret $s = \texttt{"ABCDEFGH"}$ ($|s| = 8$) embedded as `base64("x" || s || "y")` (alignment shift $r = 1$). The leading byte `'A'` shares its 24-bit Base64 quantum with attacker-chosen `'x'`, and `'H'` shares its quantum with `'y'`. Thus the first 4-char Base64 group depends on `'x'` (256 possible values) and the last depends on `'y'`.
   - **Theorem (Base64 Core Lower Bound)**: For any secret $s$ with $|s| \ge 6$, trimming the ambiguous leading $(3 - r) \bmod 3$ bytes and trailing $(|s| - ((3 - r) \bmod 3)) \bmod 3$ bytes yields an **alignment-invariant inner Base64 core** of length $4 \cdot \lfloor (|s| - (3-r)\bmod 3)/3 \rfloor$ characters that matches *independent of surrounding prefix/suffix bytes*. Adding all 3 shifts $r \in \{0, 1, 2\}$ together with `scan_wrapped_b64` newline folding guarantees redacting every interior quantum of any embedded or arbitrarily line-wrapped Base64 secret, while at most 2 leading and 2 trailing secret bytes can remain in mixed boundary quanta (and arbitrary non-enumerated transforms such as XOR, gzip, or per-character splitting are fundamentally outside substring redaction).

**Proof of Wu-Manber Shift Soundness**:
Let $L_{\min} = \min_{n \in \mathcal{N}} |n| \ge 2$. For every 2-byte pair $b \in \{0,1\}^{16}$, the shift table stores
$$\text{shift}[b] = \min\Big(\{L_{\min} - 1\} \cup \{ L_{\min} - 1 - j \mid \exists n \in \mathcal{N},\; 0 \le j \le L_{\min} - 2,\; n[j..j+2] = b \}\Big).$$
Suppose the window ends at position $e = i + L_{\min} - 1$ with pair $b = X[e-1..e+1]$.
- If $\text{shift}[b] = d > 0$, then no needle $n \in \mathcal{N}$ contains $b$ at any index $j > L_{\min} - 1 - d$. Therefore no needle can start at any $i' \in [i, i + d - 1]$ (since starting at $i'$ would place $b$ at index $e - 1 - i' > L_{\min} - 1 - d$). Skipping directly to $i + d$ is therefore **100% lossless** (also proven symbolically in Z3 4.13.3: `unsat` for all $M \ge 2$).
- If $\text{shift}[b] = 0$, the algorithm checks buckets sorted by descending needle length at exact start $i$, selecting the longest matching needle first and jumping to $i + |n^*|$.
Hence both Wu-Manber and direct linear scan produce bit-for-bit identical output to the naive leftmost-longest matcher (~92–200x faster on 200 keys $\times$ 2 MiB). Verified by `prop_secret_redactor_completeness_variants_and_no_self_corruption`. $\square$

---

### I-26: MCP Keychain Isolation, `display_command` Masking & `FsRead` Resource Soundness — **RESTORED & PROVEN**

**Formal Specification**:
1. *(Session/Service Keychain Boundary)* MCP `SessionExec` and `ServiceControlAction` may attach to or read logs of a session/service **only if** `keychain_isolated == true` (created with `keychain_keys == Some(vec![])`).
2. *(Active Exec Masking)* `WorkerExecRpcRequest.display_command` replaces `ArgSpec::Keychain` values with `[REDACTED]` in `ActiveExecInfo.command` returned by `list_execs`.
3. *(MCP Resource Authorization)* `type_allowed_fs_read_rules` exposes a `base_dir` via `resources/*` **only** for `FsRead` bindings with `allow_subpaths == true`, an unconstrained `<base_dir>/{{var}}` template, and no `enum`/`const`/`pattern` restriction on `var`, and enforces the binding's `max_bytes`.
4. *(Env Hijack Prevention)* `is_forbidden_env_key` blocks dangerous loader/interpreter/shell/git/ssh vars case-insensitively (`LD_*`, `DYLD_*`, `PYTHON*`, `NODE_OPTIONS`, `HOME`, `ZDOTDIR`, `XDG_CONFIG_HOME`, `PROMPT_COMMAND`, `GIT_DIR`, `GIT_WORK_TREE`, `GIT_ASKPASS`, `SSH_ASKPASS`, `PERL5DB`, `MALLOC_CONF`, etc.).

**Residual Operational Note (Counterexample C5a)**: While `ActiveExecInfo.command` no longer leaks `ArgSpec::Keychain` secrets over HTTP APIs, host-side `rsandbox exec --env K=V ...` still places injected arguments in the child's OS `argv` (visible to same-UID host processes via `/proc/<pid>/cmdline`); eliminating host-local `cmdline` visibility requires passing env/argv over a memfd/pipe like `--key-fd`.

Verified by `prop_mcp_resources_respects_subpaths_template_enum_and_max_bytes` and `prop_mcp_forbidden_env_keys_case_insensitive_blocking`. $\square$

---

### I-27: Loopback DNS-Rebinding Enforcement Across HTTP/1.0 & HTTP/1.1 — **RESTORED & PROVEN**

**Formal Specification**:
On unauthenticated loopback endpoints, every request must supply **exactly one** `Host` header whose host component is a loopback literal (`localhost`, `127.0.0.1`, `[::1]`) or valid loopback URI authority; HTTP/1.0 requests with `host_count == 0` are rejected (`403 Forbidden`).

**Counterexample (Baseline `97dea76`, `crates/rsandbox-orch/src/api.rs:827-845`)**:
Sending an HTTP/1.0 request without a `Host` header ran `for h in headers.get_all(HOST)` zero times and returned `Ok(())`.

**Fix & Proof**:
`check_origin_and_dns_rebinding` explicitly checks `host_count == 0` and rejects unless a valid loopback authority is present; multiple `Host` headers (`host_count > 1`) are likewise rejected. Verified by `prop_http10_missing_host_and_non_loopback_host_rejected`. $\square$

---

### I-28: Persistent Session `Busy` Liveness & `RingLogBuffer` Snapshot Equivalence — **RESTORED & PROVEN**

**Formal Specification**:
1. *(Session Liveness)* Every transition `Running -> Busy` inside `PersistentSessionHandle::eval` is paired with an RAII `BusyCancelGuard`. Across every exit path — normal return, eval error, `flush_encrypted()` error, or async future drop/cancellation — the session transitions out of `Busy` to either `Running` (success) or `Failed` (error/cancellation), ensuring the session is never permanently unreapable.
2. *(Service Cap Atomicity)* `service_start` re-checks `active < MAX_SERVICES_PER_SANDBOX` while holding `services_map` lock before insertion, bounding concurrent services to $\le 4$.
3. *(RingLogBuffer O(1) Snapshot Equivalence)* `RingLogBuffer::snapshot(since_seq, tail)` using index arithmetic on the monotonic sequence base returns the exact same slice as naive `iter().filter(|e| e.seq > since_seq)` + last `tail`.
4. *(Bounded session I/O)* The session deadline covers writes to the child and delivery of stdout and stderr to the worker stream. Each worker stream reserves capacity for its final event so a stalled reader cannot block checkpointing during terminal delivery.

**Proof**:
1. `BusyCancelGuard` is constructed immediately after setting `status = Busy` and disarmed *only* after the status lock updates `status` back to `Running` or `Failed`. Rust's deterministic drop semantics guarantee `Drop::drop` runs on every unwinding, early `?` return (including `flush_encrypted()?`), and Tokio task cancellation. Furthermore, `BusyCancelGuard::drop` sets `tearing_down.store(true, Ordering::Release)` synchronously *before* marking `status = Failed`, and `flush_encrypted()` / `close_gracefully()` wait on `wait_teardown()` (`FM-06` / `OR-07`, formalized in full under **I-43**).
2. Because entries in `RingLogBuffer` have strictly consecutive sequence numbers `base, base+1, ..., base+len-1`, the number of entries with `seq <= since_seq` is `skip = min(len, since_seq.saturating_add(1).saturating_sub(base))`, so slicing `[max(skip, len - tail)..len]` is algebraically equivalent to full scan filtering. Verified by `prop_session_busy_recovers_to_failed_on_cancellation` and `prop_ring_log_buffer_snapshot_matches_naive_filter`. $\square$

---

### I-29: Audit Log Indexed Filter Equivalence (`StateStore`) — **PROVEN**

**Formal Specification**:
For the readable audit tail of JSONL file $F$ and filter `(sandbox_id, node_id, kind, outcome, since_ts, before_ts, limit)`, with an inclusive lower and exclusive upper timestamp bound:
$$\text{list\_audit\_events\_indexed}(F, \text{filter}) = \text{list\_audit\_events\_naive}(F, \text{filter}).$$

**Proof**:
`AuditTailCache` keys on `(dev, ino, len, mtime, ctime)` of $F$. Any modification, rotation, or truncation invalidates the cache (rebuilding both the tail byte window and the `by_sandbox: HashMap<String, Vec<(u64, u64)>>` byte-offset index).
- When `sandbox_id = Some(sid)` is specified and $F$ fits in the indexed window, every line containing `"sandbox_id": sid` is recorded in `by_sandbox[sid]` in file order; reverse iteration parses **only** those byte ranges and verifies exact `e.sandbox_id == Some(sid)`.
- When unindexed or searching by `event_type`, Reverse BMH searches backward for the unquoted needle substring inside raw JSON lines (sound because valid JSON strings containing ASCII identifier `event_type` must contain those exact bytes unescaped), then parses and verifies all predicates identically to the naive scan.
Verified across randomized audit logs and filter combinations in `prop_state_store_audit_filter_fast_path_matches_naive`. $\square$

---

### I-30: Client Contract Invariants (TS SDK, Python SDK, Web UI) — **RESTORED & PROVEN**

1. **TS SDK Non-Idempotent Direct Fallback Safety (`sdks/typescript/src/client.ts`)**:
   - *Counterexample (Baseline)*: Empty `if (!idempotent)` block allowed `ECONNRESET`/`UND_ERR_SOCKET` (after worker began executing) to fall back to the controller and execute `exec`/`dbExec`/`fsWrite(append)` twice.
   - *Fix & Proof*: Both `dataRequest` and `dataStream` restrict non-idempotent fallback strictly to the 6 pre-connect error codes `{ECONNREFUSED, ENOTFOUND, EAI_AGAIN, ENETUNREACH, EHOSTUNREACH, UND_ERR_CONNECT_TIMEOUT}` where zero HTTP bytes could have reached the worker.
2. **Python SDK & Web UI Keychain URL Normalization**:
   - *Counterexample (Baseline)*: Key `"/aws/key"` produced `.../keychain//aws/key`.
   - *Fix & Proof*: Both `_keychain_path` (Python) and `encodeKeychainKey` (UI) strip all leading `/` (`lstrip("/")` / `replace(/^\/+/, "")`) before segment-encoding, matching `ctl.rs` and TS SDK.
3. **Web UI Quote-Aware Prometheus Label Parser (`ui/src/api/prometheus.ts`)**:
   - *Counterexample (Baseline)*: `line.indexOf('}', braceStart)` terminated inside `route="/v1/sandboxes/{id}/exec"`, yielding `NaN` and dropping 100% of parameterized route metrics.
   - *Fix & Proof*: Finite-state scanner tracks `inQuotes` and backslash escapes (`\"`, `\\`) so `}` is recognized as the label-list terminator iff `!inQuotes`.

Verified by 150+ randomized cases each in `sdks/typescript/tests/unit.test.mjs`, `sdks/python/tests/test_unit.py`, and `ui/tests/unit.test.mjs`. $\square$

---

## Domain G — HashiCorp Vault / OpenBao Secret Management (I-31 .. I-38)

### I-31: `VAULT_ADDR` Authority Canonicality & Zero-Redirect Token Confinement — **RESTORED & PROVEN**

**Formal Specification**:
Let $U_{\text{vault}}$ be the parsed `VAULT_ADDR` string accepted by `validate_and_normalize_vault_addr`, and let $R(U_{\text{vault}}, p)$ be any HTTP request issued by `VaultClient` carrying `X-Vault-Token`.
1. *(Strict Authority Grammar)* $U_{\text{vault}}$ is accepted iff its scheme is `http` or `https`, its authority contains zero userinfo (`@`), backslashes (`\`), control chars, query (`?`), or fragment (`#`), its host is either a valid bracketed RFC 3986 IPv6 literal (`Ipv6Addr`) or a non-empty host without `:[]%`, any explicit port $p \in [1, 65535]$, and any base path consists exclusively of non-empty segments free of `.`, `..`, `//`, `%`, `\`.
2. *(Hostless Secret Reference & Zero-Redirect Confinement)* Every `vault://` / `vault+kv1://` / `vault+kv2://` secret path is validated segment-by-segment (`validate_safe_vault_segments_borrowed`) and concatenated exclusively onto $U_{\text{vault}}$. `VaultClient` configures `.redirects(0)` and explicitly aborts on any HTTP `3xx` response, guaranteeing `X-Vault-Token` is transmitted exclusively to the canonical authority of $U_{\text{vault}}$.

**Counterexamples (Pre-Hardening & Intermediate Rewrite — V-BUG-1)**:
1. Baseline `validate_and_normalize_vault_addr` accepted `http://user:pass@vault.local:8200`, `http://good.local\@evil.local`, `http://:8200`, `http://127.0.0.1:0`, and `http://vault.local:8200/a/../admin` (allowing authority/userinfo confusion or base-path traversal).
2. During the rewrite, applying `host.contains(':')` unconditionally rejected valid bracketed IPv6 addresses such as `https://[::1]:8200` — caught immediately by `prop_vbug1`.

**Fix & Proof**:
`validate_and_normalize_vault_addr` (`src/secret/vault_client.rs`) rejects forbidden authority bytes in a single byte scan, parses bracketed IPv6 strictly via `std::net::Ipv6Addr::from_str` with `is_v6 = true` (skipping the `:` ban only for validated IPv6 literals), verifies `port != 0`, and passes any base path through `validate_safe_vault_segments_borrowed`. Because `.redirects(0)` disables HTTP redirect following and `send_http` returns `Err((st, ...))` for `(300..400).contains(&st)`, no server response can redirect `X-Vault-Token` off-origin. Verified across 300×18 randomized valid/adversarial addresses in `prop_vbug1_vault_addr_rejects_userinfo_backslash_empty_host_port0_traversal`. $\square$

---

### I-32: KV-Version-Aware Segment-Boundary Allowlist Confinement & Compiled Equivalence — **RESTORED & PROVEN**

**Formal Specification**:
Let $M_{\text{opt}}$ be an optional explicit KV mount, $v \in \{\text{Auto}, \text{V1}, \text{V2}\}$, $\mathcal{P}_{\text{allow}}$ a set of allowed prefixes, and $\text{Norm}_v(p, M_{\text{opt}})$ the segment sequence of $p$ where the first segment immediately after mount $M$ is stripped **iff** $v \neq \text{V1}$ and that segment equals `"data"`.
1. *(Fail-Closed Segment Confinement)* $\text{Match}(p, v, M_{\text{opt}}, \mathcal{P}_{\text{allow}}) \iff \text{Valid}(p) \land \exists q \in \mathcal{P}_{\text{allow}}: \text{Valid}(q) \land \text{Norm}_v(q, M_{\text{opt}}) \preceq_{\text{seg}} \text{Norm}_v(p, M_{\text{opt}})$, where $\preceq_{\text{seg}}$ denotes exact segment-list prefix (never byte-prefix, preventing `secret/app` from matching `secret/app2`).
2. *(Compiled Fast-Path Equivalence)* For all $(p, v, M_{\text{opt}}, \mathcal{P}_{\text{allow}})$:
$$\text{CompiledVaultAllowlist::compile}(\mathcal{P}_{\text{allow}}, M_{\text{opt}}).\text{matches}(p, v, M_{\text{opt}}) \equiv \text{vault\_ref\_matches\_allowed\_prefixes}(p, v, M_{\text{opt}}, \mathcal{P}_{\text{allow}}) \equiv \text{NaiveOracle}(p, v, M_{\text{opt}}, \mathcal{P}_{\text{allow}}).$$

**Counterexamples**:
1. *(KV v1 `/data/` Allowlist Bypass — V-BUG-2)* With `allowed_prefixes = ["secret/admin"]`, baseline `normalize_vault_path_for_match` unconditionally stripped `/data/` regardless of KV version. Thus `vault+kv1://secret/data/admin#tok` normalized to `secret/admin` and passed the allowlist, even though `VaultClient` fetched literal KV v1 path `/v1/secret/data/admin` (a completely distinct secret subtree).
2. *(Trailing `/data/` Prefix Silent Denial — V-BUG-2)* Configuring `allowed_prefixes = ["secret/data/"]` trimmed trailing `/` to `"secret/data"`, failed `sub.strip_prefix("data/")`, and left the normalized prefix as `"secret/data"` — silently denying every child `secret/app` (normalized to `"secret/app"`).
3. *(KV `Auto` Fallback & KV2 Control-Subpath Bypass — `FM-01` / `RT-05`)* With `VaultKvVersion::Auto` and `allowed_prefixes = ["secret/admin"]`, `vault://secret/data/admin#tok` passed pre-flight normalization (stripping `/data/`), got a KV v2 miss (404 or non-KV2 shape), and fell back to literal KV v1 `/v1/secret/data/admin` — reading an unauthorized KV v1 subtree; similarly, `allowed_prefixes = ["secret/data"]` normalized to `"secret"` and inadvertently matched KV2 control subpaths such as `secret/metadata/...`.

**Fix & Proof**:
`CompiledVaultAllowlist` (`src/secret/mod.rs`) separates `matches_v1` (literal segment matching without `/data/` stripping) from `matches_v2` (normalizing `/data/` while tagging `is_mount_data_prefix` to block KV2 control subpaths like `metadata/`, `config`, `delete/`, `destroy/`), and `VaultClient::read_kv_secret_checked` (`src/secret/vault_client.rs`) re-validates **every actual HTTP request path** (`allow_v2_path` on `api_path`, `allow_v1_path` on `clean` before any `Auto -> V1` fallback, and never unpacks a KV v1 payload returned from an injected `/data/` URL). Bounded model verification over all 294 `(mode, prefix, target, backend_kind)` tuples yields **0 bypasses**; three-way equivalence and `Auto`/KV1 confinement are verified in `tests/vault_property_tests.rs::prop_vbug2_allowlist_kv1_vs_kv2_data_confinement_and_compiled_equivalence`. $\square$

---

### I-33: Zero-Disk Token Custody, `ZeroizingDoc` Heap Hygiene & Child Env Scrubbing — **RESTORED & BOUNDED (C6)**

**Formal Specification**:
1. *(Zero-Disk Custody & Child Isolation)* The Vault client token $T_{\text{mem}}$ is held solely inside `Arc<Zeroizing<String>>` in RAM, redacted in `Debug`, never written to SQLite/PostgreSQL/logs, and `WorkerEngine::base_rsandbox_cmd` strips all `VAULT_*`, `RSANDBOX_VAULT_*`, `RSANDBOX_KEY_REF`, and `RSANDBOX_S3_SESSION_TOKEN` variables from every spawned `rsandbox` process.
2. *(Zero-Clone `ZeroizingDoc` Heap Hygiene)* Cached Vault KV documents and parsed JSON secret files are wrapped in `ZeroizingDoc` whose `Drop` recursively zeroizes all `Value::String` leaves (`zeroize_json_value`), while scalar fields are indexed once as `Arc<Zeroizing<String>>` (eliminating per-lookup `serde_json::Value::clone()` heap leakage). `extract_kv_owned` takes ownership via `.remove("data")` and zeroizes the outer envelope, `bytes_to_zeroizing_utf8` transfers ownership via `std::mem::take`, and `decode_secret_bytes` wraps whitespace-compacted base64 in `Zeroizing<String>`.

**Counterexample (Pre-Hardening — V-BUG-3)**:
Baseline `SecretResolver` called `entry.data.clone()` (deep-cloning an un-zeroized `serde_json::Value` tree on every single KV cache hit), `read_secret_file_utf8` copied `raw.to_vec()` into an un-zeroized `Vec`, and `decode_secret_bytes` allocated a plain `String` for whitespace-stripped base64 — leaving unbounded plaintext secret copies across the heap.

**Honest Architectural Boundary — Counterexample C6 (Transient Allocator / TLS / Non-`mlock` Heap Pages)**:
Even with `ZeroizingDoc` and `Zeroizing<T>` across every owned secret in `src/secret/`, Rust's `serde_json::from_slice` and `ureq`/`rustls` HTTP/TLS readers use standard heap/stack buffers that are not zeroized on drop, and process RAM is not pinned via `mlock` (so an attacker with root privileges inspecting `/proc/<pid>/mem`, core dumps when dumpable, or unencrypted OS swap may recover transient plaintext). Full defense against host-root memory scraping requires `PR_SET_DUMPABLE=0`, encrypted/disabled swap, and custom zeroizing HTTP/JSON parsers. $\square$

---

### I-34: Vault Token Lifecycle Liveness, Decay Re-Login & Static-Token Expiry Soundness — **RESTORED & PROVEN**

**Formal Specification**:
Let $S = (\text{tok}, g, L_0, L_{\text{last}}, t_{\text{exp}}, t_{\text{renew}}, r)$ be the `TokenState` held by `VaultClient`.
1. *(Strict Renewal Window)* For every positive lease $L \ge 1\text{s}$ and timestamp $t_0$: $t_0 < \text{compute\_renew\_after}(t_0, L) < t_0 + L$.
2. *(Max-TTL Decay Detection)* `is_lease_decayed_near_max_ttl(Some(L_0), L_{\text{new}})` returns `true` iff $L_{\text{new}} = 0 \lor (L_0 \ge 120\text{s} \land L_{\text{new}} < 30\text{s}) \lor (L_0 \ge 12\text{s} \land L_{\text{new}} < L_0 / 4)$, triggering fresh authentication before lease exhaustion.
3. *(Static-Token Soundness & Non-Spinning)* If `auth = Token` (non-reloginable):
   - If $r = \text{false}$, then $t_{\text{renew}} = \text{None}$ (`maintain_auth()` performs 0 Vault RPCs while $t < t_{\text{exp}}$).
   - Once $t \ge t_{\text{exp}}$, `refresh_or_login_locked` deterministically returns `Err("static Vault token has expired")` (never silently resetting $t_{\text{exp}} \leftarrow \text{None}$).
4. *(Renew-Self Token Preservation & `TokenFile` Recovery)* If `POST /v1/auth/token/renew-self` omits `auth.client_token` (valid Vault/OpenBao behavior), `parse_auth_envelope` preserves the active `Arc<Zeroizing<String>>` token. If `TokenFile` encounters a transient non-403 failure on initial `lookup-self`, $t_{\text{renew}} \leftarrow t_0 + 30\text{s}$ schedules automatic retry rather than disabling renewal permanently.

**Counterexamples (Pre-Hardening — V-BUG-4)**:
1. Expired static `Token` fell through to `perform_login_unlocked` $\to$ `lookup-self` $\to$ HTTP 403 $\to$ returned `expires_at: None` (silently treating an expired token as infinite!).
2. Non-renewable static `Token` with finite TTL set `renew_after = Some(...)` so every `maintain_auth()` tick hammered `lookup-self` endlessly.
3. `parse_auth_envelope` rejected `renew-self` responses omitting `auth.client_token`.
4. `renewed_lease` computed `expires_at.saturating_duration_since(Instant::now())` with a second `Instant::now()` call, introducing clock jitter into decay checks.
5. *(Static-Token `lease_duration == 0` Immortality — `FM-07`)* When a finite static `Token` neared `max_ttl`, Vault returned `lease_duration == 0` from `renew-self`; `parse_auth_envelope` mapped `0` to `expires_at: None` and overwrote the finite deadline, making the expiring static token appear permanently valid in-process.

**Proof**:
Checked directly on `VaultClient::lookup_token_self`, `parse_auth_envelope`, and `refresh_or_login_locked` (`src/secret/vault_client.rs`): when `cur.expires_at.is_some() && next.expires_at.is_none() && !self.auth.supports_relogin()`, `refresh_or_login_locked` retains `cur.expires_at`, sets `renewable = false`, and clears `renew_after = None`. Verified by Vault FSM model checking (`0 violations`) and across 300 random leases + 200 decay pairs + live mock Vault FSM in `tests/vault_property_tests.rs::prop_vbug4_token_lifecycle_renew_bounds_decay_and_fsm`. $\square$

---

### I-35: Canonical KV Cache Equivalence, Singleflight Coalescing & Non-Cliff Eviction — **RESTORED & BOUNDED (C7)**

**Formal Specification**:
1. *(Canonical KV v2 Key Equivalence)* For KV v2 / Auto, `secret/a/b` and `secret/data/a/b` map to the identical `KvCacheKey { canonical_path: "secret/a/b", kv_version, version }`, so both forms coalesce onto 1 cache entry; KV v1 retains its literal path so `vault+kv1://secret/data/a/b` never aliases KV v2.
2. *(Per-Key Singleflight)* When $N \ge 1$ concurrent threads miss on the same `KvCacheKey`, exactly 1 leader invokes `VaultClient::read_kv_secret` while $N - 1$ followers block on the key's `Condvar` and receive the leader's result (or `FlightGuard` drop-error on panic, preventing deadlock).
3. *(Non-Cliff Bounded Eviction)* When `kv_cache.len() >= 512`, only the oldest 25% of entries by `fetched_at` are evicted, preserving active hot entries (such as KMS KEKs required for `stale_grace`).

**Counterexample (Pre-Hardening — V-BUG-5)**:
Baseline had no singleflight (64 concurrent threads on a cold key issued 64 redundant Vault HTTP calls), keyed `kv_cache` on raw unnormalized paths (`secret/a` vs `secret/data/a` missed each other), and executed `guard.clear()` at 512 entries (wiping hot KMS KEKs immediately before a Vault outage).

**Honest Architectural Boundary — Counterexample C7 (External Revocation Staleness Window)**:
Because `SecretResolver` caches KV reads for `cache_ttl` (default 60s) and KMS permits `stale_grace` during Vault outages, a secret rotated or revoked directly in Vault can remain cached in-process for up to `cache_ttl` (or `cache_ttl + stale_grace` during an outage) unless `invalidate_cache()` is triggered or `--vault-cache-ttl-secs 0` is configured. This is an explicit availability-vs-freshness tradeoff bounded by `cache_ttl`. $\square$

---

### I-36: TOCTOU-Free Single-FD File Secret Reading, Symlink Rotation & Dotenv/JSON Equivalence — **RESTORED & PROVEN**

**Formal Specification**:
1. *(Single-FD TOCTOU Elimination)* Every file read in `open_read_with_fp` executes `open(path)` $\to$ `fstat(fd)` $\to$ bounded `read(fd, MAX_SECRET_FILE_BYTES + 1)`, binding the cached `FileFingerprint = (len, mtime, dev, ino)` to the **exact** open file descriptor whose bytes were read.
2. *(Immediate Atomic Symlink Rotation & Zero Re-Parse)* On cache hit, `FileSecretStore::load_entry` verifies `stat(path) == ent.fp` (catching Kubernetes `..data` atomic symlink swaps on the very next call with 0ms delay), and caches parsed JSON (`ZeroizingDoc`) and dotenv bundles inside `OnceLock` (eliminating `O(keys)` re-parsing on repeated lookups).
3. *(Dotenv Grammar Soundness)* Single-quoted strings preserve all characters literally until closing `'`; double-quoted strings interpret `\"`, `\\`, `\n`, `\r`, `\t`; unquoted strings strip `#` comments **only** when preceded by ASCII whitespace (preserving passwords containing `#` or `"`).

**Counterexample (Pre-Hardening — V-BUG-6)**:
Baseline performed `fs::metadata(path)` followed by a separate `fs::File::open(path)` (caching rotated v2 content under v1's `(dev, ino)` fingerprint!), re-parsed the entire JSON/dotenv file on every lookup, and used `strip_matching_quotes` which stripped internal quotes or corrupted `#` characters inside unquoted passwords. Verified across 120 randomized dotenv/JSON files + 10 atomic symlink swaps in `prop_vbug6_file_secret_store_dotenv_json_raw_and_symlink_rotation`. $\square$

---

### I-37: `RSBKV1` AEAD Domain Separation & Exact `has_vault_keychain` State-Machine Invariant — **RESTORED & PROVEN**

**Formal Specification**:
1. *(`RSBKV1` vs `RSBKC1` AEAD Domain Separation)* Local literal Keychain secrets use magic `RSBKC1` with AAD `("rsandbox-keychain-v1", sandbox_id, key)`; Vault references use magic `RSBKV1` with distinct AAD `("rsandbox-keychain-vault-v1", sandbox_id, key)`. Under AES-256-GCM INT-CTXT, mutating magic or transplanting ciphertext across sandboxes/keys fails decryption except with probability $\le 2^{-128}$.
2. *(Exact `has_vault_keychain` State-Machine Invariant)* Let $D_{\text{def}}(s)$ be the SQLite default keychain DB of sandbox $s$. After every Controller operation $\text{op} \in \{\text{keychain\_set}, \text{keychain\_delete}\}$ on any DB path (default or custom):
$$s.\text{has\_vault\_keychain} \iff \exists k \in D_{\text{def}}(s): \text{source}(k) = \text{vault},$$
and internal worker flag `"_has_vault_refs"` is never exposed in any Controller or direct Worker API response.
3. *(Zero-Plaintext PG Fingerprint Mode)* When PG HA Controller boots with a Vault-managed `default_keychain_kek`, `orch_cluster_kv` stores only `default_keychain_kek_sha256` and rejects replicas with mismatched fingerprints.

**Counterexample (Pre-Hardening — V-BUG-7)**:
Baseline `ControllerEngine::keychain_set` set `has_vault_keychain = true` via `let _ = self.backend_set_has_vault_keychain(...)` (swallowing DB persistence errors), never cleared it on `keychain_delete` or literal overwrite of a Vault key, and erroneously set it when writing a Vault ref to a custom `--db` file!

**Fix & Proof**:
`WorkerEngine::keychain_op` computes exact `_has_vault_refs` directly from SQLite `keychain_has_vault_refs` whenever `db_path == DEFAULT_SQLITE_DB_PATH` on both `"set"` and `"delete"`; `ControllerEngine::sync_has_vault_flag_from_worker` strips `_has_vault_refs` and propagates `backend_set_has_vault_keychain` errors (`?`); `api.rs::direct_keychain` strips `_has_vault_refs` on direct worker calls. Verified across 40-step randomized set/overwrite/custom-db/delete schedules against an exact shadow model in `prop_vbug7_controller_has_vault_keychain_flag_exact_invariant_and_no_wire_leak`. $\square$

---

### I-38: S3 Live Credential Cache Freshness, Outage Backoff, Singleflight & SigV4 Derivation Equivalence — **RESTORED & PROVEN**

**Formal Specification**:
Let `S3ObjectStore` hold `auth_cache: RwLock<Arc<CachedS3Auth>>` containing `(creds, next_refresh_at, signing_date, signing_key)` and `auth_refresh_lock: Mutex<()>`.
1. *(SigV4 Bit-for-Bit Equivalence)* For every `(secret_key, date_stamp, region)`, the cached `signing_key` is bit-for-bit identical to the standard 4-step AWS SigV4 HMAC-SHA256 derivation `HMAC(HMAC(HMAC(HMAC("AWS4"+sk, date), region), "s3"), "aws4_request")`.
2. *(O(1) Fast Path & Post-RTT Singleflight)* Within `next_refresh_at` and matching `signing_date`, `current_auth` acquires only `RwLock::read()` (0 provider calls, 0 HMAC derivations). On expiry, `auth_refresh_lock` coalesces concurrent refreshers into 1 provider call and sets `next_refresh_at = done_at + ttl` using `done_at = Instant::now()` captured **after** the provider returns (preventing re-expiry storms when provider RTT $\ge$ TTL).
3. *(Bounded Outage Backoff & Immediate 403 Rotation)* If the provider fails or returns empty credentials, previous valid credentials are retained and `next_refresh_at = done_at + min(15s, max(ttl, 50ms))`, preventing per-request stalls during a Vault outage. On an initial HTTP `403` from S3, `GET`, `HEAD`, `PUT`, `put_file`, `put_conditional`, `DELETE`, `list`, and `list_page` (`ST-08`) force-refresh the configured credential provider (bypassing the signing cache) and retry once. The underlying Vault KV cache retains its configured C7 visibility window unless invalidated.

**Counterexamples (Pre-Hardening & Intermediate Rewrite — V-BUG-8)**:
1. Baseline `S3ObjectStore::current_credentials` invoked `creds_provider()` (3× Vault resolve), acquired `RwLock::write()`, and computed SHA-256 on **every single S3 HTTP request**, and during a Vault outage stalled every file in a 1,000-file sync for the full timeout with zero backoff.
2. Intermediate rewrite captured `now` before invoking `creds_provider()`, causing all 32 concurrent threads to serially re-invoke the provider whenever provider latency exceeded `creds_refresh_interval` — caught immediately by `prop_vbug8`.

**Proof**:
Verified across 100 randomized `(secret_key, date, region)` SigV4 derivations, 1,000-call TTL hit counting, forced 403 rotation, 50-call outage backoff, and 32-thread concurrent singleflight in `prop_vbug8_s3_auth_cache_sigv4_equivalence_backoff_singleflight_and_403_refresh`. $\square$

---

### I-39: OIDC BFF PKCE/Nonce Integrity, Pure-`ring` JWS/JWKS Verification & HKDF Domain-Separated Stateless Session Cookies — **PROVEN**

**Formal Specification**:
1. *(AEAD Key & AAD Domain Separation)* `CookieCipher` derives two distinct 256-bit keys via `HKDF-SHA256(salt="rsandbox-orch-oidc-v1", ikm=cookie_secret)` with disjoint info labels (`"oidc-tx-cookie-v1"` vs `"oidc-session-cookie-v1"`) and binds disjoint AADs (`AAD_TX` vs `AAD_SESSION`). A login transaction cookie (`rsandboxd_oidc_tx`) can never decrypt as a console session cookie (`rsandboxd_session`), and any bit flip fails AES-256-GCM INT-CTXT verification.
2. *(Strict Asymmetric JWS & Claims Verification)* `parse_jws_compact` and `ParsedJwk::verify` accept only asymmetric algorithms (`RS256/384/512`, `PS256/384/512`, `ES256/384`, `EdDSA`), explicitly reject `alg: none`, `HS*`, non-empty `crit`, and JWKs with `use != "sig"` or `key_ops` lacking `"verify"`. `validate_id_token_claims` enforces exact `iss`, bounded non-empty `sub`, string-only `aud` containing `client_id`, matching string `azp` whenever `azp` is present or `|aud| > 1`, RFC 7519 numeric `exp`/`nbf`/`iat` within clock skew, and constant-time `nonce` matching the encrypted transaction cookie.
3. *(UserInfo Sub Binding & Anti-Spoofing Merge)* UserInfo claims are rejected unless `userinfo.sub == id_token.sub`; `merge_userinfo_claims` applies `userinfo.email_verified` only when UserInfo refers to the same email address (and honors revocation `email_verified = false`).
4. *(Bounded Refresh & Stateless HA)* Discovery and pre-parsed `Arc<[ParsedJwk]>` caches use double-checked locking with a 30s forced-refresh cooldown (`TtlCache`), preventing IdP amplification DoS while allowing seamless multi-replica Active-Active HA login handoff across controllers sharing `oidc_session_secret` / `cluster_token`.

**Verification**:
Covered by `oidc::tests::*` (7 unit tests) and `crates/rsandbox-orch/tests/oidc_e2e.rs` (4 E2E suites covering EdDSA/ES256/ES384/RS256/PS256, mid-flight JWKS rotation + cooldown bound, 2-replica stateless HA, UserInfo `sub` mismatch, and cross-email `email_verified` anti-spoofing). $\square$

---

### I-40: Fail-Closed Console RBAC, Strict Same-Origin/CSRF Defense & Unambiguous Auth-Header Precedence — **PROVEN**

**Formal Specification**:
1. *(Fail-Closed Startup & Route Policy)* Enabling OIDC with zero explicit role rules and default `--oidc-default-role=deny`, passing orphan OIDC flags without `--oidc-issuer-url`, passing explicit whitespace-only `--oidc-session-secret`/`--oidc-client-secret`, or omitting `--oidc-redirect-url` on non-loopback listeners fails closed at boot. Every route not explicitly allowlisted as read-only in `required_role_for_route` requires `ConsoleRole::Admin`.
2. *(Zero State Mutation by `Viewer`)* `ConsoleRole::Viewer` is rejected (`403`) on all mutations, `exec`, PTY, Keychain (`GET`/`PUT`/`DELETE`), lease tickets, `/mcp*`, `auto_wake` of non-running sandboxes in `resolve_running_target`, and transient worker-slot `mark_stale_for_rewake` recovery in `run_sandbox_rpc_with_recovery`.
3. *(Strict Same-Origin & CSRF)* When `expected_redirect_origin` is configured (from `--oidc-redirect-url`), `is_allowed_same_origin` requires an exact canonical `(scheme, host, port)` match — blocking HTTP scheme downgrade and unrelated `http://localhost:*` origins across API, MCP, `/v1/auth/me`, and PTY WebSockets. Cookie-authenticated mutating requests additionally require `X-Rsandbox-Csrf: 1` and `Sec-Fetch-Site ∈ {same-origin, none}` (blocking both `cross-site` and sibling-subdomain `same-site` CSRF).
4. *(Unambiguous `Authorization` Precedence)* Any request carrying an `Authorization` header (including malformed `Bearer`, non-Bearer `Basic`, or duplicate `Authorization` headers) is authenticated strictly against Bearer rules and **never** silently falls back to an OIDC session cookie.

**Verification**:
Covered by `oidc::tests::same_origin_blocks_loopback_bypass_and_scheme_downgrade` and `oidc_e2e.rs::oidc_hardened_origin_auth_headers_cooldown_concurrency_and_cli_validation` (including duplicate wire `Authorization` headers, 32 concurrent authenticated requests, and real `rsandboxd standalone` CLI rejection tests). $\square$

---

### I-41: Crash-Atomic Multi-Layer Commits, Versioned Object GC, Snapshot Generation Isolation & Fail-Closed Deletion Markers — **RESTORED & PROVEN (`v0.5.1`)**

**Formal Specification**:
1. *(Single-Journal Atomic Multi-Layer State Commit)* Every `sync pull` and `snapshot restore` commits `workspace/`, `upper/`, `work/`, `vfs_rootfs/` removal (and `.rsbx_vfs_*` metadata), `config.json`, `upper.enc`, `.encrypted_index.json`, and `.sync_state.json` under one persistent journal (`.rsbx_restore_txn.json` + `.rsbx_txn_commit_done`). Any crash or `EIO` strictly before `.rsbx_txn_commit_done` rolls back **all** layers and preserves pre-existing file permissions (permission-only changes copy to a fresh inode instead of `chmod`ing a shared hardlink); any crash after `.rsbx_txn_commit_done` rolls forward cleanly with zero `vfs_rootfs` or revision skew.
2. *(Non-Destructive Encrypted Delta Rollback)* `recover_flush_paths` propagates all I/O errors during `.delta_bak` / `.delta_added.json` restoration and never deletes `.delta_bak` or `.pending` unless rollback completes cleanly, guaranteeing repeated recovery attempts once transient `EIO` clears.
3. *(SQLite Hot-Journal Rollback & Strict Namespace Hygiene)* Pre-sync SQLite preparation opens databases cleanly to roll back uncommitted hot `-journal` transactions and checkpoint WAL before uploading; user files prefixed with `.rsbx_` are preserved distinctly from internal staging files; deep directory scans (`MAX_WORKSPACE_DEPTH`) fail closed instead of publishing truncated indices.
4. *(Versioned Blob GC, Safe Snapshot Generations & Force-Rebuild Completeness)* Content blobs allocate unique `.r{rev}_{rand}` generation keys so concurrent writers never collide with delayed GC of superseded revisions; snapshots publish into per-generation `_gens/{gen_id}` prefixes, verify remote `meta.json` authority (never restoring a remotely deleted snapshot even if local cache eviction hits `EIO`), serialize cache refresh against concurrent `fork --from-snapshot` via lock upgrade, and forbid resurrection of remotely destroyed sandboxes without `--force` (while `--force` rebuilds all browsable `sandboxes/{id}/workspace/*` public paths).
5. *(Fail-Closed Overlay & VFS Deletion Semantics)* On Linux, both `mknod(S_IFCHR, 0)` whiteout creation and `user.overlay.opaque` xattr application fail closed across tar unpack, local snapshot/fork copy, VFS diff export, and encrypted upper merge; unpersisted markers never satisfy remote layer tree digests.
6. *(Incomplete local state)* A push requires a workspace directory and, for encrypted sandboxes, a readable index. Even a forced push fails if either is missing. File lookup and pull staging leave a missing workspace absent until the replacement commits. An unreadable restore journal, unsupported version or missing rollback data stops recovery and keeps the journal available for retry.
7. *(Snapshot integrity)* New local snapshots and freshly materialized remote copies store a SHA-256 digest of the local workspace tree, writable layer, encrypted index and Keychain content. Restore and fork check that digest while holding the snapshot lock. The public metadata and the remote index format are unchanged. Legacy snapshots without a digest use file count and byte totals, which cannot detect all same-size changes. A damaged cache can be fetched again from the current remote generation unless doing so could discard a local-only writable layer. Encrypted restore also verifies staged ciphertext against the authenticated index.
8. *(Encrypted writeback)* A running command cannot rebuild a lost workspace index from just its dirty files. A newly mounted encrypted volume may initialize an absent index only when no ciphertext is present. Incremental rollback checks the complete list of additions before removing files. A malformed list or a missing workspace with only a partial backup keeps the pending transaction available for retry.

**Verification**:
Covered by `tests/fs_and_fork.rs`, `tests/encrypted_storage.rs`, `tests/p1_audit_regressions.rs`, `tests/p1_round2_regressions.rs`, `tests/p1_round3_regressions.rs`, and `tests/p1_round4_regressions.rs` (including real `LD_PRELOAD` `EIO` / `EPERM` / post-commit crash injection, concurrent upload/delete/fork schedules, and SQLite hot-journal rollback). $\square$

---

### I-42: Mixed-Version Compatibility, Idempotent Fork Recovery, Snapshot Session Invalidation & Causal REPL Output Draining — **RESTORED & PROVEN (`v0.5.1`)**

**Formal Specification**:
1. *(Mixed-Version Worker Capability Fencing)* Migrations targeting legacy workers lacking `versioned_object_blobs` fail in preflight (`409 Conflict`) before stopping the source sandbox; `fork` inherits parent versioned-blob requirements (from parent state, node capabilities, and remote manifest `blob_gens`) so fallback scheduling skips legacy workers; atomic file creation (`create_new=true`) routes via capability-checked op dispatch so legacy workers cannot silently truncate existing files.
2. *(Idempotent Fork Crash Recovery & Encrypted Multi-Service Coalescing)* Controller crash recovery on idempotent `fork` resumes the original fork (preserving parent data and honoring `fork_pending_hibernate` when `start=false`). Concurrent encrypted background services merge both workspace delta indices and writable-rootfs upper trees, preserve periodic checkpoints across continued writes, and record final exit flushes so naturally exited services never block subsequent checkpoints.
3. *(Snapshot Restore Session & Service Invalidation)* On `snapshot restore` success, `WorkerEngine` atomically terminates and discards all live persistent sessions and background services under the exclusive slot lock (without triggering encrypted Stage 1 exit flushes), guaranteeing no session ever observes an unlinked pre-restore workspace inode or overwrites the restored snapshot.
4. *(Process-Group Timeout Isolation & Causal Subprocess Output Barrier)* Python and Node persistent REPL drivers isolate execution in a detached inner child process group (reaping delayed timers/threads on timeout/`SIGINT`) and flush raw FD 1/2 through per-child random `RSBX_EOT` sentinel barriers using unbuffered reads before emitting `done`, ensuring synchronous child subprocess output always belongs to its originating command and never leaks into subsequent commands.
5. *(Periodic session checkpoints)* With object storage and a nonzero checkpoint interval, open persistent sessions remain eligible for periodic checkpoints. Background jobs can write after an evaluation has returned and after the previous checkpoint cleared earlier changes.
6. *(Bounded session I/O)* Persistent sessions apply the evaluation deadline while writing input and waiting for space in the output queue. The Worker reserves capacity for the terminal event so reporting a timeout cannot hold the sandbox lock indefinitely.
7. *(HTTP connection reuse)* A checkpoint, snapshot restore, drain, uncordon, kill or interrupt request can carry an empty body or `{}`. These handlers consume the bounded request body before replying, so another operation on the same HTTP/1.1 connection cannot lose its response because the preceding request was left unread.
8. *(Interactive terminal & service startup)* Since `v0.5.6` (and extended to persistent sessions and background services in `v0.5.7` under **I-43**), the Worker keeps its operation guard until interactive children (`spawn_pty_session`, `session_create`, and `service_start`) acknowledge their initial startup barrier after releasing the sandbox's shared startup lock. This prevents a file write immediately after startup from conflicting with `SandboxBusy`. The guard does not span the interactive session.
9. *(Encrypted `file_blob_gens` Versioned-Blob Capability)* Mixed-version capability fencing checks both plaintext `blob_gens` and encrypted `file_blob_gens` in remote manifests so legacy workers lacking `versioned_object_blobs` are also rejected when waking or forking encrypted sandboxes.

**Verification**:
Covered by `crates/rsandbox-orch/tests/p1_orch_regressions.rs` (snapshot invalidation, mixed-version operations, periodic checkpoints, blocked session I/O, PTY startup ordering and REPL output) and `crates/rsandbox-orch/tests/pg_ha_e2e.rs` (PostgreSQL HA including crash-interrupted fork with `start=true` and `start=false`). $\square$

---

## Domain H — Interactive Lifecycle Synchronization & Client Boundary Canonicalization (I-43 .. I-44)

### I-43: Interactive Subprocess Startup-Lock Synchronization & Teardown/Cancellation Flush Mutual Exclusion — **RESTORED & PROVEN (`v0.5.7`)**

**Formal Specification**:
Let $L_{\text{sbx}}$ be the per-sandbox exclusive `op_lock`, $L_{\text{start}}$ the OS file lock held by a freshly spawned Stage 1 process during initial mount/decrypt setup, and $T_{\text{io}}$ the `io` mutex + `tearing_down: AtomicBool` barrier guarding a `PersistentSessionHandle` or `PtySessionHandle`.
1. *(Startup-Lock Handshake Completeness — `FM-05` / `OR-05`)* Every long-lived interactive child launcher (`spawn_pty_session`, `session_create`, and `service_start` in `crates/rsandbox-orch/src/worker/`) holds $L_{\text{sbx}}$ across spawn until the child explicitly acknowledges its post-setup barrier (e.g., `b'F'` sync handshake / REPL `ready` event) *after* Stage 1 has released $L_{\text{start}}$. Consequently, no subsequent host operation acquiring $L_{\text{sbx}}$ immediately after API return can ever race with $L_{\text{start}}$ and spuriously fail with `SandboxBusy`.
2. *(Cancellation & Teardown Flush Mutual Exclusion — `FM-06` / `OR-07`)* Whenever an in-flight `PersistentSessionHandle::eval` is cancelled (future dropped) or fails, or a `PtySessionHandle` terminates:
   - `BusyCancelGuard::drop` sets `tearing_down = true` synchronously (before transitioning `status` to `Failed` or returning from `Drop`), spawns child teardown acquiring `io`, and clears `tearing_down = false` only after Stage 1 exits and completes any graceful flush.
   - `flush_encrypted()` and `close_gracefully()` check `tearing_down` and wait on `wait_teardown()` before skipping on `status == Failed` or returning, guaranteeing that no checkpoint, `fs_write`, or `hibernate` can observe `Failed` and overwrite encrypted workspace state concurrently with a live Stage 1 exit flush.
   - `PtySessionHandle::terminate_and_finish` serializes PTY exit teardown under `op_lock` so encrypted PTY exit flushes never overlap concurrent workspace mutations.

**Counterexamples (`v0.5.6`)**:
1. *(`FM-05`)* `service_start` released `op_lock` immediately after `cmd.spawn()` without waiting for Stage 1 to release its startup flock, allowing an immediate `fs_write` to hit `SandboxBusy`.
2. *(`FM-06` / `OR-07`)* Dropping `PersistentSessionHandle::eval` transitioned `status = Failed` before spawning async child teardown; a concurrent `flush_encrypted()` saw `status == Failed`, returned `Ok(())` immediately without waiting for Stage 1's exit flush, and let `sync_push` / `fs_write` race with an in-flight encrypted flush.

**Proof & Verification**:
Bounded state-space exploration of both the `service_start` startup handshake and the `eval`-cancel / `flush_encrypted` interleaving yields **0 `SandboxBusy` races and 0 concurrent flush races**. Verified directly by `crates/rsandbox-orch/tests/property_tests.rs::prop_session_busy_recovers_to_failed_on_cancellation` and `crates/rsandbox-orch/tests/p1_orch_regressions.rs`. $\square$

---

### I-44: Client URL Single-Segment Path & Keychain Key Canonicalization + Scoped 403 Direct-Worker Fallback — **RESTORED & PROVEN (`v0.5.7`)**

**Formal Specification**:
1. *(Single-Segment Resource Path Confinement — `OR-01` / `OR-13`)* Across the TypeScript SDK (`sdks/typescript/src/client.ts`), Python SDK (`sdks/python/rsandbox/client.py`), Web UI (`ui/src/api/client.ts`), and CLI (`crates/rsandbox-orch/src/ctl.rs`), every dynamic URL path parameter (`sandboxId`, `profile`, `sandboxType`, `snapshotName`, `sessionId`, `serviceId`, `nodeId`, `imageName`, `datasetId`) is rejected if empty or containing `/`, `\`, `..`, or control characters and is strictly RFC 3986 percent-encoded as a single path segment (never traversing into sibling routes). Keychain keys strip leading `/` and reject empty or `..` segments before per-segment encoding.
2. *(Scoped 403 & Structured Pre-Exec Direct-Worker Fallback — `OR-10` / `v0.5.8` `SU-13`)* When a client holds a direct-worker `LeaseTicket`, an HTTP `403` from the worker triggers fallback to the controller (to refresh an expired/revoked lease ticket or route Vault-backed keychain operations through the controller) **only** when the worker signals a strictly pre-exec fallback-safe error — prioritizing the structured `X-Rsandbox-Fallback-Safe: pre-exec` header emitted exclusively on `/worker/v1/...` pre-exec errors (`crates/rsandbox-orch/src/error.rs`, `api.rs`, `worker.rs`, explicitly cleared post-spawn in `service_start` and `session_create`) with legacy substring fallback — **never** silently masking a post-exec/application policy `403` or re-executing non-idempotent mutations twice.

**Verification**:
Verified across randomized adversarial IDs, traversal inputs, keychain keys, and 403/`X-Rsandbox-Fallback-Safe` matrices in `sdks/typescript/tests/unit.test.mjs`, `sdks/python/tests/test_unit.py`, `ui/tests/unit.test.mjs`, `crates/rsandbox-orch/src/ctl.rs`, and `crates/rsandbox-orch/tests/review_orch_regressions.rs::su_13_direct_worker_fallback_header_present_pre_exec_and_absent_post_exec`. $\square$

---

## v0.5.8 Deep Review Security & Crash-Durability Hardening Extensions

The `v0.5.8` full-repository deep review closed 48 findings (1 P0, 28 P1, 19 P2) plus 2 independent verification catches, adding the following formally verified security, crash-durability, and fail-closed guarantees on top of **I-01 .. I-44**:

| Finding | Domain | Guarantee & Mechanism | Verification |
|---|---|---|---|
| **RT-01** | Runtime / Stage 1 | **Dirfd-Anchored Overlay Packing**: Linux `append_dir_deterministic` (`src/image/mod.rs`) traverses live `upper` tmpfs strictly via `openat(O_DIRECTORY\|O_NOFOLLOW\|O_CLOEXEC)`, `fstatat(AT_SYMLINK_NOFOLLOW)`, `openat(O_NOFOLLOW)`, `readlinkat`, and `st_dev == root_dev` verification prior to any `fchmod`, preventing live guest symlink-swap host exfiltration; `src/runtime/linux/mod.rs` tolerates benign concurrent `EINVAL`/`ENOENT`/`ELOOP` on `read_link`. | `tests/review_runtime_regressions.rs::rt01_pack_dir_targz_resists_concurrent_symlink_swap_and_preserves_host_modes` |
| **RT-02** | Network / OCI | **Dial-Time Single-Resolution SSRF Protection**: Unified `is_private_or_special_ip` (`src/config.rs`, adding RFC 5737 documentation + 6to4 `192.88.99.0/24`) paired with `PublicOnlyResolver` (`ureq::Resolver`) in `src/image/oci.rs` and `src/image/bootstrap.rs`, enforcing single-resolution public-IP checks at dial time across initial URLs, bearer realms, and redirects (including `//...` scheme-relative redirects) to close DNS-rebinding TOCTOU. | `tests/review_runtime_regressions.rs::rt02_oci_and_bootstrap_ssrf_blocks_rfc6890_and_initial_urls`, `tests/review_storage_regressions.rs::rt02_and_rt09_special_ip_ranges_and_duplicate_cli_fds` |
| **RT-03 / RT-04 / RT-06 / RT-08** | Kernel / Proxy | **`CliBound` & Rootfs Confinement Extensions**: Pre- and post-connect `reverify_active_caller` on `AllowedL7::AnyTcp` `CONNECT`/`SOCKS5` tunnels (`proxy.rs`); multi-dot SOCKS5 rejection, exact-tuple-ranked `udp`+`udp6` owner resolution failing closed on ambiguity, and 16 MiB bounded `/proc/{pid}/smaps` streaming (`caller_id.rs`); creation-time-only `allow_cmds_trusted_bin_dirs`; unified distro/arch `cli_bound` lock spec (`/usr/libexec`, `/etc/pki`, `ld-musl`, `GLIBC_TUNABLES`, `OPENSSL_CONF_INCLUDE`). | `tests/review_runtime_regressions.rs::rt04_*`, `rt06_rt07_rt08_*` |
| **ST-01** | SQLite | **Catalog Rewrite Completeness & Pre-Allocation Heap Limit**: `rewrite_catalog_references` (`src/storage/sqlite.rs`) ignores clause-ending keywords after `AS`/`.` and requires `WINDOW <ident> AS (`, eliminating `AS window`, bare `window`, `t.window`, and `CREATE TABLE ... AS` catalog bypasses; `bytes_to_sqlite_owned_data_normalized` invokes `ensure_sqlite_heap_limits()` prior to `sqlite3_malloc64`. | `tests/review_storage_regressions.rs::st01_manager_sqlite_hides_keychain_against_window_alias_bypass` |
| **ST-02** | Crypto / Storage | **Per-File Ciphertext Rollback Protection**: Every encrypted workspace and volume decryption path in `src/storage/encrypted_ws.rs` streams through `VerifyingCipherReader` / `decrypt_stream_verified`, verifying `cipher_sha256` against authenticated `.encrypted_index.json` with zero extra disk I/O to defeat per-file ciphertext rollback attacks. | `tests/review_storage_regressions.rs::st02_encrypted_workspace_detects_per_file_ciphertext_rollback_everywhere` |
| **ST-03 / ST-11 / ST-12** | Filesystem / Quota | **Unified Confined I/O & Unlimited Quota Semantics**: Extracted `src/storage/confined.rs` consolidating restricted-mode I/O guards and relative-symlink expansion; closed symlink/FIFO TOCTOU in `sync push` staging and shared-lock `fs_ls`/`fs_stat`/`fs_cp_out`/`fs_patch` (`openat(O_NOFOLLOW\|O_NONBLOCK)`, `fstatat`, `atomic_write_in_dir_fd_with`); standardized `storage_quota_bytes == 0` as unlimited across storage, encrypted tmpfs (`RT-07`), and SQLite. | `tests/review_storage_regressions.rs::st03_*`, `st07_*`, `st12_*` |
| **ST-06 / ST-08** | Storage / Durability | **POSIX `sync_dir` Barriers & `LocalBucketStore` CAS Linearizability**: Added `sync_dir` crash-durability barriers in `swap_dir_atomic`, `commit_sandbox_state_atomic`, and `recover_restore_txn_v2`, propagating Phase-3 `sync_dir` errors and aligning target/backup checks on `symlink_metadata` (`src/storage/mod.rs`); serialized `LocalBucketStore::{put, put_file_with_sha256, delete}` with `.rsandbox-cas.lock` around atomic rename/unlink plus `sync_data`/`sync_dir` and concurrent `prune_empty_dirs` race tolerance (`src/storage/object_store/local_bucket.rs`). | `tests/review_storage_regressions.rs`, `tests/object_store_sync.rs`, `tests/p1_round2_regressions.rs` |
| **OR-01 / OR-02 / OR-03** | Orchestrator / Auth | **Fail-Closed Auth Refresh, OIDC Revocation & Direct Vault Keychain Guards**: 15s Vault/file auth refresh (`apply_refreshed_auth_tokens` in `crates/rsandbox-orch/src/main.rs`) never fails open to unauthenticated `local-dev` Admin or drops `mcp_token`; `is_oidc_session_revoked` fails closed on PostgreSQL errors, backfills local cache on DB hit, and reloads revocations via `PgBusEvent::ListenReconnected` on `LISTEN` reconnect and `RecvError::Lagged(_)` (`controller/mod.rs`, `pg_store.rs`, `api.rs`); direct-worker `wk_direct_keychain_set` guards `slot_has_vault_keychain` and `wk_direct_keychain_get` rejects Vault-sourced keys with `403 Forbidden` + `X-Rsandbox-Fallback-Safe: pre-exec` (`api.rs`). | `crates/rsandbox-orch/tests/review_orch_regressions.rs::or_02_*`, `or_03_and_or_04_*`, `crates/rsandbox-orch/tests/oidc_e2e.rs` |
| **SU-05** | PTY / Auth | **First-Frame PTY WebSocket Authentication**: `/v1/sandboxes/{id}/pty` and `/worker/v1/sandboxes/{id}/pty` reject `?ticket=` query parameters with `400 Bad Request` and require first-frame JSON `{"type":"auth","ticket":"..."}` (`<= 8192` bytes, `5s` timeout, HMAC/origin/node/sandbox/single-use `jti` validation) before spawning PTY (`api.rs`, `pty.rs`, `ui/src/pages/sandbox/PtyTerminalPane.tsx`). | `crates/rsandbox-orch/tests/review_orch_regressions.rs::su_05_pty_ws_first_frame_auth_rejects_query_invalid_replay_origin_and_timeout`, `ui/tests/unit.test.mjs` |
| **SU-13** | Orchestrator / SDKs | **Structured Pre-Exec Direct-Worker Fallback Header**: `PreExecFallbackSafe` (`error.rs`) emits `X-Rsandbox-Fallback-Safe: pre-exec` strictly on `/worker/v1/...` pre-exec errors (explicitly cleared post-spawn in `service_start` and `session_create`); Python and TypeScript SDKs prioritize this header over legacy substring heuristics. | `crates/rsandbox-orch/tests/review_orch_regressions.rs::su_13_*`, `sdks/python/tests/test_unit.py`, `sdks/typescript/tests/unit.test.mjs` |

---

## Summary of Remaining Architectural & Operational Boundaries (Honest Inventory)

Beyond the 42 proven / restored invariants above (out of 44 total, with I-09 and I-16 formally refuted as architectural boundaries), the formal audit surfaced **7 structural boundaries (`C1..C7`)** that represent genuine OS, protocol, or availability-vs-freshness tradeoffs rather than localized bugs:

1. **C1 (`SCM_RIGHTS` FD Hiding in `CallerVerifier`)**: Requires Linux `seccomp_unotify` / eBPF socket-cgroup tagging or seccomp filtering of `sendmsg` ancillary control messages in `CliBound` mode.
2. **C2 (S3 Non-Conditional-DELETE & External-Writer ABA in `volume_write.rs`)**: Cluster-level `ObjectStoreRw` prefix exclusion (including `Failed` sandboxes with assigned nodes or pending shutdowns) AND storage-level `_volumes/{sha256}/fence.json` CAS fencing now mutually exclude all orchestrator-managed and partitioned sandboxes; full storage-level fencing against *external* uncoordinated S3 writers requires S3 backends with conditional `DELETE If-Match` + CAS-versioned volume manifests.
3. **C3 (Local `RSBX_TREE_V1` vs Remote `.tar.gz` `image_digest`)**: Requires splitting `ImageManifest` into distinct `tree_digest` and `archive_sha256` fields across local and remote stores.
4. **C4 (Base64 Alignment Boundary & Non-Enumerated Encodings in `SecretRedactor`)**: Substring redaction provably covers all interior Base64 quanta at every shift but cannot hide 1–2 mixed boundary bytes or arbitrary user-invented encodings.
5. **C5 (Residual Operational Hardening)**: Host `/proc/<pid>/cmdline` arg passing (`--env`), legacy non-Vault PG `orch_cluster_kv` fallback `default_keychain_kek_b64` (mitigated when Vault-managed `default_keychain_kek_sha256` is configured), worker wall-clock `observed_at` skew, and interactive PTY exclusive `op_lock` / `HostPath` re-validation.
6. **C6 (Transient Allocator / TLS / Non-`mlock` Heap Pages in Vault Client)**: While all owned tokens and cached `ZeroizingDoc` entries zeroize on drop, transient `ureq`/`rustls`/`serde_json` parse buffers and un-`mlock`ed pages remain visible to host-root memory inspection or unencrypted swap.
7. **C7 (Vault Cache TTL & KMS `stale_grace` External-Revocation Window)**: Secrets revoked out-of-band in Vault remain valid in-process up to `cache_ttl` (and up to `cache_ttl + stale_grace` for KMS KEKs during a Vault outage) unless `--vault-cache-ttl-secs 0` or explicit cache invalidation is used.
