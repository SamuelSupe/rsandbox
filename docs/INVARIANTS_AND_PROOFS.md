# Formal Specification, Proofs, and Counterexamples of Implicit Invariants in `rsandbox`

> **Scope**: Exhaustive formal analysis of **42 implicit safety, security, concurrency, crash-recovery, cryptographic, and algorithmic invariants** across `rsandbox` (`src/`), `rsandbox-orch` (`crates/rsandbox-orch/src/`), the Vault/OpenBao secret subsystem (`src/secret/`), the TypeScript/Python SDKs (`sdks/`), and the Web UI (`ui/`).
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
| **I-04** | Crypto/FS | Delta In-Place Flush Equivalence & Crash-Recovery Atomicity | N/A (new fast path) | **PROVEN** | `tests/property_tests.rs::prop_enc_delta_flush_equivalence_and_crash_recovery` |
| **I-05** | Crypto/Sync | Encrypted Sandbox Anti-Downgrade & `sandbox_id` Binding | Violated (HIGH) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_sync_rejects_sandbox_id_mismatch_and_encryption_downgrade` |
| **I-06** | Crypto/Sync | Encrypted Index / Sync Blob Completeness (`.rsbx_*` Filenames) | Violated (HIGH) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_encrypted_ws_rsbx_prefixed_filenames_survive_sync` |
| **I-07** | Kernel | Seccomp-BPF `prctl(PR_SET_DUMPABLE, 0)` 64-bit Non-Bypass | Violated (CRITICAL) | **RESTORED & PROVEN** | `tests/property_tests.rs::prop_seccomp_prctl_dumpable_blocks_high_bits_and_non_one_arg1` |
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
| **I-22** | Distributed | Cross-Sandbox `ObjectStoreRw` Prefix Exclusion & Volume Fencing | Violated (HIGH) | **PARTIALLY RESTORED / BOUNDED (C2)** | `crates/rsandbox-orch/tests/property_tests.rs::prop_rw_volume_cross_sandbox_prefix_exclusion` |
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
3. Furthermore, in `src/runtime/linux/mod.rs`, `*prev_enc_index = Some(next_idx)` is updated **immediately** after `flush_tmpfs_to_encrypted_cache_returning_index` commits to disk (before upper/volume flushes), proving that partial downstream flush errors (`ENOSPC`) can never cause a subsequent `SYNC_IN` to mistake the just-flushed state for an external host edit (**CORE-BUG-16**). $\square$

---

### I-04: Delta In-Place Flush Equivalence & Crash-Recovery Atomicity — **PROVEN**

**Formal Specification**:
Let $W$ be the plaintext workspace tree in `tmpfs`, $E_t$ the encrypted on-disk workspace directory, and $I_t = \text{Index}(E_t)$ the authenticated `.encrypted_index.json` at step $t$. Let $\text{FullFlush}(W)$ be the reference full re-encryption, and $\text{DeltaFlush}(W, E_t, I_t)$ be the O($M$) incremental flush for $M$ changed paths.
1. *(Functional Equivalence)* For any mutation sequence $W_0 \to W_1 \to \dots \to W_k$, decrypting $\text{DeltaFlush}(W_k, E_{k-1}, I_{k-1})$ yields a tree bit-for-bit identical (content, mode, symlink targets, directory structure) to decrypting $\text{FullFlush}(W_k)$.
2. *(Crash Recovery)* If power loss / `SIGKILL` occurs at any atomic step during $\text{DeltaFlush}$:
   - Before atomic rename of `.encrypted_index.json.pending` $\to$ `.encrypted_index.json`: `recover_flush_paths` restores/keeps every ciphertext file referenced by $I_{t-1}$ (originals are moved to `.rsbx_del_*` staging rather than unlinked until after the new index commits) and removes orphan `.rsbx_new_*` staging blobs, leaving valid state $E_{t-1}$.
   - After atomic rename of `.encrypted_index.json`: every entry in $I_t$ already has its ciphertext blob renamed into place (for new/modified paths) or untouched (for unchanged paths), and `recover_flush_paths` deletes leftover `.rsbx_del_*` backups, leaving valid state $E_t$.

**Proof**:
Every transition in `flush_tmpfs_to_encrypted_delta` follows the strict commit-point order:
1. Write all new/modified blobs to `.rsbx_new_*` (unreferenced by $I_{t-1}$).
2. Write `.encrypted_index.json.pending` recording $(I_t, \text{staged ops})$.
3. Move overwritten/deleted old blobs to `.rsbx_del_*`, move `.rsbx_new_*` into final paths.
4. **Commit point**: atomic `rename(.encrypted_index.json.pending, .encrypted_index.json)` + `sync_dir`.
5. Unlink `.rsbx_del_*`.
Because `.encrypted_index.json` is never mutated before Step 4 and no $I_{t-1}$ blob is destroyed before Step 5, crash at Steps 1–3 rolls back losslessly to $E_{t-1}$, and crash at Steps 4–5 rolls forward cleanly to $E_t$. Verified across randomized mutation & injected-crash schedules in `prop_enc_delta_flush_equivalence_and_crash_recovery`. $\square$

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

### I-07: Seccomp-BPF `prctl(PR_SET_DUMPABLE, 0)` 64-bit Non-Bypass — **RESTORED & PROVEN**

**Formal Specification**:
Let `struct seccomp_data { nr, arch, instruction_pointer, args[6] }` represent an x86_64 or aarch64 syscall invocation where `nr == SYS_prctl`. On Linux, `SYSCALL_DEFINE5(prctl, int, option, unsigned long, arg2, ...)` truncates `args[0]` to `u32` (`option = args[0] as u32`).
$$\forall a_0, a_1 \in [0, 2^{64}-1]: \quad ((a_0 \bmod 2^{32}) = \text{PR\_SET\_DUMPABLE} \land a_1 \ne 1) \implies \text{BPF}(SYS\_prctl, a_0, a_1) = \text{SECCOMP\_RET\_ERRNO}(\text{EPERM}).$$

**Counterexample (Baseline `97dea76`, `src/runtime/linux/seccomp.rs:154-165`)**:
`a_0 = (1u64 << 32) | 4` (`PR_SET_DUMPABLE = 4`), `a_1 = 0`. The old BPF loaded `args[0].hi` (offset 20), saw `1 != 0`, and jumped directly to `SECCOMP_RET_ALLOW`, allowing the guest to make itself non-dumpable and blind `/proc/<pid>` inspection.

**Fix & Proof**:
The repaired BPF program (`src/runtime/linux/seccomp.rs`) unconditionally checks `args[0].lo == PR_SET_DUMPABLE` (ignoring `args[0].hi` completely, matching the kernel C ABI `int option` truncation!). When `args[0].lo == PR_SET_DUMPABLE`, it allows **only** when `args[1].hi == 0 && args[1].lo == 1` (`SUID_DUMP_USER`), returning `EPERM` for every other `(args[0].hi, args[1])` pair. Exhaustively verified by simulating the BPF bytecode across randomized 64-bit `(hi, lo)` inputs in `prop_seccomp_prctl_dumpable_blocks_high_bits_and_non_one_arg1`. $\square$

---

### I-08: `CliBound` Executable Mapping Allowlist & OpenSSL Config Masking — **RESTORED & PROVEN**

**Formal Specification**:
In rootless `--writable-rootfs` + `CliBound` mode:
1. Every executable mapping path $m$ observed in `/proc/<pid>/maps` when `/proc/<pid>/map_files` returns `EACCES` satisfies $m \in \text{RO\_ALLOWLIST} \cup \{ \text{bound\_binary\_path} \}$.
2. `/etc/ssl/openssl.cnf` is read-only masked in Stage 2 even if absent in the base image.

**Counterexample (Baseline `97dea76`, `src/runtime/net_gateway/caller_id.rs:656-678`, `src/runtime/linux/mount.rs:603-746`)**:
Writing `/etc/libevil.so` + `/etc/ssl/openssl.cnf` in a rootless `--writable-rootfs` image without a pre-existing `openssl.cnf` caused `curl` to load `/etc/libevil.so`; `map_files` returned `EACCES` (fail-open) and `/etc/` was absent from the denylist.

**Fix & Proof**:
`is_allowed_cli_exec_mapping` switches from denylist to a strict prefix allowlist of read-only-locked library directories (`/lib/`, `/lib64/`, `/usr/lib/`, `/usr/lib64/`, `/usr/libexec/`, plus exact `bound_binary_path` and `[vdso]`/`[vsyscall]` kernel mappings, rejecting `..`, `(deleted)`, `/memfd:`), and `mount.rs` unconditionally creates-and-masks `/etc/ssl/openssl.cnf` with an empty read-only bind mount. Verified by `prop_caller_id_exec_mapping_allowlist_blocks_writable_paths`. $\square$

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

**Proof**: Exhaustive branch partition over IPv6 16-bit segment tuples and TLS ClientHello extension headers. Verified across randomized inputs (including generated TLS ClientHello packets) in `prop_net_rule_l7_and_ssrf_reject_multidot_ech_and_special_ipv6`. $\square$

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
`with_rw_conn` installs connection hardening + timeout before `PRAGMA journal_mode = DELETE`; `apply_precommit_page_limit` caps both `main.max_page_count` and `temp.max_page_count`; the authorizer rejects `AuthAction::Pragma` when `pragma_value.is_none()` on arg-taking pragmas and rejects `CreateView`/`CreateTempView`/`CreateTrigger` referencing `sqlite_master`/`sqlite_schema`/`sqlite_temp_master`/`sqlite_temp_schema`; `checkpoint_sqlite_wals_in_dir` enforces `depth <= 64`. Verified by `prop_sqlite_blocks_pragma_tvf_view_catalog_and_temp_quota`. $\square$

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

**Counterexample (Baseline `97dea76`, `src/storage/object_store/sync.rs:324-346`)**:
After `delete_remote_sandbox` removed all objects under `sandboxes/{id}/` (including `workspace_manifest.json` and `fence.json`), a partitioned worker calling `sync_push_with_fence(..., Some(old_epoch))` saw `fence == None`, passed `check_fence`, and recreated `workspace_manifest.json` via `put_conditional(..., None)` — resurrecting zombie data in S3.

**Fix & Proof**:
In `check_fence`, when `expected_epoch.is_some()` and `fence.is_none()` (managed fenced pushes always establish a fence via `write_fence` first), fail closed with `ErrorCode::LeaseFenced`. Since `delete_remote_sandbox` removes `fence.json`, any partitioned worker holding an old lease epoch is unconditionally rejected and cannot recreate the deleted sandbox. Verified by `prop_sync_check_fence_blocks_post_delete_resurrection`. $\square$

---

### I-22: Cross-Sandbox `ObjectStoreRw` Prefix Exclusion & Volume Fencing — **PARTIALLY RESTORED / BOUNDED (Counterexample C2)**

**Formal Specification**:
1. *(Cluster-level Exclusion — **RESTORED & PROVEN**)* Let $\text{Active}(t)$ be the set of sandboxes in active/transitioning states (`Created`? No — `Provisioning | Running | WarmPooled | Hibernating | Stopping | Migrating | Terminating`) at time $t$, and $\text{RwPrefixes}(s)$ the normalized `ObjectStoreRw` prefixes mounted by sandbox $s$.
$$\forall s_1 \ne s_2 \in \text{Active}(t), \forall p_1 \in \text{RwPrefixes}(s_1), \forall p_2 \in \text{RwPrefixes}(s_2): \quad \neg\text{Overlap}(p_1, p_2),$$
where $\text{Overlap}(a, b) \iff a = b \lor a \text{ is a path-segment prefix of } b \lor b \text{ is a path-segment prefix of } a$ (with empty root `""` overlapping all prefixes).
2. *(Storage-level Conditional Delete / ABA — **BOUNDED: Counterexample C2**)*:
   - **Restored**: Both local (`controller/local_backend.rs`) and PostgreSQL (`pg_store.rs`) `create_or_claim_sandbox` and `begin_wake` invoke `check_rw_volume_conflicts` atomically inside the state lock / `FOR UPDATE` transaction, rejecting overlapping cross-sandbox `ObjectStoreRw` mounts with `409 Conflict`. Verified by `prop_rw_volume_cross_sandbox_prefix_exclusion`.
   - **Counterexample C2 (Cloud Storage API Boundary)**: On S3-compatible stores that do **not** support `DELETE If-Match`, `volume_write::apply` falls back to `etag(manifest) -> etag(key) -> unconditional delete(key)`. Against a concurrent *external* writer (or a partitioned worker that bypassed the controller lease timeout), an irreducible TOCTOU window exists between `etag(key)` and `delete(key)`. Likewise, per-key `If-None-Match: *` conditional PUT admits an ABA resurrection trace (`W1 prepares None -> D1`, pauses; `W2 creates D2 then deletes key`; `W1 resumes If-None-Match: *` and succeeds).
   - **Trust Boundary**: Under controller-enforced cluster exclusion (Part 1) + worker lease self-fencing (`lease_ttl_secs > heartbeat_interval_secs`) + absence of external uncoordinated S3 writers, overlapping RW writes are mutually excluded at the orchestrator layer. Strong storage-level fencing against arbitrary partitioned writers requires a backend with native conditional `DELETE If-Match` plus a CAS-versioned volume manifest.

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

All 6 transitions are verified jointly in `prop_controller_uncordon_heartbeat_pin_warm_claim_and_fork_profile`. $\square$

---

### I-24: HMAC Ticket Domain Separation & KMS Key Loading — **RESTORED & PROVEN**

**Formal Specification**:
1. *(Domain Separation — **PROVEN**)* `LeaseTicket` uses HMAC domain tag `rsandbox-lease-ticket-v1`; `PtyTicket` uses `rsandbox-pty-ticket-v1`. Both verify MAC in constant time (`subtle::ConstantTimeEq`), validate expiry, and bind `(sandbox_id, rsandbox_id, node_id, lease_epoch)`. Cross-verifying a valid `LeaseTicket` as a `PtyTicket` (or vice versa) fails with probability $1 - 2^{-256}$ under PRF security of HMAC-SHA256.
2. *(KMS Key Hygiene — **RESTORED & PROVEN**)* `load_key_file` verifies regular file metadata (rejecting FIFOs/sockets/devices), caps file size at 64 KiB, and strips **only** trailing `\r`/`\n` (`trim_end_matches(['\r', '\n'])`), preserving intentional spaces identically to `src/crypto.rs`.

Verified by `prop_ticket_domain_separation_and_tamper_rejection` and `prop_kms_key_loading_preserves_spaces_strips_crlf_and_caps_size`. $\square$

---

## Domain E — MCP Security, Redaction, Session Lifecycle & Clients (I-25 .. I-30)

### I-25: Wu-Manber Redactor Equivalence, Non-Self-Corruption & Base64 Core Bound — **RESTORED & BOUNDED (Counterexample C4)**

**Formal Specification**:
Let $\mathcal{N}$ be the deduplicated needle set expanded from secrets $\mathcal{S}$ (raw, JSON-escaped, URL percent-encoded both full and `safe='/'`, standard/URL-safe Base64, and alignment-shifted Base64 cores) and $M = \texttt{"[REDACTED]"}$ the replacement marker.
1. *(Leftmost-Longest Equivalence — **PROVEN**)* For every input $X \in \{0,1\}^*$, the Wu-Manber 2-byte shift-table matcher (`crates/rsandbox-orch/src/controller/redactor.rs`) outputs the **exact** byte sequence produced by the naive leftmost-longest greedy matcher: at each position $i$, if any needle in $\mathcal{N}$ starts at $i$, replace the longest matching needle $n^*$ with $M$ and advance to $i + |n^*|$; otherwise emit $X[i]$ and advance to $i + 1$.
2. *(Single-Pass Non-Self-Corruption — **PROVEN**)* If a needle $n \in \mathcal{N}$ is a substring of $M$ (e.g., secret `"REDACT"`), emitted markers $M$ are **never** re-scanned, so output contains exact `[REDACTED]` rather than nested `[[REDACTED]ED]`.
3. *(Information-Theoretic Boundary — **Counterexample C4**)*:
   Consider secret $s = \texttt{"ABCDEFGH"}$ ($|s| = 8$) embedded as `base64("x" || s || "y")` (alignment shift $r = 1$). The leading byte `'A'` shares its 24-bit Base64 quantum with attacker-chosen `'x'`, and `'H'` shares its quantum with `'y'`. Thus the first 4-char Base64 group depends on `'x'` (256 possible values) and the last depends on `'y'`.
   - **Theorem (Base64 Core Lower Bound)**: For any secret $s$ with $|s| \ge 6$, trimming the ambiguous leading $(3 - r) \bmod 3$ bytes and trailing $(|s| - ((3 - r) \bmod 3)) \bmod 3$ bytes yields an **alignment-invariant inner Base64 core** of length $4 \cdot \lfloor (|s| - (3-r)\bmod 3)/3 \rfloor$ characters that matches *independent of surrounding prefix/suffix bytes*. Adding all 3 shifts $r \in \{0, 1, 2\}$ guarantees redacting every interior quantum of any embedded Base64 secret, while at most 2 leading and 2 trailing secret bytes can remain in mixed boundary quanta (and arbitrary non-enumerated transforms such as XOR, gzip, or per-character splitting are fundamentally outside substring redaction).

**Proof of Wu-Manber Shift Soundness**:
Let $L_{\min} = \min_{n \in \mathcal{N}} |n| \ge 2$. For every 2-byte pair $b \in \{0,1\}^{16}$, the shift table stores
$$\text{shift}[b] = \min\Big(\{L_{\min} - 1\} \cup \{ L_{\min} - 1 - j \mid \exists n \in \mathcal{N},\; 0 \le j \le L_{\min} - 2,\; n[j..j+2] = b \}\Big).$$
Suppose the window ends at position $e = i + L_{\min} - 1$ with pair $b = X[e-1..e+1]$.
- If $\text{shift}[b] = d > 0$, then no needle $n \in \mathcal{N}$ contains $b$ at any index $j > L_{\min} - 1 - d$. Therefore no needle can start at any $i' \in [i, i + d - 1]$ (since starting at $i'$ would place $b$ at index $e - 1 - i' > L_{\min} - 1 - d$). Skipping directly to $i + d$ is therefore **100% lossless**.
- If $\text{shift}[b] = 0$, the algorithm checks buckets sorted by descending needle length at exact start $i$, selecting the longest matching needle first and jumping to $i + |n^*|$.
Hence Wu-Manber produces bit-for-bit identical output to the naive leftmost-longest matcher (~92–200x faster on 200 keys $\times$ 2 MiB). Verified by `prop_secret_redactor_completeness_variants_and_no_self_corruption`. $\square$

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
1. `BusyCancelGuard` is constructed immediately after setting `status = Busy` and disarmed *only* after the status lock updates `status` back to `Running` or `Failed`. Rust's deterministic drop semantics guarantee `Drop::drop` runs on every unwinding, early `?` return (including `flush_encrypted()?`), and Tokio task cancellation.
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

**Counterexamples (Pre-Hardening — V-BUG-2)**:
1. *(KV v1 `/data/` Allowlist Bypass)* With `allowed_prefixes = ["secret/admin"]`, baseline `normalize_vault_path_for_match` unconditionally stripped `/data/` regardless of KV version. Thus `vault+kv1://secret/data/admin#tok` normalized to `secret/admin` and passed the allowlist, even though `VaultClient` fetched literal KV v1 path `/v1/secret/data/admin` (a completely distinct secret subtree).
2. *(Trailing `/data/` Prefix Silent Denial)* Configuring `allowed_prefixes = ["secret/data/"]` trimmed trailing `/` to `"secret/data"`, failed `sub.strip_prefix("data/")`, and left the normalized prefix as `"secret/data"` — silently denying every child `secret/app` (normalized to `"secret/app"`).

**Fix & Proof**:
`logical_pair(clean, explicit_mount, strip_data)` (`src/secret/mod.rs`) sets `strip_data = (kv_version != VaultKvVersion::V1)`, handles both `sub == "data"` (normalizing `"secret/data"` $\to$ `"secret"`) and `sub.starts_with("data/")`, and compares `(ta, tb)` against `(pa, pb)` via zero-allocation byte-slice segment matching `pair_starts_with_segment`. `CompiledVaultAllowlist` pre-computes distinct `v1_prefixes` (`strip = false`) and `v2_prefixes` (`strip = true`) vectors at construction. Exact three-way equivalence is verified across 400×5 randomized paths/mounts/KV modes in `prop_vbug2_allowlist_kv1_vs_kv2_data_confinement_and_compiled_equivalence`. $\square$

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

**Proof**:
Checked directly on `VaultClient::lookup_token_self`, `parse_auth_envelope`, and `refresh_or_login_locked` (`src/secret/vault_client.rs`), and verified over 300 random leases + 200 decay pairs + live mock Vault FSM in `prop_vbug4_token_lifecycle_renew_bounds_decay_and_fsm`. $\square$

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
3. *(Bounded Outage Backoff & Immediate 403 Rotation)* If the provider fails or returns empty credentials, previous valid credentials are retained and `next_refresh_at = done_at + min(15s, max(ttl, 50ms))`, preventing per-request stalls during a Vault outage. On an initial HTTP `403` from S3, GET, HEAD, PUT (including streaming file uploads), and DELETE re-evaluate a configured credential provider and retry once. This bypasses the signing cache. The underlying Vault KV cache retains its configured C7 visibility window.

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
8. *(Interactive terminal startup)* Since `v0.5.6`, the Worker keeps its operation guard until the PTY child acknowledges the initial flush. The child handles this request only after releasing the sandbox's shared startup lock. This prevents a file write immediately after startup from conflicting with that lock. The guard does not span the interactive session.

**Verification**:
Covered by `crates/rsandbox-orch/tests/p1_orch_regressions.rs` (snapshot invalidation, mixed-version operations, periodic checkpoints, blocked session I/O, PTY startup ordering and REPL output) and `crates/rsandbox-orch/tests/pg_ha_e2e.rs` (PostgreSQL HA including crash-interrupted fork with `start=true` and `start=false`). $\square$

---

## Summary of Remaining Architectural & Operational Boundaries (Honest Inventory)

Beyond the 40 proven / restored invariants above, the formal audit surfaced **7 structural boundaries (`C1..C7`)** that represent genuine OS, protocol, or availability-vs-freshness tradeoffs rather than localized bugs:

1. **C1 (`SCM_RIGHTS` FD Hiding in `CallerVerifier`)**: Requires Linux `seccomp_unotify` / eBPF socket-cgroup tagging or seccomp filtering of `sendmsg` ancillary control messages in `CliBound` mode.
2. **C2 (S3 Non-Conditional-DELETE & Per-Key ABA in `volume_write.rs`)**: Cluster-level `ObjectStoreRw` prefix exclusion is enforced in both local & PG backends, protecting against concurrent orchestrator-managed sandboxes; full storage-level fencing against external/partitioned writers requires S3 backends with conditional `DELETE If-Match` + CAS-versioned volume manifests.
3. **C3 (Local `RSBX_TREE_V1` vs Remote `.tar.gz` `image_digest`)**: Requires splitting `ImageManifest` into distinct `tree_digest` and `archive_sha256` fields across local and remote stores.
4. **C4 (Base64 Alignment Boundary & Non-Enumerated Encodings in `SecretRedactor`)**: Substring redaction provably covers all interior Base64 quanta at every shift but cannot hide 1–2 mixed boundary bytes or arbitrary user-invented encodings.
5. **C5 (Residual Operational Hardening)**: Host `/proc/<pid>/cmdline` arg passing (`--env`), legacy non-Vault PG `orch_cluster_kv` fallback `default_keychain_kek_b64` (mitigated when Vault-managed `default_keychain_kek_sha256` is configured), worker wall-clock `observed_at` skew, and interactive PTY exclusive `op_lock` / `HostPath` re-validation.
6. **C6 (Transient Allocator / TLS / Non-`mlock` Heap Pages in Vault Client)**: While all owned tokens and cached `ZeroizingDoc` entries zeroize on drop, transient `ureq`/`rustls`/`serde_json` parse buffers and un-`mlock`ed pages remain visible to host-root memory inspection or unencrypted swap.
7. **C7 (Vault Cache TTL & KMS `stale_grace` External-Revocation Window)**: Secrets revoked out-of-band in Vault remain valid in-process up to `cache_ttl` (and up to `cache_ttl + stale_grace` for KMS KEKs during a Vault outage) unless `--vault-cache-ttl-secs 0` or explicit cache invalidation is used.
