# Egressio Evidence Inspector

Open-source, offline forensic tool for verifying encrypted incident evidence produced by Egressio and identifying exposed personal data without uploading customer records.

**Development only — use synthetic data.** Candidate libraries implement signature verification, HPKE opening, key generation and encrypted storage, local trust persistence, exact CSV reconciliation and reports. The native/CLI qualification frontend exercises fictional hybrid v2 evidence. The proposed production wire profile is hybrid X-Wing v2; independent interoperability, backend qualification, trust provisioning and real-input UI remain gates. No production trust or exposure clearance is established. Owned buffers are wiped best effort; age/serde/library/OS/compiler copies are not guaranteed erased.

## Run

Rust 1.85 or newer. CI tests Rust 1.85.0 and stable on Windows, macOS and Linux. No runtime network access. Direct dependencies are Unix-only `nix` for file operations, `base64` and `serde_json` for format validation, and pinned candidate `ed25519-dalek`/`sha2` for signature and digest verification; no external runtime command is needed to validate a CSV.

```sh
cargo test --locked
cargo run --locked -- inspect-csv examples/customers.csv semicolon
```

Choose `comma` or `semicolon` explicitly. A structurally valid one-column file produces a warning; unquoted occurrences of the alternative separator strengthen the warning. A genuine one-column export remains valid. This is a heuristic, not delimiter detection or proof that the selected delimiter is correct; no automatic switching. Malformed input still fails.

### CSV behaviour

- UTF-8 (optional initial BOM), LF/CRLF, quoted fields, doubled quotes and multiline records.
- Ignore physically empty LF/CRLF lines before the header, between records and at EOF. The first nonblank record is the header. Empty lines within quoted fields are preserved. Quoted empty values, delimiter-only records and whitespace-only records are not blank lines and still obey the column-count rule.
- Reject empty or duplicate header names after trimming leading/trailing whitespace for validation only (case-sensitive). Preserve actual field contents and leading zeros; no trimming of data, case folding or spreadsheet interpretation.
- Reject malformed UTF-8/quotes, inconsistent shape, bare CR record separators and oversized input. Provisional limits: 1 MiB per logical record (including syntax and terminator), 256 KiB per decoded field, 256 columns. These are development limits, not qualified production capacity.
- Only explicitly selected regular files are opened. On Unix, nonblocking open and a handle-level type check prevent a FIFO replacement between precheck and open from hanging the validator. After the opened handle is verified as a regular file, clear only the nonblocking status flag before reading; failure to restore blocking mode aborts the scan. This does not guarantee safety on hostile filesystems or against every possible device, reparse-point or OS-level I/O stall.
- Interrupted reads are retried. Errors identify the logical nonblank record, physical LF/CRLF line and field index (not a character offset); structural/header errors identify the record start, parser errors the position of detection. I/O errors include their safe category and available OS error number, not source paths or arbitrary error text.
- Prints counts, delimiter warnings or safe error locations only. A successful exit means structural validity, not successful evidence matching or absence of exposure. No output files. The complete `--help` text goes to stdout; usage errors and diagnostics go to stderr. Non-regular inputs are rejected with an explicit instruction to select a regular file.

## Implementation sequence

The hybrid `egressio-evidence-v2` target profile (producer #171) and historical `egressio-evidence-v1` draft are owned by the Egressio producer repository. This repository contains the client implementation and [synthetic interoperability fixtures](fixtures/README.md), not normative contracts, architecture decisions or qualification policy. For independent review of the development baseline, the [historical v1 draft at 9e5a01c](https://github.com/Egressio/evidence-inspector/blob/9e5a01c7b4f7b6183e0a0c0841fccaa4c1a4d2fb/docs/ei0-wire-profile-v1.md) remains publicly accessible. It is a non-normative snapshot, not the current producer contract or an approved compatibility revision. The current normative contract is maintained privately, so third parties cannot independently verify every subsequent contract change from this repository alone. The draft profile and backend are not production-approved. The CSV validator does not consume evidence files yet. A released client will identify the approved producer profile revision in its compatibility metadata.

### Evidence framing (library only)

`evidence_frame::read_untrusted` reads the proposed EGRESS01 sequential binary framing. It checks big-endian lengths, metadata restricted to the base64url alphabet and dots (not full JWS syntax validation), positive strictly increasing chunk sequences, individual and cumulative byte caps, truncated input and exact EOF. It releases metadata buffers before reading chunks and reuses a single bounded ciphertext buffer, growing and initializing storage only when needed; it does not extract files, decompress, parse JWS/JSON, authenticate signatures or verify descriptor membership/digests. Consumers receive **untrusted** borrowed bytes and must treat callbacks as provisional even after structural success. A zero-chunk frame is structurally permissible; required-chunk and signed-gap semantics belong to later authenticated validation. No evidence CLI or production verifier is exposed. Tests exercise the actual 2048-chunk and 1 GiB encoded-file ceilings, including an exact-cap synthetic stream and rejection one byte over without reading the final body. Invalid reader-reported byte counts are distinguished from I/O failures. The draft limits are not qualified capacity claims. No additional dependency in the frame module.

### Untrusted JWS and JSON (library only)

The v1 number-free canonical JSON gate checks exact string serialization, UTF-16 member ordering, duplicate keys, depth, node and byte ceilings without materializing a payload JSON tree solely to read the top-level profile. Compact JWS decoding requires exactly three canonical unpadded base64url segments, the expected production type, the fixed Ed25519 algorithm, a 32-byte key ID, 64-byte signature and the expected payload profile. The reserved test type is not accepted by public entry points. This is format validation only: no signature, trust, certificate, application schema or cryptographic checks. No evidence verification command is exposed.

### Manifest schema (library only)

`manifest::parse_untrusted` checks exact fields, canonical decimal strings, identifier and byte encodings, observation and binding intervals, artifact-wide identity, sequence order, descriptor sizes, and coverage scope. It retains immutable descriptor bindings and exact proposed HPKE AAD for later verification. Availability is excluded from immutable-descriptor comparison. The reason registry remains provisional; this parser does not authorize signed gaps, establish authenticity or reconcile evidence. No new dependency.

### Historical revision planning (library only)

The provisional planner accepts at most 32 selected revisions of one artifact (at most 2048 unique chunk descriptors), checks exact canonical claim equality for duplicate revision numbers and immutable descriptor consistency, and retains the union of supplied sequences. The latest revision defines claimed availability, not local possession. The planner checks selected revisions in numeric order: nondecreasing claimed issue time and state, no earlier observation start, no restoration of unavailable chunks or reversal of terminal deletion, no disappeared descriptors, and no new chunks or changed observation bounds after finalization. A manifest marked final requires a known end of observation; chunk publication must not postdate the manifest's claimed issuance. Every selected required body must be present in at least one selected revision; signed expiry/deletion is still only a claim at this stage. Historical availability and body absence are never authentication results. Actual digest and signature verification and multi-artifact matching remain separate future gates. No new dependency.

### Synthetic payload consistency (library only)

The current draft payload schema is `records-v2` (outer evidence profile remains v1). The client expects only domain-bound derived `value_key` bytes; it does not accept parent epoch secrets, `records-v1` bindings or legacy `missing_epoch_key` coverage. The updated fixture uses synthetic keys only.

`payload::validate_synthetic` checks proposed plaintext binding equality, field sets, full derived-key reference/domain identity (site, kind, hash version, authority, generation and epoch), record conflicts, observation intervals and canonical truncated IP prefixes across synthetic chunks of one artifact. It rejects differing plaintext or immutable descriptors for the same chunk sequence, and rejects derived value keys without a referenced record in their own payload (cross-chunk recovery from a legitimately referenced key remains allowed). It distinguishes missing keys declared in candidate coverage from undeclared omissions and local recovery; it does not authenticate coverage or count matches. No real plaintext should enter this development code: JSON and key buffers are not yet qualified for secret-memory handling, version registry and crypto verification remain open. No new dependency.

### Independent interoperability fixtures

See the [fixture instructions](fixtures/README.md). A synthetic full envelope and RFC 9180 sequence-zero known answer were independently checked with OpenSSL; the Rust unit-test-only pipeline checks structural compatibility and the public API integration test rejects the published fixture signers. No test trust root can be used via the production-format JWS parser; future authenticated trust import must also reject the published fixture key IDs. Crypto selection and secret-memory qualification are not complete. Python is optional fixture tooling, not an application runtime dependency.

### Candidate signature verification (library only)

`signature_verification::CandidateTrust` requires an independently authenticated root JWK, expected RFC 7638 thumbprint, root-signed baseline status and minimum sequence. It performs strict Ed25519 signature checks, canonical point/weak-key rejection, exact certificate purpose/issuer/tenant/site/validity, known revocation and expected artifact identity, and SHA-256 body digest/length checks. In-memory status advancement rejects rollback, conflicting revisions and removed revocations. The result identifies the exact status snapshot used; claimed issuance time is not an independent timestamp. Fixture roots and signers are rejected in the public path. Only exact tenant/site certificate grants are implemented pending joint schema review. No production root provisioning, persistence, release trust updates, HPKE or customer-data use. Candidate dependencies are pinned `ed25519-dalek` 2.2.0 and `sha2` 0.10.9; full dependency review remains open.

Shared profile approval, source-export approval and production qualification are managed in the producer repository. No claim of production readiness.

Apache-2.0. Egressio trademarks and logos are not licensed by the code licence. No server implementation is included.

### EI-2 exact matching foundation (synthetic only)

`demo_reconciliation::run_demo` executes a bounded exact-match index and streaming CSV scan on an embedded fictional dataset. It preserves row identity, deduplicates values within a row, retains outcome flags and synthetic scope provenance, checks mapping at the header and stops on consumer error/cancellation. The fixture-only SHA-256 adapter is explicitly not Egressio PII fingerprinting. No caller-supplied evidence or CSV can reach this demo; the separate hybrid qualification workflow implements authenticated payload handling, the reviewed scalar normalizer and direct keyed BLAKE3 matching; real inputs and secret-memory qualification remain gated.

### EI-3 local reports (synthetic only)

`cargo run --locked -- demo-report pdf demo.pdf` (also csv/json) runs the embedded fixture and explicitly writes a new file. CSV contains row/field/scope references and outcome flags only; JSON and single-page PDF contain counts and limitations. No raw values, keys or matchable hashes. The PDF renderer is bounded and intentionally limited to fixed ASCII demo text and counts. Each export uses create-new, owner-only Unix permissions, file sync, same-directory hard-link publication without overwrite and explicit cleanup failure. On Unix the parent directory is synchronized after the link and temporary-name cleanup; a failed directory sync is a post-publication error (the destination may already exist), not a successful export. On other platforms the API explicitly returns file-only synchronization and the CLI warns that directory-entry crash durability is unconfirmed. Hard-link support and a trusted private destination are required. No claim of hardware-level power-loss guarantees, Windows ACL/directory durability qualification or commercial release readiness.

### EI-3 native desktop (development only)

See [desktop/README.md](desktop/README.md). Native egui uses the shared synthetic reconciliation and report code; real data/key import is disabled. The separate desktop build has its own dependency graph and qualification gates. Unsigned CI artifacts are development builds only.

## End-to-end candidate qualification (fictional data only)

```sh
cargo +1.85.0 run --manifest-path experiments/crypto/Cargo.toml --locked --features qualification-demo --bin evidence-qualification -- demo-report json /absolute/new/report.json
cargo +stable run --manifest-path desktop/Cargo.toml --locked --features qualification-demo -- --results
```

The explicit qualification feature runs a fictional records-v2 reconciliation through signature verification, HPKE opening, direct keyed BLAKE3 matching and the candidate CSV/JSON/PDF reporters. It uses ephemeral demo keys and does not establish production trust or replicate the producer validation tables. It does not import customer files. The existing default development demo remains available. The file workflow is a backend candidate, not an enabled production UI. Real imports remain disabled pending final approval of the cryptographic profile, trust provisioning, real-input frontend wiring, and platform/integrated qualification. The reviewed scalar adapter and candidate version registry are integrated. No server integration tests are performed by this demo.

### Trust checkpoint and coverage limitations

The candidate trust store uses a single cumulative signed checkpoint; deletion fails closed, and pending bytes are never trusted without full signature and monotonic status validation. No unbounded append-only status history. Restoring an older valid checkpoint as the same local user remains possible without an independently authenticated non-rollbackable floor; this is not a privileged-only threat. The stable lock file uses the OS advisory/exclusive lock through pinned fs2 0.4.3 (preserves the historical core MSRV); the OS releases it on crash and the file is deliberately not unlinked. A valid monotonic pending snapshot is completed on restart; incomplete unauthenticated writes are discarded, never trusted. Windows directory durability and hostile filesystem handling are not qualified. Reports distinguish partial/selected evidence and do not claim that absence of matches is absence of exposure.

### Candidate authentication boundary

The default core build has no structural matching module. The explicit `qualification-backend` feature exposes the internal structural bridge to the two separately built cryptographic experiments; it is not a production feature or an unforgeable capability across crates. The actual workflow consumes only opaque backend-owned `AuthenticatedCandidateIndex` values through `AuthenticatedCandidateSelection`. Their constructors are private to the shared verified-frame/decryption implementation. A compile-fail test checks that a structural index cannot enter that selection. No generic raw-decryption API. The historical classical backend and the hybrid backend compile the same opening implementation with fixed different profile constants; their authenticated types are not interchangeable.

The current producer contract permits missing-key recovery within a selected artifact only, using the original reference and full identity. Cross-artifact recovery is disabled until explicitly specified; another artifact may independently match the same cell but never fill the first artifact's signed gap. `locally_recovered_key_records` counts only intra-artifact recovery. Reports state that latest server revision has not been verified rather than asserting that the selected revision is stale. fs2 0.4.3 is a pinned cross-platform advisory lock dependency, pending maintenance/security assessment; it does not prevent same-user rollback.

Selection summaries identify exact verified frame bytes with SHA-256 in input order; they are not reusable decryption authorizations. The raw synthetic structural-validation helper in each crypto backend is now compiled for unit tests only. The public file qualification test exercises an actual age work factor 17 and a signed fictional frame, not producer integration. Explicit classical x25519-dalek 2.0.1 zeroize feature is pinned. CLI tests use only generated fictional reports.

### pii-v1 normalization qualification

The proposed exact tuple is `(pii-v1, pii-v1, blake3-keyed-128-v1)` for all four typed PII kinds. The `qualification-pii-v1` feature registers it only for the hybrid v2 candidate and provides the built-in `pii_v1::PiiV1Normalizer`; ordinary builds still reject the tuple. This is an explicit qualification bridge with a built-in normalizer, not a production authorization. The built-in table-free pii-v1 adapter emits the same canonical bytes for every producer-accepted whole typed cell; additional normalizable cells are permitted. No detector tables, private fixtures, epoch derivation or scanner code are included. The registry tuple is reviewed for qualification; production release is still gated. Only the table-free canonicalizer has been approved for integration under Apache-2.0.

The two `pii-v1` labels are independent version axes; keep the reviewed tuple stable, and version either axis independently if its semantics change. Cargo features are additive and may be unified across the dependency graph, so any build enabling `qualification-pii-v1` can expose the registry in other consumers (including desktop). It is not a per-binary security boundary; real imports remain disabled. Exact matching cannot infer equivalent phone representations, email local-part case or repaired whitespace. A valid but differently represented value may be missed even with complete selected evidence; report this semantic limitation separately from coverage gaps.

### Hybrid frontend qualification

The optional native `qualification-demo` build now runs the X-Wing v2 authenticated workflow, not the historical classical backend. `cargo +1.98.1 run --manifest-path experiments/xwing/Cargo.toml --locked --features qualification-demo --bin evidence-hybrid-qualification -- demo-report json /absolute/new-report.json` exercises the same workflow and report renderer. Only embedded fictional data and freshly generated fictional trust are used by both frontends. The classical experiment remains isolated for historical regression tests. The default desktop still has the non-cryptographic fictional demo. The file-based hybrid library is a qualification entry point, not exposed by the UI or CLI; real inputs and production roots remain gated. Reports identify the exact wire profile. The workflow, file loader and report implementation are shared between the separately compiled backends, not a fallback or runtime negotiation.

The hybrid qualification demo now uses the actual table-free pii-v1 adapter with fictional typed cells and independently written expected canonical bytes. The detector remains on the producer. No new dependency or standalone crate. `invalid_fields` counts unnormalizable fields, not invalid account/card/phone assignments. No real inputs or production trust enabled.

Any change to `src/pii_v1.rs` requires maintainer review, updating the pinned Evidence Inspector commit in the private producer parity harness, and a successful one-way producer/client parity run before releasing the client. Public CI alone is not proof of producer parity. Preserve historical normalization versions; do not silently change the canonicalization contract.
