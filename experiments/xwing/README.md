# X-Wing qualification workspace (not production)

This isolated workspace is stacked on the classical candidate solely to qualify the proposed hybrid recipient and envelope. Production target: producer [PR #171](https://github.com/wardcube/secure-proxy/pull/171), draft X-Wing -10 / KEM 0x647a, KDF 0x0001, AEAD 0x0003, profile egressio-evidence-v2. No production trust or real-data imports; no classical fallback in this workspace. The earlier v1 workflow remains a historical synthetic demo, not a compatible production import.

- Exact public object and SHA-256 identity, 1216-byte public key, 32-byte serialized seed, age key-file candidate.
- Fixed 1120-byte encapsulation, 1136-byte overhead; chunk and challenge domains separated.
- Private HPKE opening behind v2 signed-manifest/digest verification and the signed enrollment challenge. No raw decryption API, no cross-profile fallback.
- Candidate uses pinned hpke 0.15.2; its authors do not claim a formal audit of the current release. Crate minimum Rust 1.87; CI qualifies the producer's pinned 1.98.1 toolchain, not the entire dependency graph at 1.87.
- Independent vectors, draft -10/-11 compatibility, low-order input behavior, library/secret lifecycle, independent full-envelope fixtures and real UI integration remain mandatory before release. Same-library tests are not independent interoperability evidence. Ed25519 signatures remain classical.

```sh
cargo +1.98.1 test --manifest-path experiments/xwing/Cargo.toml --locked
```

Candidate dependency adjustment: age 0.12.1 pulls ml-kem 0.2.x (which selects an incompatible pre-release KEM API in the new HPKE dependency graph). The experiment uses the maintained 0.11.5 line with only scrypt key-file handling, not age public-key recipients. The on-disk age v1 format and proposed work factors are unchanged. This is a separate dependency candidate, not an approval or a downgrade/fallback policy; reassess advisories, compatibility and the maintained current age release before production.

Initial Linux qualification on Rust 1.98.1 with the regenerated lock passed: [run 47504421481](https://github.com/Egressio/evidence-inspector/actions/runs/47504421481). The Windows/macOS matrix is separate; no independent-vector or production approval claim.

The stacked authenticated-wire increment exercises fresh fictional signed v2 evidence and enrollment, checks the signed body digest and AEAD tag independently, and rejects v1 framing, trust snapshots and cross-profile selection. The historical v1 demo remains isolated. The application still does not import real evidence.

Review correction: the strict `XWingRejectNonContrib` variant is required for decapsulation; low-order X25519 input must fail at HPKE setup even with an otherwise valid ML-KEM ciphertext. The underlying x-wing 0.1.1 crate documents draft -06, while hpke 0.15.2 documents -10. This is not evidence of -10/-11 equivalence; the independent vector gate must establish compatibility. age and serde/allocator internals may retain copies; only explicitly owned buffers are wiped on a best-effort basis.

Independent known-answer inputs (public synthetic bytes): all three X-Wing draft appendix C cases from [authors' vector file](https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem/blob/984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd/spec/test-vectors.json), and exact suite base-mode HPKE-PQ case from [IETF HPKE WG vectors](https://github.com/hpkewg/hpke-pq/blob/6433c8fce0b8b749dfc86c1095081a88698ccfab/test-vectors.json). The fixture tests compare key derivation/public serialization, raw KEM decapsulation shared secret, and the complete published HPKE encryption sequence. No generated expected output from this backend. The X-Wing appendix vectors match the published -10 first case and are carried by the authors' source; this does not assert every normative difference between draft revisions is qualified. Independent application-level envelope and both Egressio info domains remain joint qualification gates.

The feature `qualification-demo` adds a fictional CLI, shared candidate reconciliation and report rendering; the file workflow is also available as a candidate library entry point. The tests exercise a signed v2 frame and encrypted seed file with scrypt work factor 17. No external-input frontend is enabled. Classical tests remain in their separate workspace and the desktop qualification depends only on the hybrid backend.

The X-Wing and desktop lockfiles are committed. The hybrid feature-enabled native build uses the same pinned Rust 1.98.1 toolchain as the hybrid qualification suite; the default native build remains on stable. CI checks the lockfiles without resolving new dependencies.
