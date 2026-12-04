# EI-0 qualification checkpoint — December 2026

This is a candidate review, not an audit or a crypto backend approval. No
production cryptography is linked into the inspector. The standard Rust
tests deliberately use public synthetic inputs only.

## Independent known answers

OpenSSL 3.5.5 was used with the documented OSSL_HPKE API, suite 0x20/1/3 and
sequence zero. It reproduced the RFC 9180 Appendix A.2.1 known answer byte
for byte. A complete synthetic frame was then sealed with the proposed
binding/AAD and info, and its certificate and manifest signed using Python
cryptography 46.0.4. The round trip and wrong AAD, info, recipient and tag
rejections were checked in that independent implementation. The fixture
oracle is test-only and does not qualify the Rust app or production
signing service. This does not resolve schema decisions still pending
producer review. The certificate scope in the fixture is a candidate exact
tenant/site scope object, not yet a frozen scope registry.

## Backend review

- [rust-hpke 0.15.2](https://docs.rs/crate/hpke/0.15.2): provides the
  requested suite, declares MSRV 1.87 and its README still describes the
  historical internal Cloudflare review, not a formal third-party audit
  of the current release. Not approved; older versions are not deemed safe
  merely because they build on Rust 1.85.
- [hpke-rs 0.8.1](https://docs.rs/crate/hpke-rs/0.8.1) with
  [libcrux backend](https://docs.rs/crate/hpke-rs-libcrux/0.8.1):
  candidate for a separate experiment. Current
  [libcrux](https://docs.rs/crate/libcrux/0.0.6) documents MSRV 1.89.
  Formal verification of some primitives is not an audit of every HPKE
  integration path; prior
  [nonce-reuse advisory](https://rustsec.org/advisories/RUSTSEC-2026-0071.html)
  and all-zero DH handling need explicit review and regression tests.
- OpenSSL 3.5+ exposes the standard HPKE C API. Independent fixture oracle
  only for now. A production Rust integration would require a reviewed
  safe wrapper, dependency/ABI packaging qualification on all three
  platforms, and assurance of the actual HPKE implementation, not a generic
  claim about OpenSSL or FIPS. Do not silently remove unsafe_code=forbid.
- [ed25519-dalek 2.2.0](https://docs.rs/crate/ed25519-dalek/2.2.0):
  strict signature verification is a candidate; inspect full transitive
  pinning and weak/noncanonical key behavior.
- [age 0.12.1](https://docs.rs/crate/age/0.12.1): scrypt API is a candidate;
  verify stanza count/type, work-factor enforcement before KDF, exact EOF,
  bounded plaintext and actual secret lifecycle.

No exact dependency graph for production has yet been approved. Do not
change MSRV or wire ciphersuite implicitly to make a candidate compile.
Propose a separate, pinned crypto experiment with RFC vectors and
independent fixtures, and measure platform support before a decision.

## Remaining joint gates

1. Confirm producer field IDs, closed coverage reason and certificate scope
   registries, exact supported versions and resource ceilings; confirm
   publication and retirement/revocation controls. Freeze public schema.
2. Select reviewed crypto and secret-handling implementation; test all-zero
   DH, canonical key encodings, wrong scope/purpose/root, retirement risk,
   known revocation and rollback. Ensure no test seed/root can establish
   production trust.
3. Implement authenticated verification/decryption and key onboarding with
   bounded, zeroized secret buffers. The existing synthetic payload reader
   materializes JSON strings and is explicitly not qualified for real data.
4. Approve licence/ownership of shared detector/hash code before publishing;
   run actual producer-vs-client known-answer and labelled CSV tests.
5. Native UI, local report safety, packaging/signing, and integration
   qualification remain separate. Do not activate production collection
   on the basis of fixture/structural parser tests.

The fixture uses the proposed production syntax to exercise interoperability
but has a **public test root** and unsupported detector versions. The production-format JWS decoder explicitly rejects the published fixture root and signer thumbprints (including the earlier serialization key); the full structural pipeline uses an internal unit-test-only decoder, with no release bypass. A public API regression test checks rejection of both fixture JWS objects. Future production trust import must independently enforce the same denylist against computed RFC 7638 thumbprints and use only authenticated release roots; this guard does not itself implement trust verification. The earlier
serialization-only JWS fixture retains its reserved test typ. Neither
fixture is real evidence or installable production trust material.
