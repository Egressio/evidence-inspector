# X-Wing qualification workspace (not production)

This isolated workspace is stacked on the classical candidate solely to qualify the proposed hybrid recipient and envelope. Production target: producer [PR #171](https://github.com/wardcube/secure-proxy/pull/171), draft X-Wing -10 / KEM 0x647a, KDF 0x0001, AEAD 0x0003, profile egressio-evidence-v2. No production trust or real-data imports; no classical fallback in this workspace. The earlier v1 workflow remains a historical synthetic demo, not a compatible production import.

- Exact public object and SHA-256 identity, 1216-byte public key, 32-byte serialized seed, age key-file candidate.
- Fixed 1120-byte encapsulation, 1136-byte overhead; chunk and challenge domains separated.
- Test-only HPKE opening; no raw decryption function exported.
- Candidate uses pinned hpke 0.15.2; its authors do not claim a formal audit of the current release. Crate minimum Rust 1.87; CI qualifies the producer's pinned 1.98.1 toolchain, not the entire dependency graph at 1.87.
- Independent vectors, draft -10/-11 compatibility, low-order input behavior, library/secret lifecycle, full v2 signature/framing/AAD/fixture migration and real UI integration remain mandatory before release. Same-library tests are not independent interoperability evidence. Ed25519 signatures remain classical.

```sh
cargo +1.98.1 test --manifest-path experiments/xwing/Cargo.toml --locked
```
