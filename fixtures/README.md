# Synthetic interoperability fixtures

`jws-serialization-v1.json` is a public deterministic **test-only** Ed25519 seed, public JWK, RFC 7638 key ID and compact JWS with canonical ASCII-only JSON. Generated and signature-checked with Python cryptography 46.0.4. It tests bytes and signature only; the protected `typ=egressio-test-jws-serialization-v1` and payload `profile=egressio-test-serialization-v1` are explicitly reserved for testing, and the payload deliberately lacks real manifest fields. The production verifier must reject this fixture even if a signature is cryptographically valid and a test harness provides its public key. Never pin this key in a production build or permit a production trust update to install test trust material. JSON fixtures and RFC vectors are not an executed Rust interoperability suite.

Future EI-0 fixtures: complete certified manifest and chunk HPKE round trip, independent producer/client implementations, AAD mutations, password key file, signed enrollment, historical revision union, signed gaps, root/status updates and all failure cases in the proposed profile.

## Independent HPKE/JWS envelope

The synthetic full-format fixture uses public deterministic keys and an unsupported test detector version. Its OpenSSL HPKE ciphertext and Ed25519 signatures can be independently checked with `python fixtures/verify_independent.py` on a development machine with OpenSSL 3.5+ and Python cryptography. No production trust root or private customer material. The Rust integration test exercises structural parsing only. See the [qualification checkpoint](../docs/ei0-qualification-checkpoint.md).
