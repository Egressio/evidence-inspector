# Synthetic interoperability fixtures

`jws-serialization-v1.json` is a public deterministic **test-only** Ed25519 seed, public JWK, RFC 7638 key ID and compact JWS with canonical ASCII-only JSON. Generated and signature-checked with Python cryptography 46.0.4. It tests bytes and signature only; payload deliberately lacks real manifest fields and must be rejected by the eventual manifest verifier. Never pin this key in a production build. JSON fixtures and RFC vectors are not an executed Rust interoperability suite.

Future EI-0 fixtures: complete certified manifest and chunk HPKE round trip, independent producer/client implementations, AAD mutations, password key file, signed enrollment, historical revision union, signed gaps, root/status updates and all failure cases in the proposed profile.
