# Egressio Evidence Inspector

Open-source, offline forensic tool for verifying encrypted incident evidence produced by Egressio and identifying exposed personal data without uploading customer records.

**Development only — use synthetic data.** The initial increment validates local CSV structure. No evidence verification, decryption, key generation, reconciliation or exposure assessment. Memory sanitisation and platform security are not qualified.

## Run

Rust 1.85 or newer. No runtime network or external dependencies in this increment.

```sh
cargo test --locked
cargo run --locked -- inspect-csv examples/customers.csv semicolon
```

Supports UTF-8/BOM, comma or semicolon, LF/CRLF, quoted fields and multiline records. Preserves field content; rejects invalid UTF-8, malformed quotes, duplicate headers, inconsistent shape and provisional size limits. Prints counts or safe error locations only. No output files.

## Implementation sequence

Agree a versioned shared evidence/crypto/challenge/trust profile before implementing cryptography; share detector and hash compatibility code only after licence review. Then implement offline verification, bounded exact reconciliation, reports, CLI and native egui interface. Qualify signed Windows/macOS/Linux releases and offline behaviour. No claim of production readiness.

Apache-2.0. Egressio trademarks and logos are not licensed by the code licence. No server implementation is included.
