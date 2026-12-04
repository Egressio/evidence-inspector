# Native Evidence Inspector development build

The three-screen interface follows the approved Egressio layout (Midnight sidebar,
violet actions, light/dark palette, 12 px cards). French and English UI. The
official logo and font assets have not been exported from the private repository;
the text wordmark and bundled egui fonts are temporary, not a second brand system.

The keys page deliberately disables real key generation and challenge import.
Reconciliation runs the actual bounded synthetic matching module on a worker
thread, with progress and cancellation. Results are derived from that module,
not hand-entered numbers. Local CSV/JSON/PDF exports use the same report
functions as the CLI. Export currently uses an explicit path input, not a
native file picker; one file at a time, no overwrite. No external CSV or real
evidence import, no passphrase UI, no production trust material. All reports
remain synthetic and English at this increment. Do not use customer data.

Run after the desktop lockfile is committed:
`cargo run --manifest-path desktop/Cargo.toml --locked -- --reconcile`
Flags: --en, --dark, --results (runs the embedded demo).
Separate desktop workspace; stable Rust, current desktop MSRV is not yet fixed.
The core remains tested on Rust 1.85. CI builds Windows/macOS/Linux unsigned
development executables and attempts one Linux Xvfb capture. No production
packaging, signing, notarization, accessibility or native host qualification yet.
