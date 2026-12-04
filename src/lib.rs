//! Development-only CSV input and untrusted evidence framing. No evidence verification or matching.
pub mod csv_input;
pub mod evidence_frame;
pub mod canonical_json;
pub mod jws;
pub mod manifest;
pub mod revision_plan;
pub mod payload;

#[cfg(test)]
mod synthetic_envelope_tests;
