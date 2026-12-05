//! Development-only CSV input, evidence framing and candidate signature verification.
//! No production trust store, decryption or matching.
pub mod csv_input;
pub mod evidence_frame;
pub mod canonical_json;
pub mod jws;
pub mod manifest;
pub mod revision_plan;
pub mod payload;

pub mod signature_verification;

pub mod demo_reconciliation;

pub mod demo_reports;

#[cfg(test)]
mod synthetic_envelope_tests;

pub mod authenticated_selection;

pub mod local_trust;

#[cfg(any(test, feature = "qualification-backend"))]
pub mod candidate_matching;

pub mod local_files;

pub mod wire_profile;

#[cfg(any(test, feature = "qualification-pii-v1"))]
pub mod pii_v1;
