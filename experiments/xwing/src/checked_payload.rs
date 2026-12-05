//! Explicit hybrid v2 candidate backend.
use crate::{Recipient as BackendRecipient, Error as BackendError};
const WIRE_PROFILE:egressio_evidence::wire_profile::WireProfile=egressio_evidence::wire_profile::WireProfile::XWingV2;
#[path="../../shared/checked_payload.rs"]
mod implementation;
pub use implementation::*;

/// The structural bridge cannot manufacture an authenticated index.
/// ```compile_fail
/// use egressio_xwing_qualification::checked_payload::AuthenticatedCandidateSelection;
/// use egressio_evidence::candidate_matching::StructuralIndex;
/// fn bypass(raw:StructuralIndex){let _=AuthenticatedCandidateSelection::new(vec![raw]);}
/// ```
pub struct AuthenticatedBoundary;
