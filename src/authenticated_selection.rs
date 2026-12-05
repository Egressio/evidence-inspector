//! Candidate authentication of an explicit selection of historical frames.
//! No plaintext, matching, or production trust bootstrap. No callbacks
//! escape before all selected files, signatures and body digests pass.
use crate::{
    evidence_frame::{self, FrameVisitor, Reject, UntrustedChunk, UntrustedHeader},
    revision_plan::{self, LocalAvailability},
    signature_verification::{self, CandidateTrust, ExpectedArtifact, SignatureCheckedManifest},
};
use std::{fmt, io::Read};
use sha2::{Digest,Sha256};

/// Development selection budget in addition to each frame's individual cap.
/// Qualification may adjust it; never silently truncate a selection.
pub const MAX_SELECTION_BYTES: u64 = 2 * evidence_frame::MAX_FILE_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Frame(evidence_frame::Kind),
    Authentication(signature_verification::Error),
    Plan(revision_plan::Error),
    Limit,
    MissingHeader,
    WrongWireProfile,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Candidate evidence selection: {self:?}")
    }
}
impl std::error::Error for Error {}

struct CheckedFrame {
    manifest: SignatureCheckedManifest,
    sequences: Vec<u64>,
}

struct Visitor<'a, 'b> {
    trust: &'a CandidateTrust,
    expected: &'a ExpectedArtifact<'b>,
    manifest: Option<SignatureCheckedManifest>,
    sequences: Vec<u64>,
    error: Option<Error>,
}
impl FrameVisitor for Visitor<'_, '_> {
    fn header(&mut self, h: UntrustedHeader<'_>) -> Result<(), Reject> {
        match self.trust.verify_manifest(h.certificate_jws, h.manifest_jws, self.expected) {
            Ok(m) => { self.manifest = Some(m); Ok(()) }
            Err(e) => { self.error = Some(Error::Authentication(e)); Err(Reject) }
        }
    }

    fn chunk(&mut self, c: UntrustedChunk<'_>) -> Result<(), Reject> {
        let Some(m) = self.manifest.as_ref() else {
            self.error = Some(Error::MissingHeader);
            return Err(Reject);
        };
        match m.check_body(c.sequence, c.body) {
            Ok(()) => { self.sequences.push(c.sequence); Ok(()) }
            Err(e) => { self.error = Some(Error::Authentication(e)); Err(Reject) }
        }
    }
}

/// Enforce the remaining aggregate byte budget while reading, rather than
/// discovering an oversized selection after reading another complete file.
/// At the exact cap the frame parser may still perform its EOF probe.
struct BudgetReader<R> {
    input: R,
    remaining: u64,
    exceeded: bool,
    digest: Sha256,
}
impl<R: Read> Read for BudgetReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() { return Ok(0); }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.input.read(&mut probe)?;
            if n == 0 { return Ok(0); }
            self.exceeded = true;
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        let limit = out.len().min(self.remaining.min(usize::MAX as u64) as usize);
        let n = self.input.read(&mut out[..limit])?;
        if n > limit { return Err(std::io::ErrorKind::InvalidData.into()); }
        self.remaining -= n as u64;
        self.digest.update(&out[..n]);
        Ok(n)
    }
}

/// Metadata-only result of candidate authentication. A successful result
/// does not mean that any payload is decryptable or any person exposed.
/// The latest revision is the highest selected, not necessarily the
/// latest server revision. No assertion about online trust or signing time.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Summary {
    pub selected_revisions: Vec<u64>,
    pub present_chunks: usize,
    pub historical_chunks: usize,
    pub unavailable_chunks: usize,
    pub encoded_bytes: u64,
    /// SHA-256 of each exact verified frame in input order. Identification
    /// only; later private-key operations must reverify the selected bytes.
    pub frame_sha256: Vec<[u8;32]>,
    pub root_kid: [u8; 32],
    pub status_sequence: u64,
    pub status_issued_ms: u64,
}

/// All readers are explicitly selected for one expected artifact identity.
/// Every supplied copy is checked, including obsolete copies and duplicate
/// bodies. A missing required body is an error unless another authenticated
/// selected frame supplies it. Do not use this metadata summary to authorize
/// decryption of a reopened or modified file: check bytes again at use.
pub fn verify_selection<R: Read>(
    inputs: Vec<R>,
    trust: &CandidateTrust,
    expected: &ExpectedArtifact<'_>,
) -> Result<Summary, Error> {
    verify_for(inputs,trust,expected,crate::wire_profile::WireProfile::ClassicalDraft,MAX_SELECTION_BYTES)
}

/// Explicit hybrid selection; uses only the v2 framing and trust profile.
pub fn verify_hybrid_selection<R:Read>(inputs:Vec<R>,trust:&CandidateTrust,expected:&ExpectedArtifact<'_>)->Result<Summary,Error>{
    verify_for(inputs,trust,expected,crate::wire_profile::WireProfile::XWingV2,MAX_SELECTION_BYTES)
}
#[cfg(test)]
pub(crate) fn verify_with_test_budget<R:Read>(inputs:Vec<R>,trust:&CandidateTrust,expected:&ExpectedArtifact<'_>,budget:u64)->Result<Summary,Error>{
    verify_for(inputs,trust,expected,crate::wire_profile::WireProfile::ClassicalDraft,budget)
}
fn verify_for<R:Read>(inputs:Vec<R>,trust:&CandidateTrust,expected:&ExpectedArtifact<'_>,wire:crate::wire_profile::WireProfile,budget:u64)->Result<Summary,Error>{
    if trust.wire_profile()!=wire{return Err(Error::WrongWireProfile);}
    if inputs.is_empty() { return Err(Error::Plan(revision_plan::Error::Empty)); }
    if inputs.len() > revision_plan::MAX_REVISIONS { return Err(Error::Limit); }
    let mut frames = Vec::with_capacity(inputs.len());
    let mut remaining = budget;
    let mut frame_sha256=Vec::with_capacity(inputs.len());
    for input in inputs {
        let mut reader = BudgetReader { input, remaining, exceeded: false,digest:Sha256::new() };
        let mut visitor = Visitor { trust, expected, manifest: None, sequences: Vec::new(), error: None };
        let parsed = match wire{
            crate::wire_profile::WireProfile::ClassicalDraft=>evidence_frame::read_untrusted(&mut reader,&mut visitor),
            crate::wire_profile::WireProfile::XWingV2=>evidence_frame::read_hybrid_untrusted(&mut reader,&mut visitor),
        };
        if reader.exceeded { return Err(Error::Limit); }
        if let Some(error) = visitor.error { return Err(error); }
        parsed.map_err(|e| Error::Frame(e.kind))?;
        remaining = reader.remaining;
        frame_sha256.push(reader.digest.finalize().into());
        frames.push(CheckedFrame {
            manifest: visitor.manifest.ok_or(Error::MissingHeader)?,
            sequences: visitor.sequences,
        });
    }
    let candidates: Vec<_> = frames.iter().map(|f| revision_plan::Candidate {
        manifest: f.manifest.manifest(),
        supplied_sequences: &f.sequences,
    }).collect();
    let plan = revision_plan::plan_untrusted(&candidates).map_err(Error::Plan)?;
    let mut summary = Summary {
        selected_revisions: plan.selected_revisions,
        present_chunks: 0,
        historical_chunks: 0,
        unavailable_chunks: 0,
        encoded_bytes: budget - remaining,
        frame_sha256,
        root_kid: *trust.root_kid(),
        status_sequence: trust.status_sequence(),
        status_issued_ms: trust.status_issued_ms(),
    };
    for chunk in plan.chunks {
        match chunk.local {
            LocalAvailability::Present => summary.present_chunks += 1,
            LocalAvailability::PresentHistorical => summary.historical_chunks += 1,
            LocalAvailability::ClaimedUnavailable => summary.unavailable_chunks += 1,
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aggregate_reader_probes_exact_eof_and_rejects_one_more_byte() {
        let mut exact = BudgetReader { input: &b"abc"[..], remaining: 3, exceeded: false,digest:Sha256::new() };
        let mut output = Vec::new();
        exact.read_to_end(&mut output).unwrap();
        assert_eq!(output, b"abc");
        assert!(!exact.exceeded);
        let mut large = BudgetReader { input: &b"abcd"[..], remaining: 3, exceeded: false,digest:Sha256::new() };
        output.clear();
        assert!(large.read_to_end(&mut output).is_err());
        assert_eq!(output, b"abc");
        assert!(large.exceeded);
    }
}
