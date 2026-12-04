//! Candidate-only signed frame -> HPKE -> synthetic payload validation.
//! Not linked by the application; the existing JSON payload validator is
//! not qualified for real secrets. No plaintext or key material is returned.
use crate::recipient::{self, Recipient};
use egressio_evidence::{
    evidence_frame::{self, FrameVisitor, Reject, UntrustedChunk, UntrustedHeader},
    payload::{self, SyntheticSummary},
    revision_plan,
    signature_verification::{self, CandidateTrust, ExpectedArtifact, SignatureCheckedManifest},
};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_OCCURRENCES: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Empty,
    Limit,
    Frame(evidence_frame::Kind),
    Recipient,
    Authentication(signature_verification::Error),
    Plan(revision_plan::Error),
    ConflictingBody,
    NoPresent,
    Crypto(recipient::Error),
    Payload(payload::Error),
    Matching(egressio_evidence::candidate_matching::Error),
}

struct CheckedFrame {
    manifest: SignatureCheckedManifest,
    bodies: Vec<(u64, Vec<u8>)>,
}
struct Visitor<'a, 'b> {
    trust: &'a CandidateTrust,
    expected: &'a ExpectedArtifact<'b>,
    manifest: Option<SignatureCheckedManifest>,
    bodies: Vec<(u64, Vec<u8>)>,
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
        let Some(m) = self.manifest.as_ref() else { return Err(Reject); };
        if let Err(e) = m.check_body(c.sequence, c.body) {
            self.error = Some(Error::Authentication(e));
            return Err(Reject);
        }
        self.bodies.push((c.sequence, c.body.to_vec()));
        Ok(())
    }
}

/// Candidate synthetic in-memory selection, deliberately more restrictive
/// than the wire cap. Every frame and exact EOF, signature and digest is
/// checked using ONE independent trust snapshot before any private-key
/// operation. Real imports remain disabled; no untrusted raw decrypt API.
pub fn validate_candidate(
    inputs: &[&[u8]],
    trust: &CandidateTrust,
    expected: &ExpectedArtifact<'_>,
    recipient: &Recipient,
) -> Result<SyntheticSummary, Error> {
    with_payloads(inputs,trust,expected,recipient,|p|payload::validate_synthetic(p).map_err(Error::Payload))
}

/// Construct the candidate keyed index only after every selected frame,
/// signature, digest, recipient and HPKE tag has passed. No raw plaintext
/// or key material is returned. Still requires an approved profile adapter.
pub fn prepare_candidate_index(
    inputs:&[&[u8]], trust:&CandidateTrust, expected:&ExpectedArtifact<'_>, recipient:&Recipient,
) -> Result<egressio_evidence::candidate_matching::CandidateIndex,Error>{
    with_payloads(inputs,trust,expected,recipient,|p|
        egressio_evidence::candidate_matching::prepare_structural_candidate(p).map_err(Error::Matching))
}

fn with_payloads<T>(
    inputs:&[&[u8]], trust:&CandidateTrust, expected:&ExpectedArtifact<'_>, recipient:&Recipient,
    consume:impl FnOnce(&[payload::Candidate<'_>])->Result<T,Error>,
)->Result<T,Error>{
    if inputs.is_empty() { return Err(Error::Empty); }
    if inputs.len() > revision_plan::MAX_REVISIONS { return Err(Error::Limit); }
    let bytes = inputs.iter().try_fold(0usize, |n, b| n.checked_add(b.len()))
        .ok_or(Error::Limit)?;
    if bytes > MAX_BYTES { return Err(Error::Limit); }
    let kid = recipient.kid();
    if expected.tenant != recipient.tenant() || expected.recipient_kid != &kid {
        return Err(Error::Recipient);
    }
    let mut frames = Vec::with_capacity(inputs.len());
    let mut occurrences = 0usize;
    for &input in inputs {
        let mut v = Visitor { trust, expected, manifest: None, bodies: Vec::new(), error: None };
        let parsed = evidence_frame::read_untrusted(input, &mut v);
        if let Some(e) = v.error { return Err(e); }
        parsed.map_err(|e| Error::Frame(e.kind))?;
        occurrences = occurrences.checked_add(v.bodies.len()).ok_or(Error::Limit)?;
        if occurrences > MAX_OCCURRENCES { return Err(Error::Limit); }
        frames.push(CheckedFrame { manifest: v.manifest.ok_or(Error::NoPresent)?, bodies: v.bodies });
    }
    let sequences: Vec<Vec<u64>> = frames.iter().map(|f| f.bodies.iter().map(|b| b.0).collect()).collect();
    let candidates: Vec<_> = frames.iter().zip(&sequences).map(|(f, seq)| revision_plan::Candidate {
        manifest: f.manifest.manifest(),
        supplied_sequences: seq,
    }).collect();
    revision_plan::plan_untrusted(&candidates).map_err(Error::Plan)?;

    let mut unique = BTreeMap::<u64, (&SignatureCheckedManifest, &[u8])>::new();
    for frame in &frames {
        for (seq, body) in &frame.bodies {
            if let Some((_, old)) = unique.get(seq) {
                if *old != body.as_slice() { return Err(Error::ConflictingBody); }
            } else {
                unique.insert(*seq, (&frame.manifest, body.as_slice()));
            }
        }
    }
    if unique.is_empty() { return Err(Error::NoPresent); }
    let mut opened = BTreeMap::<u64, Zeroizing<Vec<u8>>>::new();
    for (&seq, &(m, body)) in &unique {
        let descriptor = m.manifest().descriptors().iter().find(|d| d.binding().sequence() == seq)
            .ok_or(Error::Authentication(signature_verification::Error::UnexpectedChunk))?;
        let plain = recipient.open_chunk(body, descriptor.binding().aad()).map_err(Error::Crypto)?;
        opened.insert(seq, plain);
    }
    // Preserve each selected revision's gap declaration even though the
    // immutable ciphertext has been opened only once.
    let mut payloads = Vec::with_capacity(occurrences);
    for frame in &frames {
        for (seq, _) in &frame.bodies {
            let plain = opened.get(seq).ok_or(Error::NoPresent)?;
            payloads.push(payload::Candidate { manifest: frame.manifest.manifest(), sequence: *seq, plaintext: plain.as_slice() });
        }
    }
    consume(&payloads)
}
