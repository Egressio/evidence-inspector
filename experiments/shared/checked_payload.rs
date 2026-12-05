// Shared candidate authenticated opening, compiled separately for each backend.
use super::{BackendRecipient as Recipient, BackendError, WIRE_PROFILE};
use egressio_evidence::{
    evidence_frame::{self, FrameVisitor, Reject, UntrustedChunk, UntrustedHeader},
    payload::{self, SyntheticSummary},
    revision_plan,
    manifest::{ArtifactIdentity,Availability,Coverage,State},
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
    Cancelled,
    WrongWireProfile,
    Crypto(BackendError),
    Payload(payload::Error),
    Matching(egressio_evidence::candidate_matching::Error),
}

/// Metadata from the authenticated selected revisions; not an online
/// trust claim. Preserve signed original coverage even when local keys
/// or historical bodies have been recovered.
pub struct RevisionCoverage {
    pub revision:u64,
    pub issued_ms:u64,
    pub state:State,
    pub observation_bounds:(u64,Option<u64>),
    pub coverage:Vec<Coverage>,
    pub signer_kids:Vec<[u8;32]>,
}
pub struct ChunkCoverage {
    pub sequence:u64,
    pub interval:(u64,u64),
    pub availability:Availability,
    pub local:revision_plan::LocalAvailability,
    pub published_ms:u64,
}
pub struct ArtifactMetadata {
    pub identity:ArtifactIdentity,
    pub revisions:Vec<RevisionCoverage>,
    pub chunks:Vec<ChunkCoverage>,
    pub root_kid:[u8;32],
    pub status_sequence:u64,
    pub status_issued_ms:u64,
}
pub struct CandidateArtifact {
    index:AuthenticatedCandidateIndex,
    metadata:ArtifactMetadata,
}
impl CandidateArtifact {
    pub fn metadata(&self)->&ArtifactMetadata{&self.metadata}
    pub fn local_coverage(&self)->&SyntheticSummary{self.index.coverage()}
    pub fn into_parts(self)->(AuthenticatedCandidateIndex,ArtifactMetadata){(self.index,self.metadata)}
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
#[cfg(test)]
pub(crate) fn validate_candidate(
    inputs: &[&[u8]],
    trust: &CandidateTrust,
    expected: &ExpectedArtifact<'_>,
    recipient: &Recipient,
) -> Result<SyntheticSummary, Error> {
    with_payloads(inputs,trust,expected,recipient,||false,|p,_|{
        if p.is_empty(){return Err(Error::NoPresent);}
        payload::validate_synthetic(p).map_err(Error::Payload)
    })
}

/// Opaque proof of this candidate backend's complete signed-frame and
/// AEAD checks. The structural core cannot construct this type.
pub struct AuthenticatedCandidateIndex {
    index:egressio_evidence::candidate_matching::StructuralIndex,
    root_kid:[u8;32],
    status_fingerprint:[u8;32],
}
impl AuthenticatedCandidateIndex{
    pub fn identity(&self)->&ArtifactIdentity{self.index.identity()}
    pub fn coverage(&self)->&SyntheticSummary{self.index.coverage()}
    fn new(index:egressio_evidence::candidate_matching::StructuralIndex,trust:&CandidateTrust)->Self{
        Self{index,root_kid:*trust.root_kid(),status_fingerprint:trust.status_fingerprint()}
    }
}

/// Only this backend's authenticated indexes can enter this selection.
/// No public wrapping constructor or conversion from a structural index.
/// The default application does not expose the structural bridge at all.
pub struct AuthenticatedCandidateSelection(egressio_evidence::candidate_matching::StructuralSelection);
impl AuthenticatedCandidateSelection {
    pub fn new(indices:Vec<AuthenticatedCandidateIndex>)->Result<Self,egressio_evidence::candidate_matching::Error>{
        use egressio_evidence::candidate_matching::{Error,StructuralSelection};
        let mut roots=BTreeMap::new();
        for i in &indices{
            if let Some(old)=roots.insert(i.root_kid,i.status_fingerprint){
                if old!=i.status_fingerprint{return Err(Error::Selection);}
            }
        }
        StructuralSelection::new(indices.into_iter().map(|i|i.index).collect()).map(Self)
    }
    pub fn artifacts(&self)->&[egressio_evidence::candidate_matching::ArtifactSummary]{self.0.artifacts()}
    pub fn reconcile<R:std::io::BufRead>(&self,input:R,delimiter:egressio_evidence::csv_input::Delimiter,
        mapping:&[egressio_evidence::demo_reconciliation::Mapping],
        adapter:&impl egressio_evidence::candidate_matching::Normalizer,
        cancelled:impl FnMut()->bool,progress:impl FnMut(u64))
        ->Result<egressio_evidence::candidate_matching::CandidateReport,egressio_evidence::candidate_matching::Error>{
        self.0.reconcile(input,delimiter,mapping,adapter,cancelled,progress)
    }
}

/// Construct the candidate keyed index only after every selected frame,
/// signature, digest, recipient and HPKE tag has passed. No raw plaintext
/// or key material is returned. Still requires an approved profile adapter.
pub fn prepare_candidate_index(
    inputs:&[&[u8]], trust:&CandidateTrust, expected:&ExpectedArtifact<'_>, recipient:&Recipient,
) -> Result<AuthenticatedCandidateIndex,Error>{
    with_payloads(inputs,trust,expected,recipient,||false,|p,_|{
        if p.is_empty(){return Err(Error::NoPresent);}
        egressio_evidence::candidate_matching::prepare_structural_candidate(p).map(|index|AuthenticatedCandidateIndex::new(index,trust)).map_err(Error::Matching)
    })
}

/// Prepare the matching index and independently verified metadata together.
/// A signed all-unavailable selection returns explicit metadata, not success
/// with zero matches. Used only in the candidate local workflow.
pub fn prepare_candidate_artifact(
    inputs:&[&[u8]], trust:&CandidateTrust, expected:&ExpectedArtifact<'_>, recipient:&Recipient,
    cancelled:impl FnMut()->bool,
)->Result<CandidateArtifact,Error>{
    with_payloads(inputs,trust,expected,recipient,cancelled,|p,metadata|{
        let index=if p.is_empty(){
            egressio_evidence::candidate_matching::prepare_empty_structural_candidate(&metadata.identity)
        }else{
            egressio_evidence::candidate_matching::prepare_structural_candidate(p).map_err(Error::Matching)?
        };
        Ok(CandidateArtifact{index:AuthenticatedCandidateIndex::new(index,trust),metadata})
    })
}

fn with_payloads<T>(
    inputs:&[&[u8]], trust:&CandidateTrust, expected:&ExpectedArtifact<'_>, recipient:&Recipient,
    mut cancelled:impl FnMut()->bool,
    consume:impl FnOnce(&[payload::Candidate<'_>],ArtifactMetadata)->Result<T,Error>,
)->Result<T,Error>{
    if trust.wire_profile()!=WIRE_PROFILE{return Err(Error::WrongWireProfile);}
    if cancelled(){return Err(Error::Cancelled);}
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
        if cancelled(){return Err(Error::Cancelled);}
        let mut v = Visitor { trust, expected, manifest: None, bodies: Vec::new(), error: None };
        let parsed = match WIRE_PROFILE {
            egressio_evidence::wire_profile::WireProfile::ClassicalDraft=>evidence_frame::read_untrusted(input,&mut v),
            egressio_evidence::wire_profile::WireProfile::XWingV2=>evidence_frame::read_hybrid_untrusted(input,&mut v),
        };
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
    let plan=revision_plan::plan_untrusted(&candidates).map_err(Error::Plan)?;
    let mut revisions=BTreeMap::<u64,RevisionCoverage>::new();
    for frame in &frames {
        let m=frame.manifest.manifest();
        let r=revisions.entry(m.revision()).or_insert_with(||RevisionCoverage{
            revision:m.revision(),issued_ms:m.issued_ms(),state:m.state(),observation_bounds:m.observation_bounds(),
            coverage:m.coverage_entries().to_vec(),signer_kids:Vec::new(),
        });
        if !r.signer_kids.contains(frame.manifest.signer_kid()){r.signer_kids.push(*frame.manifest.signer_kid());}
    }
    let metadata=ArtifactMetadata{identity:plan.latest.identity().clone(),revisions:revisions.into_values().collect(),
        chunks:plan.chunks.iter().map(|c|ChunkCoverage{sequence:c.descriptor.binding().sequence(),
            interval:c.descriptor.binding().interval(),availability:c.descriptor.availability(),local:c.local,
            published_ms:c.descriptor.published_ms()}).collect(),
        root_kid:*trust.root_kid(),status_sequence:trust.status_sequence(),status_issued_ms:trust.status_issued_ms()};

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
    if unique.is_empty() { return consume(&[],metadata); }
    let mut opened = BTreeMap::<u64, Zeroizing<Vec<u8>>>::new();
    for (&seq, &(m, body)) in &unique {
        if cancelled(){return Err(Error::Cancelled);}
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
    if cancelled(){return Err(Error::Cancelled);}
    consume(&payloads,metadata)
}
