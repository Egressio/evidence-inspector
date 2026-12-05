//! Shared candidate workflow compiled separately for each fixed backend.
//! Every selected artifact is independently authenticated before matching.
//! Only opaque authenticated indexes are admitted; no profile fallback.
//! Coverage-only results never establish absence of exposure.
use crate::{checked_payload::{self,ArtifactMetadata,AuthenticatedCandidateSelection},WorkflowRecipient as Recipient,WORKFLOW_WIRE_PROFILE};
use egressio_evidence::{
    candidate_matching::{self,CandidateReport,Normalizer},
    csv_input::Delimiter,
    demo_reconciliation::Mapping,
    payload::SyntheticSummary,
    signature_verification::{CandidateTrust,ExpectedArtifact},
};
use std::io::BufRead;

const MAX_ARTIFACTS:usize=16;
const MAX_INPUT_BYTES:usize=64*1024*1024;
const MAX_FILES:usize=128;

pub struct ArtifactInput<'a>{
    pub frames:&'a [&'a [u8]],
    pub trust:&'a CandidateTrust,
    pub expected:ExpectedArtifact<'a>,
    pub recipient:&'a Recipient,
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error{
    Selection,Limit,Cancelled,TrustSnapshot,
    Evidence{artifact:usize,error:checked_payload::Error},
    Match(candidate_matching::Error),
}

pub struct ArtifactResult {
    metadata:ArtifactMetadata,
    local:SyntheticSummary,
}
impl ArtifactResult {
    pub fn metadata(&self)->&ArtifactMetadata{&self.metadata}
    pub fn local(&self)->&SyntheticSummary{&self.local}
}
/// A complete candidate run or an authenticated coverage-only result.
/// In the latter case the CSV was deliberately not scanned. Never
/// represent it as zero matches or a successful exposure clearance.
pub struct RunResult {
    artifacts:Vec<ArtifactResult>,
    report:Option<CandidateReport>,
}
impl RunResult {
    pub fn artifacts(&self)->&[ArtifactResult]{&self.artifacts}
    pub fn report(&self)->Option<&CandidateReport>{self.report.as_ref()}
    /// Conservative: any signed gap, locally missing body/key, open revision,
    /// or unmappable field means coverage cannot be described as complete.
    pub fn partial_coverage(&self)->bool{
        self.artifacts.iter().any(|a|a.local.records_declared_missing_key>0
            || a.metadata.chunks.iter().any(|c|c.local==egressio_evidence::revision_plan::LocalAvailability::ClaimedUnavailable)
            || a.metadata.revisions.last().is_none_or(|r|r.state!=egressio_evidence::manifest::State::Final || r.coverage.iter().any(|c|c.state()!="complete")))
            || self.report.as_ref().is_some_and(|r|r.no_key_fields()>0||r.invalid_fields()>0)
    }
}

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Progress {Verifying{completed:usize,total:usize},Scanning{rows:u64}}

pub fn reconcile<R:BufRead>(
    artifacts:&[ArtifactInput<'_>],csv:R,delimiter:Delimiter,mapping:&[Mapping],
    adapter:&impl Normalizer,mut cancelled:impl FnMut()->bool,mut progress:impl FnMut(Progress),
)->Result<RunResult,Error>{
    if artifacts.is_empty() || artifacts.len()>MAX_ARTIFACTS{return Err(Error::Selection);}
    let tenant=artifacts[0].expected.tenant;
    let mut identifiers=std::collections::BTreeSet::new();
    let mut roots=std::collections::BTreeMap::new();
    let mut bytes=0usize;
    let mut files=0usize;
    for a in artifacts{
        if a.trust.wire_profile()!=WORKFLOW_WIRE_PROFILE || a.expected.tenant!=tenant || !identifiers.insert(a.expected.artifact){return Err(Error::Selection);}
        let digest=a.trust.status_fingerprint();
        if let Some(old)=roots.insert(*a.trust.root_kid(),digest){if old!=digest{return Err(Error::TrustSnapshot);}}
        files=files.checked_add(a.frames.len()).ok_or(Error::Limit)?;
        for b in a.frames{bytes=bytes.checked_add(b.len()).ok_or(Error::Limit)?;}
        if files>MAX_FILES||bytes>MAX_INPUT_BYTES{return Err(Error::Limit);}
    }
    let mut indices=Vec::new();
    let mut reports=Vec::new();
    let mut total_records=0usize;
    for (i,a) in artifacts.iter().enumerate(){
        if cancelled(){return Err(Error::Cancelled);}
        progress(Progress::Verifying{completed:i,total:artifacts.len()});
        let checked=checked_payload::prepare_candidate_artifact(a.frames,a.trust,&a.expected,a.recipient,&mut cancelled)
            .map_err(|error|if error==checked_payload::Error::Cancelled{Error::Cancelled}
                else{Error::Evidence{artifact:i+1,error}})?;
        let c=checked.local_coverage();
        total_records=total_records.checked_add(c.unique_records).ok_or(Error::Limit)?;
        if total_records>100_000{return Err(Error::Limit);}
        let local=SyntheticSummary{unique_records:c.unique_records,records_with_keys:c.records_with_keys,
            records_declared_missing_key:c.records_declared_missing_key,locally_recovered_key_records:c.locally_recovered_key_records};
        let (index,metadata)=checked.into_parts();
        reports.push(ArtifactResult{metadata,local});
        indices.push(index);
    }
    progress(Progress::Verifying{completed:artifacts.len(),total:artifacts.len()});
    if cancelled(){return Err(Error::Cancelled);}
    let selection=AuthenticatedCandidateSelection::new(indices).map_err(Error::Match)?;
    for (r,a) in reports.iter_mut().zip(selection.artifacts()){
        let c=a.coverage();
        r.local=SyntheticSummary{unique_records:c.unique_records,records_with_keys:c.records_with_keys,
            records_declared_missing_key:c.records_declared_missing_key,locally_recovered_key_records:c.locally_recovered_key_records};
    }
    let result=selection.reconcile(csv,delimiter,mapping,adapter,&mut cancelled,|rows|progress(Progress::Scanning{rows}));
    // Selection owns the wiping key buffers; no secret index escapes.
    drop(selection);
    if cancelled(){return Err(Error::Cancelled);}
    let report=match result{
        Ok(report)=>Some(report),
        Err(candidate_matching::Error::NoMatchableEvidence)=>None,
        Err(candidate_matching::Error::Cancelled)=>return Err(Error::Cancelled),
        Err(error)=>return Err(Error::Match(error)),
    };
    Ok(RunResult{artifacts:reports,report})
}
