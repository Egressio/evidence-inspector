//! Shared bounded file admission; backend is selected at compile time.
//! Only explicitly selected regular files are opened. Passphrases must be
//! supplied through an appropriate local secret input, never argv/env/logs.
//! Wrong wire profile is rejected before scrypt; no fallback.
use crate::{WorkflowRecipient as Recipient,WorkflowRecipientError as RecipientError,WORKFLOW_WIRE_PROFILE,workflow::{self,ArtifactInput,RunResult,Progress}};
use age::secrecy::SecretString;
use egressio_evidence::{
    local_files::{self,WipingReader},
    candidate_matching::Normalizer,csv_input::Delimiter,demo_reconciliation::Mapping,
    signature_verification::{CandidateTrust,ExpectedArtifact},
};
use std::path::{Path,PathBuf};

const MAX_ARTIFACTS:usize=16;
const MAX_FILES:usize=128;
const MAX_EVIDENCE:usize=64*1024*1024;
const MAX_CSV:u64=1024*1024*1024;
const MAX_KEY:usize=16*1024;

pub struct FileArtifact<'a>{
    pub frames:&'a [PathBuf],
    pub key_file:&'a Path,
    pub passphrase:SecretString,
    pub trust:&'a CandidateTrust,
    pub expected:ExpectedArtifact<'a>,
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error{
    Selection,Limit,Cancelled,TrustSnapshot,
    File{artifact:usize,error:local_files::Error},
    Key{artifact:usize,error:RecipientError},
    Csv(local_files::Error),
    Run(workflow::Error),
}

struct Loaded<'a>{
    frames:Vec<Vec<u8>>,
    recipient:Recipient,
    trust:&'a CandidateTrust,
    expected:ExpectedArtifact<'a>,
}

/// Only explicitly selected regular files are opened. Aggregate ciphertext
/// and CSV physical bytes are bounded. The CSV is streamed, not loaded.
/// No recipient or match key remains in the returned report.
pub fn reconcile_files(
    artifacts:Vec<FileArtifact<'_>>,csv:&Path,delimiter:Delimiter,mapping:&[Mapping],
    adapter:&impl Normalizer,mut cancelled:impl FnMut()->bool,mut progress:impl FnMut(Progress),
)->Result<RunResult,Error>{
    if artifacts.is_empty()||artifacts.len()>MAX_ARTIFACTS{return Err(Error::Selection);}
    let tenant=artifacts[0].expected.tenant;
    let mut ids=std::collections::BTreeSet::new();
    let mut roots=std::collections::BTreeMap::new();
    let mut files=0usize;
    for a in &artifacts{
        if a.trust.wire_profile()!=WORKFLOW_WIRE_PROFILE||a.expected.tenant!=tenant||a.frames.is_empty()||!ids.insert(a.expected.artifact){return Err(Error::Selection);}
        let digest=a.trust.status_fingerprint();
        if let Some(old)=roots.insert(*a.trust.root_kid(),digest){if old!=digest{return Err(Error::TrustSnapshot);}}
        files=files.checked_add(a.frames.len()).ok_or(Error::Limit)?;
        if files>MAX_FILES{return Err(Error::Limit);}
    }
    if cancelled(){return Err(Error::Cancelled);}
    let csv=local_files::open_regular(csv).map_err(Error::Csv)?;
    let mut remaining=MAX_EVIDENCE;
    let mut loaded=Vec::new();
    for (i,a) in artifacts.into_iter().enumerate(){
        if cancelled(){return Err(Error::Cancelled);}
        let ordinal=i+1;
        let mut frames=Vec::new();
        for path in a.frames{
            if cancelled(){return Err(Error::Cancelled);}
            let b=local_files::read_bounded(path,remaining).map_err(|error|Error::File{artifact:ordinal,error})?;
            remaining-=b.len();
            frames.push(b);
        }
        let encrypted=local_files::read_bounded(a.key_file,MAX_KEY).map_err(|error|Error::File{artifact:ordinal,error})?;
        if cancelled(){return Err(Error::Cancelled);}
        let recipient=Recipient::unlock(&encrypted,a.expected.tenant,a.passphrase)
            .map_err(|error|Error::Key{artifact:ordinal,error})?;
        if &recipient.kid()!=a.expected.recipient_kid{return Err(Error::Key{artifact:ordinal,error:RecipientError::Key});}
        loaded.push(Loaded{frames,recipient,trust:a.trust,expected:a.expected});
    }
    let borrowed:Vec<Vec<&[u8]>>=loaded.iter().map(|a|a.frames.iter().map(Vec::as_slice).collect()).collect();
    let inputs:Vec<_>=loaded.iter().zip(&borrowed).map(|(a,frames)|ArtifactInput{
        frames,recipient:&a.recipient,trust:a.trust,expected:a.expected}).collect();
    if cancelled(){return Err(Error::Cancelled);}
    let result=workflow::reconcile(&inputs,WipingReader::new(csv,MAX_CSV),delimiter,mapping,adapter,&mut cancelled,&mut progress);
    result.map_err(|e|if e==workflow::Error::Cancelled{Error::Cancelled}else{Error::Run(e)})
}
