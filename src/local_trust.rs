//! Candidate local status persistence for one independently authorized root.
//! No root bootstrap from evidence, no automatic fallback to an older status.
//! A privileged local rollback or removal of state is outside the threat model.
use crate::{demo_reports, signature_verification::{self, CandidateTrust},wire_profile::WireProfile};
use std::{fs::{self, OpenOptions}, io::Read, path::{Path, PathBuf}};

const MAX_STATUS: usize = 4 * 1024 * 1024;
const MAX_UPDATES: usize = 256;
const MAX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error { Io, InvalidDirectory, Busy, InvalidEntry, Limit, MissingState, Trust(signature_verification::Error), Publish }

/// Exclusive lock for a caller-controlled local directory. A stale lock is
/// deliberately not ignored; recovery requires an operator to establish
/// that no other process is active. No automatic reinitialization.
struct Lock(PathBuf);
impl Drop for Lock {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

fn lock(dir: &Path) -> Result<Lock, Error> {
    if !fs::symlink_metadata(dir).map_err(|_| Error::Io)?.is_dir() {
        return Err(Error::InvalidDirectory);
    }
    let path = dir.join(".lock");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
    options.open(&path).map_err(|e| if e.kind()==std::io::ErrorKind::AlreadyExists {Error::Busy} else {Error::Io})?;
    Ok(Lock(path))
}
fn read_status(path: &Path) -> Result<Vec<u8>, Error> {
    let meta=fs::symlink_metadata(path).map_err(|_| Error::Io)?;
    if !meta.is_file() || meta.len()>MAX_STATUS as u64 {return Err(Error::InvalidEntry);}
    let mut options=OpenOptions::new();
    options.read(true);
    #[cfg(unix)] {
        use std::os::unix::fs::OpenOptionsExt;
        use nix::fcntl::OFlag;
        options.custom_flags((OFlag::O_NOFOLLOW|OFlag::O_NONBLOCK|OFlag::O_NOCTTY).bits());
    }
    let f=options.open(path).map_err(|_| Error::Io)?;
    if !f.metadata().map_err(|_| Error::Io)?.is_file(){return Err(Error::InvalidEntry);}
    let mut bytes=Vec::new();
    f.take((MAX_STATUS+1) as u64).read_to_end(&mut bytes).map_err(|_| Error::Io)?;
    if bytes.is_empty() || bytes.len()>MAX_STATUS {return Err(Error::Limit);}
    Ok(bytes)
}

fn new_trust(root:&[u8],kid:&[u8;32],baseline:&[u8],floor:u64,wire:WireProfile)->Result<CandidateTrust,Error>{
    match wire{
        WireProfile::ClassicalDraft=>CandidateTrust::from_independent_root(root,kid,baseline,floor),
        WireProfile::XWingV2=>CandidateTrust::from_independent_hybrid_root(root,kid,baseline,floor),
    }.map_err(Error::Trust)
}

/// Own the independently supplied baseline and a validated monotonic status.
/// No caller may mutate the trust without the persistent update path.
pub struct LocalTrust {
    directory: PathBuf,
    _lock: Lock,
    trust: CandidateTrust,
    updates: usize,
    bytes: usize,
    poisoned: bool,
}
impl LocalTrust {
    /// Explicit first installation into a NEW private directory. Never
    /// overwrite existing state. The independent root and signed baseline
    /// must come from an authenticated release, not a bundle.
    pub fn initialize(dir: &Path, root: &[u8], kid: &[u8;32], baseline: &[u8], floor: u64) -> Result<Self,Error> {
        Self::initialize_for(dir,root,kid,baseline,floor,WireProfile::ClassicalDraft)
    }
    pub fn initialize_hybrid(dir:&Path,root:&[u8],kid:&[u8;32],baseline:&[u8],floor:u64)->Result<Self,Error>{
        Self::initialize_for(dir,root,kid,baseline,floor,WireProfile::XWingV2)
    }
    fn initialize_for(dir:&Path,root:&[u8],kid:&[u8;32],baseline:&[u8],floor:u64,wire:WireProfile)->Result<Self,Error>{
        let trust=new_trust(root,kid,baseline,floor,wire)?;
        if baseline.len()>MAX_STATUS {return Err(Error::Limit);}
        let mut builder=fs::DirBuilder::new();
        #[cfg(unix)] {use std::os::unix::fs::DirBuilderExt; builder.mode(0o700);}
        builder.create(dir).map_err(|_| Error::Io)?;
        let guard=lock(dir)?;
        // Baseline itself is persisted so a future release cannot silently
        // discard a revocation by replacing the installed baseline.
        let path=dir.join(format!("{:020}.jws",trust.status_sequence()));
        demo_reports::write_new_bytes(baseline,&path).map_err(|_| Error::Publish)?;
        Ok(Self{directory:dir.to_owned(),_lock:guard,trust,updates:1,bytes:baseline.len(),poisoned:false})
    }

    /// Replay all installed authenticated status snapshots. Any malformed
    /// entry, conflicting sequence, unexpected file or missing state fails
    /// closed. The new independently authenticated release baseline is
    /// checked after replay so upgrades cannot un-revoke a signer.
    pub fn open(dir:&Path,root:&[u8],kid:&[u8;32],baseline:&[u8],floor:u64)->Result<Self,Error>{
        Self::open_for(dir,root,kid,baseline,floor,WireProfile::ClassicalDraft)
    }
    pub fn open_hybrid(dir:&Path,root:&[u8],kid:&[u8;32],baseline:&[u8],floor:u64)->Result<Self,Error>{
        Self::open_for(dir,root,kid,baseline,floor,WireProfile::XWingV2)
    }
    fn open_for(dir:&Path,root:&[u8],kid:&[u8;32],baseline:&[u8],floor:u64,wire_profile:WireProfile)->Result<Self,Error>{
        let guard=lock(dir)?;
        let release=new_trust(root,kid,baseline,floor,wire_profile)?;
        let mut paths=Vec::new();
        for entry in fs::read_dir(dir).map_err(|_| Error::Io)?{
            let entry=entry.map_err(|_| Error::Io)?;
            let name=entry.file_name();
            if name==".lock"{continue;}
            let name=name.to_str().ok_or(Error::InvalidEntry)?;
            let digits=name.strip_suffix(".jws").ok_or(Error::InvalidEntry)?;
            if digits.len()!=20 || !digits.bytes().all(|b|b.is_ascii_digit()){return Err(Error::InvalidEntry);}
            let seq: u64=digits.parse().map_err(|_|Error::InvalidEntry)?;
            if seq==0{return Err(Error::InvalidEntry);}
            paths.push((seq,entry.path()));
            if paths.len()>MAX_UPDATES{return Err(Error::Limit);}
        }
        paths.sort_by_key(|x|x.0);
        let mut trust:Option<CandidateTrust>=None;
        let mut bytes=0usize;
        for (seq,path) in &paths{
            let wire=read_status(path)?;
            bytes=bytes.checked_add(wire.len()).ok_or(Error::Limit)?;
            if bytes>MAX_BYTES{return Err(Error::Limit);}
            if let Some(t)=trust.as_mut(){
                t.advance_status(&wire).map_err(Error::Trust)?;
                if t.status_sequence()!=*seq{return Err(Error::InvalidEntry);}
            }else{
                let t=new_trust(root,kid,&wire,*seq,wire_profile)?;
                if t.status_sequence()!=*seq{return Err(Error::InvalidEntry);}
                trust=Some(t);
            }
        }
        let trust=trust.ok_or(Error::MissingState)?;
        let mut out=Self{directory:dir.to_owned(),_lock:guard,trust,updates:paths.len(),bytes,poisoned:false};
        // A release baseline below the installed sequence must be a valid
        // ancestor (revocation subset and non-regressing signed issue time).
        if release.status_sequence()>out.trust.status_sequence(){
            out.install(baseline)?;
        }else{
            out.trust.check_older_status(baseline).map_err(Error::Trust)?;
        }
        if out.trust.status_sequence()<floor{return Err(Error::Trust(signature_verification::Error::StatusRollback));}
        Ok(out)
    }
    pub fn trust(&self)->Result<&CandidateTrust,Error>{
        if self.poisoned{Err(Error::Publish)}else{Ok(&self.trust)}
    }
    pub fn install(&mut self,wire:&[u8])->Result<(),Error>{
        if self.poisoned{return Err(Error::Publish);}
        if wire.len()>MAX_STATUS{return Err(Error::Limit);}
        let seq=self.trust.check_update(wire).map_err(Error::Trust)?;
        if seq==self.trust.status_sequence(){return Ok(());}
        let bytes=self.bytes.checked_add(wire.len()).ok_or(Error::Limit)?;
        if self.updates>=MAX_UPDATES || bytes>MAX_BYTES{return Err(Error::Limit);}
        let path=self.directory.join(format!("{seq:020}.jws"));
        // Commit before exposing the new trust. Any ambiguous write failure
        // poisons this session: reopen and validate state, never use old trust.
        if demo_reports::write_new_bytes(wire,&path).is_err(){
            self.poisoned=true;
            return Err(Error::Publish);
        }
        if let Err(e)=self.trust.advance_status(wire){self.poisoned=true;return Err(Error::Trust(e));}
        self.updates+=1;
        self.bytes=bytes;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::{Signer,SigningKey};
    use serde_json::json;
    use sha2::{Digest,Sha256};
    #[test]
    fn restart_preserves_revocation_and_blocks_conflicting_state() {
        // Ephemeral per-process unit-test seed, never a production RNG.
        use std::hash::{BuildHasher,RandomState};
        let random=RandomState::new();
        let mut seed=[0u8;32];
        for (i,word) in seed.chunks_exact_mut(8).enumerate(){word.copy_from_slice(&random.hash_one(i).to_ne_bytes());}
        let root=SigningKey::from_bytes(&seed);
        let jwk=serde_json::to_vec(&json!({"crv":"Ed25519","kty":"OKP","x":URL_SAFE_NO_PAD.encode(root.verifying_key().as_bytes())})).unwrap();
        let kid:[u8;32]=Sha256::digest(&jwk).into();
        let status=|seq:u64,revoked:bool|{
            let h=json!({"alg":"Ed25519","kid":URL_SAFE_NO_PAD.encode(kid),"typ":"egressio-evidence-status-v1"});
            let r=if revoked{vec![URL_SAFE_NO_PAD.encode([9;32])]}else{vec![]};
            let p=json!({"profile":"egressio-evidence-v1","root_kid":URL_SAFE_NO_PAD.encode(kid),"sequence":seq.to_string(),"issued_ms":seq.to_string(),"revoked_signer_kids":r});
            let input=format!("{}.{}",URL_SAFE_NO_PAD.encode(serde_json::to_vec(&h).unwrap()),URL_SAFE_NO_PAD.encode(serde_json::to_vec(&p).unwrap()));
            format!("{}.{}",input,URL_SAFE_NO_PAD.encode(root.sign(input.as_bytes()).to_bytes())).into_bytes()
        };
        let dir=std::env::temp_dir().join(format!("egressio-trust-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let mut store=LocalTrust::initialize(&dir,&jwk,&kid,&status(1,false),1).unwrap();
        assert_eq!(LocalTrust::open(&dir,&jwk,&kid,&status(1,false),1).err(),Some(Error::Busy));
        store.install(&status(2,true)).unwrap();
        assert!(store.install(&status(3,false)).is_err());
        assert_eq!(store.trust().unwrap().status_sequence(),2);
        drop(store);
        let reopened=LocalTrust::open(&dir,&jwk,&kid,&status(1,false),1).unwrap();
        assert_eq!(reopened.trust().unwrap().status_sequence(),2);
        drop(reopened);
        assert!(LocalTrust::open(&dir,&jwk,&kid,&status(3,false),3).is_err());
        fs::write(dir.join("00000000000000000003.jws"),b"corrupt").unwrap();
        assert!(LocalTrust::open(&dir,&jwk,&kid,&status(1,false),1).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
