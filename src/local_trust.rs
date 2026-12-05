//! Candidate local status persistence for one independently authorized root.
//! No root bootstrap from evidence, no automatic fallback to an older status.
//! Deleting the sole committed checkpoint fails closed. A same-user rollback
//! of that checkpoint to an older valid signed copy cannot be detected without
//! an independent, non-rollbackable floor. This is not privileged-only.
use crate::{signature_verification::{self, CandidateTrust},wire_profile::WireProfile};
use std::{fs::{self, OpenOptions}, io::{Read,Write}, path::{Path, PathBuf}};

const MAX_STATUS: usize = 4 * 1024 * 1024;
const CURRENT: &str = "current.jws";
const PENDING: &str = ".status-pending.tmp";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error { Io, InvalidDirectory, Busy, InvalidEntry, Limit, MissingState, Trust(signature_verification::Error), Publish }

/// Keep a stable lock inode/name. The OS releases the lock on process exit
/// (including crash), so an existing lock file is NOT a stale lock.
/// Do not unlink it: that could split exclusion across two handles.
struct Lock { _file:fs::File }

fn lock(dir: &Path) -> Result<Lock, Error> {
    if !fs::symlink_metadata(dir).map_err(|_| Error::Io)?.is_dir() {
        return Err(Error::InvalidDirectory);
    }
    let path=dir.join(".lock");
    match fs::symlink_metadata(&path){
        Ok(m) if !m.is_file()=>return Err(Error::InvalidEntry),
        Ok(_)=>(),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),
        Err(_)=>return Err(Error::Io),
    }
    let mut options=OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]{
        use std::os::unix::fs::OpenOptionsExt;
        use nix::fcntl::OFlag;
        options.mode(0o600).custom_flags((OFlag::O_NOFOLLOW|OFlag::O_NONBLOCK|OFlag::O_NOCTTY).bits());
    }
    let file=options.open(&path).map_err(|_|Error::Io)?;
    if !file.metadata().map_err(|_|Error::Io)?.is_file(){return Err(Error::InvalidEntry);}
    fs2::FileExt::try_lock_exclusive(&file).map_err(|e|{
        if e.raw_os_error()==fs2::lock_contended_error().raw_os_error(){Error::Busy}else{Error::Io}
    })?;
    Ok(Lock{_file:file})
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

// A cumulative signed snapshot subsumes its predecessors. The sole
// committed checkpoint is replaced only after validation and file sync.
// A pending file is never a fallback or a source of trusted state.
fn clear_pending(dir:&Path)->Result<(),Error>{
    let p=dir.join(PENDING);
    match fs::symlink_metadata(&p){
        Ok(m) if m.is_file()=>fs::remove_file(p).map_err(|_|Error::Io),
        Ok(_)=>Err(Error::InvalidEntry),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        Err(_)=>Err(Error::Io),
    }
}
fn replace_checkpoint(dir:&Path,wire:&[u8])->Result<(),Error>{
    clear_pending(dir)?;
    let temp=dir.join(PENDING);
    let mut opts=OpenOptions::new();opts.write(true).create_new(true);
    #[cfg(unix)] {use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600);}
    let mut file=opts.open(&temp).map_err(|_|Error::Publish)?;
    file.write_all(wire).and_then(|()|file.sync_all()).map_err(|_|Error::Publish)?;
    drop(file);
    publish_pending(dir)
}
fn publish_pending(dir:&Path)->Result<(),Error>{
    fs::rename(dir.join(PENDING),dir.join(CURRENT)).map_err(|_|Error::Publish)?;
    #[cfg(unix)] {fs::File::open(dir).and_then(|d|d.sync_all()).map_err(|_|Error::Publish)?;}
    // Windows directory-entry crash durability is not qualified.
    Ok(())
}
fn recover_pending(dir:&Path,trust:&mut CandidateTrust)->Result<(),Error>{
    let path=dir.join(PENDING);
    match fs::symlink_metadata(&path){
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(()),
        Ok(m) if m.is_file()=>(),
        Ok(_)=>return Err(Error::InvalidEntry),
        Err(_)=>return Err(Error::Io),
    }
    let wire=match read_status(&path){
        Ok(wire)=>wire,
        Err(Error::Limit)=>return clear_pending(dir), // empty/incomplete uncommitted write
        Err(e)=>return Err(e),
    };
    // A fully signed pending update that passes monotonic validation is
    // finished, not discarded. An interrupted, unauthenticated write never
    // became a committed status. An authenticated rollback/conflict fails.
    match trust.check_update(&wire){
        Ok(seq) if seq==trust.status_sequence()=>clear_pending(dir),
        Ok(_)=>{
            let file=OpenOptions::new().read(true).write(true).open(&path).map_err(|_|Error::Publish)?;
            file.sync_all().map_err(|_|Error::Publish)?;drop(file);
            publish_pending(dir)?;
            trust.advance_status(&wire).map_err(Error::Trust)
        }
        Err(e @ (signature_verification::Error::StatusRollback|signature_verification::Error::StatusConflict))=>Err(Error::Trust(e)),
        Err(_)=>clear_pending(dir),
    }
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
        replace_checkpoint(dir,baseline)?;
        Ok(Self{directory:dir.to_owned(),_lock:guard,trust,poisoned:false})
    }

    /// Load the sole committed signed cumulative snapshot. Never fall back to
    /// a pending or previous checkpoint. A newer authenticated baseline may
    /// advance it only monotonically.
    pub fn open(dir:&Path,root:&[u8],kid:&[u8;32],baseline:&[u8],floor:u64)->Result<Self,Error>{
        Self::open_for(dir,root,kid,baseline,floor,WireProfile::ClassicalDraft)
    }
    pub fn open_hybrid(dir:&Path,root:&[u8],kid:&[u8;32],baseline:&[u8],floor:u64)->Result<Self,Error>{
        Self::open_for(dir,root,kid,baseline,floor,WireProfile::XWingV2)
    }
    fn open_for(dir:&Path,root:&[u8],kid:&[u8;32],baseline:&[u8],floor:u64,wire_profile:WireProfile)->Result<Self,Error>{
        let guard=lock(dir)?;
        let release=new_trust(root,kid,baseline,floor,wire_profile)?;
        for entry in fs::read_dir(dir).map_err(|_|Error::Io)?{
            let entry=entry.map_err(|_|Error::Io)?;
            let name=entry.file_name();
            if name==".lock"||name==CURRENT||name==PENDING{continue;}
            // The unreleased multi-file layout is not silently migrated.
            return Err(Error::InvalidEntry);
        }
        let current=dir.join(CURRENT);
        if !current.exists(){return Err(Error::MissingState);}
        let installed=read_status(&current)?;
        let mut trust=new_trust(root,kid,&installed,1,wire_profile)?;
        recover_pending(dir,&mut trust)?;
        let mut out=Self{directory:dir.to_owned(),_lock:guard,trust,poisoned:false};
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
        // Once an authenticated newer status is known, an ambiguous write
        // must poison this session rather than continue with older trust.
        if replace_checkpoint(&self.directory,wire).is_err(){
            self.poisoned=true;
            return Err(Error::Publish);
        }
        if let Err(e)=self.trust.advance_status(wire){self.poisoned=true;return Err(Error::Trust(e));}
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
        fs::write(dir.join(PENDING),b"crashed write").unwrap();
        let reopened=LocalTrust::open(&dir,&jwk,&kid,&status(1,false),1).unwrap();
        assert!(!dir.join(PENDING).exists());
        fs::write(dir.join(PENDING),status(3,true)).unwrap();
        drop(reopened);
        // A crash leaves the lock file and a complete signed pending update.
        // The next process acquires the OS lock and commits that update.
        assert!(dir.join(".lock").exists());
        let mut reopened=LocalTrust::open(&dir,&jwk,&kid,&status(1,false),1).unwrap();
        assert_eq!(reopened.trust().unwrap().status_sequence(),3);
        for seq in 4..=260 {reopened.install(&status(seq,true)).unwrap();}
        assert_eq!(reopened.trust().unwrap().status_sequence(),260);
        drop(reopened);
        let reopened=LocalTrust::open(&dir,&jwk,&kid,&status(261,true),261).unwrap();
        assert_eq!(reopened.trust().unwrap().status_sequence(),261);
        drop(reopened);
        fs::remove_file(dir.join(CURRENT)).unwrap();
        assert_eq!(LocalTrust::open(&dir,&jwk,&kid,&status(1,false),1).err(),Some(Error::MissingState));
        fs::write(dir.join(CURRENT),status(1,false)).unwrap();
        assert!(LocalTrust::open(&dir,&jwk,&kid,&status(261,true),261).is_ok());
        fs::write(dir.join(CURRENT),b"corrupt").unwrap();
        assert!(LocalTrust::open(&dir,&jwk,&kid,&status(1,false),1).is_err());
        fs::remove_dir_all(&dir).unwrap();
        let hybrid_status=|seq:u64|{
            let h=json!({"alg":"Ed25519","kid":URL_SAFE_NO_PAD.encode(kid),"typ":"egressio-evidence-status-v2"});
            let p=json!({"profile":"egressio-evidence-v2","root_kid":URL_SAFE_NO_PAD.encode(kid),"sequence":seq.to_string(),"issued_ms":seq.to_string(),"revoked_signer_kids":[]});
            let input=format!("{}.{}",URL_SAFE_NO_PAD.encode(serde_json::to_vec(&h).unwrap()),URL_SAFE_NO_PAD.encode(serde_json::to_vec(&p).unwrap()));
            format!("{}.{}",input,URL_SAFE_NO_PAD.encode(root.sign(input.as_bytes()).to_bytes())).into_bytes()
        };
        let h=LocalTrust::initialize_hybrid(&dir,&jwk,&kid,&hybrid_status(1),1).unwrap();drop(h);
        assert!(LocalTrust::open(&dir,&jwk,&kid,&status(1,false),1).is_err());
        let h=LocalTrust::open_hybrid(&dir,&jwk,&kid,&hybrid_status(1),1).unwrap();
        assert_eq!(h.trust().unwrap().wire_profile(),WireProfile::XWingV2);drop(h);
        fs::remove_dir_all(dir).unwrap();
    }
}
