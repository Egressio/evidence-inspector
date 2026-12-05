//! Explicit feature-gated development qualification. Generates ONLY
//! embedded fictional evidence and CSV, with fresh ephemeral test keys.
//! Never accepts external data or installs a production trust root.
use crate::{Recipient,workflow::{self,ArtifactInput,Progress,RunResult}};
use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer,SigningKey};
use egressio_evidence::{
    candidate_matching::{InvalidCell,Normalizer,Profile},
    csv_input::Delimiter,demo_reconciliation::{Kind,Mapping},
    signature_verification::{CandidateTrust,ExpectedArtifact},
};
use hpke::{aead::ChaCha20Poly1305,kdf::HkdfSha256,kem::XWingRejectNonContrib,
    Deserializable,Serializable,Kem as KemTrait,OpModeS};
use rand_core::{OsRng,TryRngCore};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use zeroize::Zeroizing;

const TENANT:&str="qualification-tenant";
const SITE:&str="qualification.example.invalid";
pub const ROWS:u64=6;
const CSV:&[u8]=b"id;email;email2;phone;iban;card\n001;demo-alice;demo-alice;demo-phone-a;;\n001;demo-alice;;;;\n003;demo-bob;;;;\n004;;;;demo-iban-a;demo-card-a\n005;demo-none;;;;\n006;invalid;;;;\n";
type Kem=XWingRejectNonContrib;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error{Random,Encode,Crypto,Trust,Cancelled,Workflow(workflow::Error),FileWorkflow(crate::file_workflow::Error)}

struct SyntheticAdapter;
impl Normalizer for SyntheticAdapter{
    fn supports(&self,p:Profile<'_>)->bool{p.detector=="test-only"&&p.normalization=="test-only"&&p.hash=="test-only"}
    fn normalize(&self,_:Profile<'_>,cell:&str,out:&mut[u8;254])->Result<usize,InvalidCell>{
        if !cell.starts_with("demo-")||cell.len()>out.len()||!cell.is_ascii(){return Err(InvalidCell);}
        out[..cell.len()].copy_from_slice(cell.as_bytes());Ok(cell.len())
    }
}
fn encode(v:&Value)->Result<Vec<u8>,Error>{serde_json::to_vec(v).map_err(|_|Error::Encode)}
fn signer()->Result<SigningKey,Error>{
    let mut seed=Zeroizing::new([0u8;32]);
    OsRng.try_fill_bytes(&mut seed[..]).map_err(|_|Error::Random)?;
    Ok(SigningKey::from_bytes(&seed))
}
fn jwk(k:&SigningKey)->Value{json!({"crv":"Ed25519","kty":"OKP","x":URL_SAFE_NO_PAD.encode(k.verifying_key().as_bytes())})}
fn kid(k:&SigningKey)->Result<[u8;32],Error>{Ok(Sha256::digest(encode(&jwk(k))?).into())}
fn sign(v:&Value,k:&SigningKey,typ:&str)->Result<Vec<u8>,Error>{
    let h=json!({"alg":"Ed25519","kid":URL_SAFE_NO_PAD.encode(kid(k)?),"typ":typ});
    let input=format!("{}.{}",URL_SAFE_NO_PAD.encode(encode(&h)?),URL_SAFE_NO_PAD.encode(encode(v)?));
    Ok(format!("{}.{}",input,URL_SAFE_NO_PAD.encode(k.sign(input.as_bytes()).to_bytes())).into_bytes())
}

pub fn run(cancelled:impl FnMut()->bool,progress:impl FnMut(u64))->Result<RunResult,Error>{
    #[cfg(test)] { run_inner(cancelled,progress,None) }
    #[cfg(not(test))] { run_inner(cancelled,progress) }
}
fn run_inner(mut cancelled:impl FnMut()->bool,mut progress:impl FnMut(u64),#[cfg(test)] disk:Option<&std::path::Path>)->Result<RunResult,Error>{
    if cancelled(){return Err(Error::Cancelled);}
    let root=signer()?;let leaf=signer()?;
    let root_kid=kid(&root)?;
    let status=sign(&json!({"profile":"egressio-evidence-v2","root_kid":URL_SAFE_NO_PAD.encode(root_kid),
        "sequence":"1","issued_ms":"50","revoked_signer_kids":[]}),&root,"egressio-evidence-status-v2")?;
    let trust=CandidateTrust::from_independent_hybrid_root(&encode(&jwk(&root))?,&root_kid,&status,1).map_err(|_|Error::Trust)?;
    let recipient=Recipient::generate(TENANT).map_err(|_|Error::Crypto)?;
    let recipient_kid=recipient.kid();
    let binding=json!({"profile":"egressio-evidence-v2","tenant":TENANT,"site":SITE,"incident":"qualification-incident",
        "chain":"qualification-chain","artifact":"qualification-artifact","capture":"qualification-capture","scope_id":"qualification-scope",
        "recipient_revision":"1","recipient_kid":URL_SAFE_NO_PAD.encode(recipient_kid),
        "sequence":"1","start_ms":"10","end_ms":"20","payload_schema":"records-v2"});
    let mut keys=Vec::new();let mut records=Vec::new();
    for (i,(kind,epoch,value,outcome)) in [
        ("email","1","demo-alice","observed_only"),("email","2","demo-alice","forwarded"),
        ("phone","1","demo-phone-a","uncertain"),("email","3","demo-bob","uncertain"),
        ("iban","1","demo-iban-a","observed_only"),("card","2","demo-card-a","observed_only")
    ].into_iter().enumerate(){
        if cancelled(){return Err(Error::Cancelled);}
        let mut key=Zeroizing::new([0u8;32]);OsRng.try_fill_bytes(&mut key[..]).map_err(|_|Error::Random)?;
        let key_ref=format!("key-{i}");
        keys.push(json!({"key_ref":key_ref,"authority":"qualification-authority","generation":"qualification-generation",
            "epoch":epoch,"site":SITE,"kind":kind,"hash_version":"test-only","value_key":URL_SAFE_NO_PAD.encode(&key[..])}));
        records.push(json!({"id":format!("record-{i}"),"key_ref":key_ref,"authority":"qualification-authority",
            "generation":"qualification-generation","epoch":epoch,"kind":kind,"detector_version":"test-only",
            "normalization_version":"test-only","hash_version":"test-only",
            "fingerprint":URL_SAFE_NO_PAD.encode(&blake3::keyed_hash(&key,value.as_bytes()).as_bytes()[..16]),
            "observed_ms":"15","outcome":outcome,"endpoint_template":null,"context_label":null,"ip_prefix":null}));
    }
    let payload=Zeroizing::new(encode(&json!({"binding":binding,"keys":keys,"records":records}))?);
    let public:Value=serde_json::from_str(&recipient.public_key()).map_err(|_|Error::Encode)?;
    let pk_bytes=URL_SAFE_NO_PAD.decode(public["pk"].as_str().ok_or(Error::Encode)?).map_err(|_|Error::Encode)?;
    let pk=<Kem as KemTrait>::PublicKey::from_bytes(&pk_bytes).map_err(|_|Error::Crypto)?;
    let aad=encode(&binding)?;
    let (enc,mut sender)=hpke::setup_sender::<ChaCha20Poly1305,HkdfSha256,Kem>(&OpModeS::Base,&pk,crate::Purpose::Chunk.info()).map_err(|_|Error::Crypto)?;
    let ct=sender.seal(&payload,&aad).map_err(|_|Error::Crypto)?;
    let mut body=enc.to_bytes().to_vec();body.extend(ct);
    let cert=sign(&json!({"profile":"egressio-evidence-v2","issuer":"qualification-issuer","subject_kid":URL_SAFE_NO_PAD.encode(kid(&leaf)?),
        "public_jwk":jwk(&leaf),"purpose":"incident-evidence","not_before_ms":"1","not_after_ms":"100",
        "scope":{"tenant":TENANT,"site":SITE}}),&root,"egressio-evidence-signer-v2")?;
    let mut manifest=binding.clone();
    let obj=manifest.as_object_mut().ok_or(Error::Encode)?;
    for name in ["sequence","start_ms","end_ms","payload_schema"]{obj.remove(name);}
    obj.extend(json!({"issuer":"qualification-issuer","issued_ms":"40","revision":"1","state":"final","scope_label":"synthetic",
        "observation_start_ms":"10","observation_end_ms":"20","coverage":[],
        "chunks":[{"binding":binding,"bytes":body.len().to_string(),"sha256":URL_SAFE_NO_PAD.encode(Sha256::digest(&body)),
            "published_ms":"30","availability":"available"}]}).as_object().ok_or(Error::Encode)?.clone());
    let manifest=sign(&manifest,&leaf,"egressio-evidence-manifest-v2")?;
    let mut frame=crate::MAGIC.to_vec();
    for field in [manifest.as_slice(),cert.as_slice()]{frame.extend_from_slice(&(field.len() as u32).to_be_bytes());frame.extend_from_slice(field);}
    frame.extend_from_slice(&1u32.to_be_bytes());frame.extend_from_slice(&1u64.to_be_bytes());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());frame.extend_from_slice(&body);
    let frames=[frame.as_slice()];
    let input=ArtifactInput{frames:&frames,trust:&trust,recipient:&recipient,expected:ExpectedArtifact{
        tenant:TENANT,site:SITE,incident:"qualification-incident",chain:"qualification-chain",
        artifact:"qualification-artifact",capture:"qualification-capture",scope_id:"qualification-scope",
        recipient_revision:1,recipient_kid:&recipient_kid}};
    let mapping=[Mapping{column:1,kind:Kind::Email},Mapping{column:2,kind:Kind::Email},
        Mapping{column:3,kind:Kind::Phone},Mapping{column:4,kind:Kind::Iban},Mapping{column:5,kind:Kind::Card}];
    #[cfg(test)]
    if let Some(dir)=disk{
        use crate::file_workflow::{self,FileArtifact};
        use age::secrecy::SecretString;
        let pass=||SecretString::from("fictional-hybrid-file-passphrase".to_owned());
        let proof=dir.join("proof.egressio");let key_file=dir.join("recipient.age");let csv=dir.join("fictional.csv");
        std::fs::write(&proof,&frame).map_err(|_|Error::Encode)?;
        std::fs::write(&csv,CSV).map_err(|_|Error::Encode)?;
        let frames=[proof];
        let input_file=||FileArtifact{frames:&frames,key_file:&key_file,passphrase:pass(),trust:&trust,expected:input.expected};
        assert!(matches!(file_workflow::reconcile_files(vec![input_file()],&dir.join("missing.csv"),Delimiter::Semicolon,&mapping,&SyntheticAdapter,||false,|_|{}),Err(file_workflow::Error::Csv(_))));
        let encrypted=recipient.protect(pass(),17).map_err(|_|Error::Crypto)?;
        egressio_evidence::demo_reports::write_new_bytes(&encrypted,&key_file).map_err(|_|Error::Encode)?;
        return file_workflow::reconcile_files(vec![input_file()],&csv,Delimiter::Semicolon,&mapping,&SyntheticAdapter,&mut cancelled,|p|if let Progress::Scanning{rows}=p{progress(rows);}).map_err(Error::FileWorkflow);
    }
    workflow::reconcile(&[input],CSV,Delimiter::Semicolon,&mapping,
        &SyntheticAdapter,&mut cancelled,|p|if let Progress::Scanning{rows}=p{progress(rows);})
        .map_err(|e|if e==workflow::Error::Cancelled{Error::Cancelled}else{Error::Workflow(e)})
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn complete_synthetic_qualification(){
        let run=run(||false,|_|{}).unwrap();
        assert_eq!(run.artifacts()[0].metadata().identity.wire_profile(),egressio_evidence::wire_profile::WireProfile::XWingV2);
        let r=run.report().unwrap();assert_eq!(r.rows(),ROWS);assert_eq!(r.matches().len(),4);
        assert_eq!(r.matches().iter().filter(|r|r.outcomes.forwarded).count(),2);
        assert!(matches!(super::run(||true,|_|{}),Err(Error::Cancelled)));
        assert!(crate::workflow_reports::render(&run,egressio_evidence::demo_reports::Format::Pdf).is_ok());
    }
    #[test]fn file_qualification_real_work_factor(){
        let dir=std::env::temp_dir().join(format!("ei-hybrid-files-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let result=run_inner(||false,|_|{},Some(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
        let run=result.unwrap();let report=run.report().unwrap();
        assert_eq!(report.rows(),ROWS);assert_eq!(report.matches().len(),4);
        assert_eq!(run.artifacts()[0].metadata().identity.wire_profile(),egressio_evidence::wire_profile::WireProfile::XWingV2);
    }

}
