//! Fresh fictional keys only. Same-library integration tests, not independent KATs.
use super::*;
use ed25519_dalek::{Signer,SigningKey};
use egressio_evidence::{signature_verification::{CandidateTrust,ExpectedArtifact,ExpectedEnrollment},manifest,wire_profile::WireProfile};
use serde_json::{json,Value};
use hpke::{aead::ChaCha20Poly1305,kdf::HkdfSha256,OpModeS};

fn encode(v:&Value)->Vec<u8>{serde_json::to_vec(v).unwrap()}
fn signer()->SigningKey{let mut seed=Zeroizing::new([0u8;32]);OsRng.try_fill_bytes(&mut seed[..]).unwrap();SigningKey::from_bytes(&seed)}
fn jwk(k:&SigningKey)->Value{json!({"crv":"Ed25519","kty":"OKP","x":URL_SAFE_NO_PAD.encode(k.verifying_key().as_bytes())})}
fn kid(k:&SigningKey)->[u8;32]{Sha256::digest(encode(&jwk(k))).into()}
fn sign(v:&Value,k:&SigningKey,typ:&str)->Vec<u8>{
    let h=json!({"alg":"Ed25519","kid":URL_SAFE_NO_PAD.encode(kid(k)),"typ":typ});
    let input=format!("{}.{}",URL_SAFE_NO_PAD.encode(encode(&h)),URL_SAFE_NO_PAD.encode(encode(v)));
    format!("{}.{}",input,URL_SAFE_NO_PAD.encode(k.sign(input.as_bytes()).to_bytes())).into_bytes()
}
fn seal(r:&Recipient,plain:&[u8],aad:&[u8],purpose:Purpose)->Vec<u8>{
    let pk=<Kem as KemTrait>::PublicKey::from_bytes(&r.public).unwrap();
    let (enc,mut sender)=hpke::setup_sender::<ChaCha20Poly1305,HkdfSha256,Kem>(&OpModeS::Base,&pk,purpose.info()).unwrap();
    let mut body=enc.to_bytes().to_vec();body.extend(sender.seal(plain,aad).unwrap());body
}
fn claims(wire:&str)->Value{serde_json::from_slice(&URL_SAFE_NO_PAD.decode(wire.split('.').nth(1).unwrap()).unwrap()).unwrap()}
fn cert(root:&SigningKey,leaf:&SigningKey,purpose:&str)->Vec<u8>{
    sign(&json!({"profile":PROFILE,"issuer":"test-issuer","subject_kid":URL_SAFE_NO_PAD.encode(kid(leaf)),
        "public_jwk":jwk(leaf),"purpose":purpose,"not_before_ms":"1","not_after_ms":"100",
        "scope":{"tenant":"test-tenant","site":"shop.example.invalid:8443"}}),root,"egressio-evidence-signer-v2")
}
fn status(root:&SigningKey,profile:&str,typ:&str)->Vec<u8>{
    sign(&json!({"profile":profile,"root_kid":URL_SAFE_NO_PAD.encode(kid(root)),"sequence":"1","issued_ms":"50","revoked_signer_kids":[]}),root,typ)
}
fn frame(m:&[u8],c:&[u8],body:&[u8])->Vec<u8>{
    let mut f=MAGIC.to_vec();
    for x in [m,c]{f.extend_from_slice(&(x.len() as u32).to_be_bytes());f.extend_from_slice(x);}
    f.extend_from_slice(&1u32.to_be_bytes());f.extend_from_slice(&1u64.to_be_bytes());
    f.extend_from_slice(&(body.len() as u32).to_be_bytes());f.extend_from_slice(body);f
}

#[test]
fn signed_hybrid_envelope_and_no_downgrade(){
    let root=signer();let leaf=signer();
    let root_jwk=encode(&jwk(&root));let root_kid=kid(&root);
    let st=status(&root,PROFILE,"egressio-evidence-status-v2");
    let trust=CandidateTrust::from_independent_hybrid_root(&root_jwk,&root_kid,&st,1).unwrap();
    assert_eq!(trust.wire_profile(),WireProfile::XWingV2);
    assert!(CandidateTrust::from_independent_root(&root_jwk,&root_kid,&st,1).is_err());
    let old=status(&root,"egressio-evidence-v1","egressio-evidence-status-v1");
    assert!(CandidateTrust::from_independent_hybrid_root(&root_jwk,&root_kid,&old,1).is_err());
    let old_trust=CandidateTrust::from_independent_root(&root_jwk,&root_kid,&old,1).unwrap();
    let r=Recipient::generate("test-tenant").unwrap();let rk=r.kid();
    let expected=ExpectedArtifact{tenant:"test-tenant",site:"shop.example.invalid:8443",incident:"test-incident",
        chain:"test-chain",artifact:"test-artifact",capture:"test-capture",scope_id:"test-scope",recipient_revision:1,recipient_kid:&rk};
    let f:Value=serde_json::from_str(include_str!("../../../fixtures/synthetic-envelope-v1.json")).unwrap();
    let mut p=f["payload"].clone();p["binding"]["profile"]=json!(PROFILE);p["binding"]["recipient_kid"]=json!(URL_SAFE_NO_PAD.encode(rk));
    let aad=encode(&p["binding"]);let body=seal(&r,&encode(&p),&aad,Purpose::Chunk);
    let mut m=claims(f["manifest_jws"].as_str().unwrap());
    m["profile"]=json!(PROFILE);m["recipient_kid"]=json!(URL_SAFE_NO_PAD.encode(rk));
    m["chunks"][0]["binding"]=p["binding"].clone();m["chunks"][0]["bytes"]=json!(body.len().to_string());
    m["chunks"][0]["sha256"]=json!(URL_SAFE_NO_PAD.encode(Sha256::digest(&body)));
    assert!(manifest::parse_hybrid_untrusted(&encode(&m)).is_ok());
    assert!(manifest::parse_untrusted(&encode(&m)).is_err());
    let mut invalid=m.clone();invalid["chunks"][0]["bytes"]=json!("49");
    assert!(manifest::parse_hybrid_untrusted(&encode(&invalid)).is_err());
    let c=cert(&root,&leaf,"incident-evidence");let wire=sign(&m,&leaf,"egressio-evidence-manifest-v2");
    let fr=frame(&wire,&c,&body);
    assert!(checked_payload::validate_candidate(&[&fr],&trust,&expected,&r).is_ok());
    assert!(checked_payload::prepare_candidate_index(&[&fr],&trust,&expected,&r).is_ok());
    let summary=egressio_evidence::authenticated_selection::verify_hybrid_selection(vec![fr.as_slice()],&trust,&expected).unwrap();
    assert_eq!(summary.present_chunks,1);
    assert!(egressio_evidence::authenticated_selection::verify_selection(vec![fr.as_slice()],&trust,&expected).is_err());
    assert!(egressio_evidence::authenticated_selection::verify_hybrid_selection(vec![fr.as_slice()],&old_trust,&expected).is_err());
    assert!(matches!(checked_payload::validate_candidate(&[&fr],&old_trust,&expected,&r),Err(checked_payload::Error::WrongWireProfile)));
    let mut bad=fr.clone();bad[..8].copy_from_slice(b"EGRESS01");
    assert!(checked_payload::validate_candidate(&[&bad],&trust,&expected,&r).is_err());
    let mut bad=fr.clone();*bad.last_mut().unwrap()^=1;
    assert!(matches!(checked_payload::validate_candidate(&[&bad],&trust,&expected,&r),Err(checked_payload::Error::Authentication(_))));
    let mut rebound=m.clone();rebound["chunks"][0]["binding"]["start_ms"]=json!("11");
    let rebound=frame(&sign(&rebound,&leaf,"egressio-evidence-manifest-v2"),&c,&body);
    assert!(matches!(checked_payload::validate_candidate(&[&rebound],&trust,&expected,&r),Err(checked_payload::Error::Crypto(Error::Decrypt))));
    // Even an authenticated body digest cannot replace successful AEAD verification.
    let mut corrupt=body;*corrupt.last_mut().unwrap()^=1;
    m["chunks"][0]["sha256"]=json!(URL_SAFE_NO_PAD.encode(Sha256::digest(&corrupt)));
    let signed_bad=frame(&sign(&m,&leaf,"egressio-evidence-manifest-v2"),&c,&corrupt);
    assert!(matches!(checked_payload::validate_candidate(&[&signed_bad],&trust,&expected,&r),Err(checked_payload::Error::Crypto(_))));
}

#[test]
fn signed_hybrid_enrollment_challenge(){
    let root=signer();let leaf=signer();let rk=kid(&root);
    let trust=CandidateTrust::from_independent_hybrid_root(&encode(&jwk(&root)),&rk,&status(&root,PROFILE,"egressio-evidence-status-v2"),1).unwrap();
    let r=Recipient::generate("test-tenant").unwrap();let k=r.kid();
    let wanted=ExpectedEnrollment{tenant:"test-tenant",site:"shop.example.invalid:8443",enrollment_id:"test-enrollment",recipient_kid:&k};
    let mut ch=json!({"profile":PROFILE,"issuer":"test-issuer","issued_ms":"40","expires_ms":"90","tenant":"test-tenant",
        "recipient_kid":URL_SAFE_NO_PAD.encode(k),"challenge_id":"test-challenge","enrollment_id":"test-enrollment"});
    let answer=[7u8;32];let body=seal(&r,&answer,&encode(&ch),Purpose::Challenge);
    ch["enc"]=json!(URL_SAFE_NO_PAD.encode(&body[..ENCAP_BYTES]));ch["ciphertext"]=json!(URL_SAFE_NO_PAD.encode(&body[ENCAP_BYTES..]));
    let c=cert(&root,&leaf,"recipient-challenge");let signed=sign(&ch,&leaf,"egressio-evidence-challenge-v2");
    let wrapper=encode(&json!({"certificate":String::from_utf8(c.clone()).unwrap(),"challenge":String::from_utf8(signed.clone()).unwrap()}));
    let response=r.answer_challenge(&trust,&wanted,&wrapper,50).unwrap();
    let value:Value=serde_json::from_str(&response).unwrap();
    assert_eq!(value["answer"],json!(URL_SAFE_NO_PAD.encode(answer)));
    assert_eq!(value["profile"],json!(PROFILE));
    assert_eq!(r.answer_challenge(&trust,&wanted,&wrapper,90).err(),Some(Error::Authentication(egressio_evidence::signature_verification::Error::Validity)));
    let wrong=ExpectedEnrollment{site:"elsewhere.invalid",..wanted};
    assert_eq!(r.answer_challenge(&trust,&wrong,&wrapper,50).err(),Some(Error::Authentication(egressio_evidence::signature_verification::Error::Scope)));
    assert!(trust.verify_challenge(&c,&signed,&wanted,50).is_err());
    use egressio_evidence::signature_verification::Error as AuthError;
    let wanted=ExpectedEnrollment{site:"shop.example.invalid:8443",..wrong};
    let make=|claims:&Value,cert:&[u8]|encode(&json!({"certificate":std::str::from_utf8(cert).unwrap(),
        "challenge":String::from_utf8(sign(claims,&leaf,"egressio-evidence-challenge-v2")).unwrap()}));
    let mut too_long=ch.clone();too_long["expires_ms"]=json!("600041");
    assert_eq!(r.answer_challenge(&trust,&wanted,&make(&too_long,&c),50).err(),Some(Error::Authentication(AuthError::Validity)));
    let revoked=sign(&json!({"profile":PROFILE,"root_kid":URL_SAFE_NO_PAD.encode(rk),"sequence":"2","issued_ms":"51",
        "revoked_signer_kids":[URL_SAFE_NO_PAD.encode(kid(&leaf))]}),&root,"egressio-evidence-status-v2");
    let revoked=CandidateTrust::from_independent_hybrid_root(&encode(&jwk(&root)),&rk,&revoked,2).unwrap();
    assert_eq!(r.answer_challenge(&revoked,&wanted,&wrapper,50).err(),Some(Error::Authentication(AuthError::RevokedSigner)));
    let outsider=signer();let wrong_cert=cert(&outsider,&leaf,"recipient-challenge");
    assert_eq!(r.answer_challenge(&trust,&wanted,&make(&ch,&wrong_cert),50).err(),Some(Error::Authentication(AuthError::KeyId)));
}
