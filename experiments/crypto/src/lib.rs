//! Isolated candidate backend. No production decrypt/export API.
//! Do not use customer secrets in this experiment.

pub mod recipient;
pub mod checked_payload;
#[cfg(test)]
mod tests {
    use age::secrecy::SecretString;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use hpke::{aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256,
        Deserializable, Serializable, Kem as KemTrait, OpModeR, OpModeS};
    use serde_json::Value;
    use std::io::{Read, Write};
    use zeroize::Zeroizing;
    type Kem = X25519HkdfSha256;
    type Aead = ChaCha20Poly1305;
    type Kdf = HkdfSha256;

    fn hex(v: &Value, field: &str) -> Vec<u8> {
        let s = v[field].as_str().unwrap();
        assert_eq!(s.len()%2,0);
        (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()
    }
    fn canonical(v: &Value) -> Vec<u8> {
        fn ordered(v: &Value) -> Value {
            match v {
                Value::Object(m) => {
                    assert!(m.keys().all(|k| k.is_ascii()));
                    let mut keys: Vec<_> = m.iter().collect();
                    keys.sort_by(|(a,_),(b,_)| a.cmp(b));
                    Value::Object(keys.into_iter().map(|(k,v)|(k.clone(),ordered(v))).collect())
                }
                Value::Array(a) => Value::Array(a.iter().map(ordered).collect()),
                _ => v.clone(),
            }
        }
        serde_json::to_vec(&ordered(v)).unwrap()
    }
    fn canonical_x25519(bytes: &[u8]) -> bool {
        if bytes.len()!=32 || bytes[31]&0x80!=0 { return false; }
        let mut p=[0xff;32]; p[0]=0xed; p[31]=0x7f;
        bytes.iter().rev().cmp(p.iter().rev()).is_lt()
    }
    // Private experimental primitive used exclusively with public fixtures.
    // The production adapter must take only an authenticated descriptor and
    // an unlocked recipient bound to that descriptor, never arbitrary AAD.
    fn open_fixture(secret: &[u8], enc: &[u8], ct: &[u8], info: &[u8], aad: &[u8])
        -> Option<Zeroizing<Vec<u8>>> {
        if !canonical_x25519(enc) || ct.len()<16 || ct.len()>8*1024*1024+16 { return None; }
        let sk=<Kem as KemTrait>::PrivateKey::from_bytes(secret).ok()?;
        let enc=<Kem as KemTrait>::EncappedKey::from_bytes(enc).ok()?;
        let mut ctx=hpke::setup_receiver::<Aead,Kdf,Kem>(&OpModeR::Base,&sk,&enc,info).ok()?;
        // Own the buffer before decryption: wipe on both success and error.
        let mut pt=Zeroizing::new(ct[..ct.len()-16].to_vec());
        let tag=hpke::aead::AeadTag::<Aead>::from_bytes(&ct[ct.len()-16..]).ok()?;
        ctx.open_in_place_detached(pt.as_mut_slice(),aad,&tag).ok()?;
        Some(pt)
    }

    #[test]
    fn rfc9180_sequence_zero() {
        let f:Value=serde_json::from_str(include_str!("../../../fixtures/hpke-rfc9180-a2-seq0.json")).unwrap();
        let pt=open_fixture(&hex(&f,"recipient_secret_hex"),&hex(&f,"enc_hex"),
            &hex(&f,"ciphertext_hex"),&hex(&f,"info_hex"),&hex(&f,"aad_hex")).unwrap();
        assert_eq!(pt.as_slice(),hex(&f,"plaintext_hex"));
    }

    #[test]
    fn independent_envelope_and_negative_cases() {
        let f:Value=serde_json::from_str(include_str!("../../../fixtures/synthetic-envelope-v1.json")).unwrap();
        let sk=hex(&f,"recipient_secret_hex");
        let body=URL_SAFE_NO_PAD.decode(f["chunk_body_b64"].as_str().unwrap()).unwrap();
        let (enc,ct)=body.split_at(32);
        let aad=canonical(&f["binding"]);
        let info=b"egressio-evidence-v1/chunk";
        let pt=open_fixture(&sk,enc,ct,info,&aad).unwrap();
        assert_eq!(pt.as_slice(),canonical(&f["payload"]));
        assert!(open_fixture(&[0x47;32],enc,ct,info,&aad).is_none());
        assert!(open_fixture(&sk,enc,ct,b"egressio-evidence-v1/recipient-challenge",&aad).is_none());
        let mut wrong_aad=aad.clone();wrong_aad.push(b' ');
        assert!(open_fixture(&sk,enc,ct,info,&wrong_aad).is_none());
        let mut wrong_ct=ct.to_vec();wrong_ct[0]^=1;
        assert!(open_fixture(&sk,enc,&wrong_ct,info,&aad).is_none());
        // Directly exercise rejection during setup, not merely a wrong tag.
        let key=<Kem as KemTrait>::PrivateKey::from_bytes(&sk).unwrap();
        for low_order in [[0;32], {let mut a=[0;32];a[0]=1;a}] {
            let enc=<Kem as KemTrait>::EncappedKey::from_bytes(&low_order).unwrap();
            assert!(hpke::setup_receiver::<Aead,Kdf,Kem>(&OpModeR::Base,&key,&enc,info).is_err());
        }
        let mut noncanonical=[0xff;32]; noncanonical[31]=0x7f;
        assert!(!canonical_x25519(&noncanonical));
    }

    #[test]
    fn fresh_recipient_and_domain_separated_challenge() {
        // Seed the library-compatible RNG from the OS for this experiment.
        use rand_core::{OsRng, TryRngCore};
        let mut seed=Zeroizing::new([0u8;32]);
        OsRng.try_fill_bytes(seed.as_mut()).unwrap();
        let (sk,pk)=Kem::derive_keypair(seed.as_ref());
        // Recipient generation is independently randomized. Use an OS RNG
        // via unwrap_err adapter only in this test, not a production path.
        let mut rng=OsRng.unwrap_err();
        let info=b"egressio-evidence-v1/recipient-challenge";
        let aad=br#"{"fixture":"challenge"}"#;
        let (enc,mut sender)=hpke::setup_sender::<Aead,Kdf,Kem,_>(&OpModeS::Base,&pk,info,&mut rng).unwrap();
        let answer=[0x55;32];
        let ct=sender.seal(&answer,aad).unwrap();
        let serialized=Zeroizing::new(sk.to_bytes().to_vec());
        assert_eq!(open_fixture(&serialized,&enc.to_bytes(),&ct,info,aad).unwrap().as_slice(),answer);
        assert!(open_fixture(&serialized,&enc.to_bytes(),&ct,b"egressio-evidence-v1/chunk",aad).is_none());
    }

    #[test]
    fn age_scrypt_roundtrip_and_work_limit() {
        // Deliberately tiny test work factor; NOT a permitted customer key
        // file. The proposed real profile still requires qualification of
        // the 17–18 work factor and a bounded strict header parser.
        let pass=||SecretString::from("public-test-passphrase".to_owned());
        let mut recipient=age::scrypt::Recipient::new(pass());
        recipient.set_work_factor(4);
        let encryptor=age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient)).unwrap();
        let mut encrypted=Vec::new();
        let mut w=encryptor.wrap_output(&mut encrypted).unwrap();
        let plain=b"public synthetic private-key bytes";
        w.write_all(plain).unwrap();w.finish().unwrap();
        let read=|max, passphrase:SecretString| -> Result<Zeroizing<Vec<u8>>,String> {
            let d=age::Decryptor::new(encrypted.as_slice()).map_err(|_|"header")?;
            if !d.is_scrypt(){return Err("not scrypt".into());}
            let mut identity=age::scrypt::Identity::new(passphrase);
            identity.set_max_work_factor(max);
            let mut r=d.decrypt(std::iter::once(&identity as &dyn age::Identity)).map_err(|_|"decrypt")?;
            let mut out=Zeroizing::new(Vec::new());
            r.by_ref().take(2049).read_to_end(&mut out).map_err(|_|"read")?;
            if out.len()>2048{return Err("limit".into());}
            Ok(out)
        };
        assert_eq!(read(4,pass()).unwrap().as_slice(),plain);
        assert!(read(3,pass()).is_err());
        assert!(read(4,SecretString::from("wrong".to_owned())).is_err());
    }
}

pub mod workflow;

pub mod workflow_reports;

pub mod file_workflow;

#[cfg(feature="qualification-demo")]
pub mod qualification_demo;

use recipient::{Recipient as WorkflowRecipient,Error as WorkflowRecipientError};

const WORKFLOW_WIRE_PROFILE:egressio_evidence::wire_profile::WireProfile=egressio_evidence::wire_profile::WireProfile::ClassicalDraft;
