//! Hybrid recipient and bounded encrypted seed-file qualification.
//! Not linked to the distributed client. No public raw decryption API.
//! Synthetic qualification only; real-data imports remain disabled.
pub mod checked_payload;
use age::secrecy::SecretString;
use base64::{Engine as _, engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD}};
use hpke::{Deserializable, Serializable, Kem as KemTrait, kem::XWingRejectNonContrib};
use rand_core::{OsRng, TryRngCore};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use zeroize::Zeroizing;

type Kem = XWingRejectNonContrib;
pub const PROFILE: &str = "egressio-evidence-v2";
pub const MAGIC: &[u8; 8] = b"EGRESS02";
pub const KEM_ID: u16 = 0x647a;
pub const KDF_ID: u16 = 0x0001;
pub const AEAD_ID: u16 = 0x0003;
pub const PUBLIC_BYTES: usize = 1216;
pub const ENCAP_BYTES: usize = 1120;
pub const TAG_BYTES: usize = 16;
pub const CHUNK_OVERHEAD: usize = ENCAP_BYTES + TAG_BYTES;
pub const MAX_BODY: usize = 8 * 1024 * 1024 + CHUNK_OVERHEAD;
pub const CHALLENGE_BODY_BYTES: usize = CHUNK_OVERHEAD + 32;
const MAX_FILE: usize = 16 * 1024;
const MAX_PLAINTEXT: usize = 4 * 1024;
const MIN_WORK: u8 = 17;
const MAX_WORK: u8 = 18;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Tenant,
    Random,
    Key,
    Header,
    WorkFactor,
    Limit,
    Encrypt,
    Decrypt,
    Payload,
    Authentication(egressio_evidence::signature_verification::Error),
}

/// Not Clone or Debug. Owns the serialized private key in a zeroizing
/// buffer. This is best-effort erasure, not a guarantee about library,
/// compiler, OS, or allocator copies.
pub struct Recipient {
    tenant: String,
    secret: Zeroizing<[u8; 32]>,
    public: [u8; PUBLIC_BYTES],
}

fn valid_tenant(tenant: &str) -> bool {
    !tenant.is_empty() && tenant.len() <= 128
        && tenant.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

impl Recipient {
    pub fn generate(tenant: &str) -> Result<Self, Error> {
        if !valid_tenant(tenant) { return Err(Error::Tenant); }
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(seed.as_mut()).map_err(|_| Error::Random)?;
        // X-Wing serialized decapsulation seed, not HPKE DeriveKeyPair IKM.
        Self::from_secret(tenant, seed)
    }

    fn from_secret(tenant: &str, secret: Zeroizing<[u8; 32]>) -> Result<Self, Error> {
        if !valid_tenant(tenant) { return Err(Error::Tenant); }
        let sk = <Kem as KemTrait>::PrivateKey::from_bytes(secret.as_ref()).map_err(|_| Error::Key)?;
        let mut public = [0; PUBLIC_BYTES];
        public.copy_from_slice(&Kem::sk_to_pk(&sk).to_bytes());
        Ok(Self { tenant: tenant.to_owned(), secret, public })
    }

    pub fn public_key(&self) -> String {
        format!(r#"{{"kem":"X-Wing","pk":"{}"}}"#, URL_SAFE_NO_PAD.encode(self.public))
    }

    pub fn kid(&self) -> [u8; 32] {
        Sha256::digest(self.public_key().as_bytes()).into()
    }

    pub fn tenant(&self) -> &str { &self.tenant }

    /// The candidate accepts only the proposed real work factors.
    pub fn protect(&self, passphrase: SecretString, work: u8) -> Result<Vec<u8>, Error> {
        self.protect_with_bounds(passphrase, work, MIN_WORK, MAX_WORK)
    }

    pub fn unlock(file: &[u8], tenant: &str, passphrase: SecretString) -> Result<Self, Error> {
        Self::unlock_with_bounds(file, tenant, passphrase, MIN_WORK, MAX_WORK)
    }

    // Private primitive. Callers must authenticate the v2 descriptor or challenge first.
    fn open_domain(&self, body: &[u8], aad: &[u8], purpose: Purpose) -> Result<Zeroizing<Vec<u8>>, Error> {
        use hpke::{aead::{AeadTag, ChaCha20Poly1305}, inout::InOutBuf, kdf::HkdfSha256, OpModeR};
        if !body_length_valid(body.len(), purpose) { return Err(Error::Limit); }
        let (enc, ct) = body.split_at(ENCAP_BYTES);
        // Reject noncanonical X25519 encodings in the fixed suffix. The
        // library implements the KEM combiner and ML-KEM implicit rejection.
        if !canonical_x25519(&enc[ENCAP_BYTES - 32..]) { return Err(Error::Key); }
        let sk = <Kem as KemTrait>::PrivateKey::from_bytes(&self.secret[..]).map_err(|_| Error::Key)?;
        let enc = <Kem as KemTrait>::EncappedKey::from_bytes(enc).map_err(|_| Error::Key)?;
        let mut ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeR::Base, &sk, &enc, purpose.info()
        ).map_err(|_| Error::Decrypt)?;
        let (ciphertext, tag) = ct.split_at(ct.len() - TAG_BYTES);
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        let tag = AeadTag::<ChaCha20Poly1305>::from_bytes(tag).map_err(|_| Error::Decrypt)?;
        ctx.open_inout_detached(InOutBuf::from(plaintext.as_mut_slice()), aad, &tag)
            .map_err(|_| Error::Decrypt)?;
        Ok(plaintext)
    }

    fn open_chunk(&self, body:&[u8], aad:&[u8])->Result<Zeroizing<Vec<u8>>,Error>{
        self.open_domain(body,aad,Purpose::Chunk)
    }

    /// Candidate challenge response, only after signature/purpose checks.
    /// No generic plaintext returned; submit manually to the authenticated
    /// console. The server alone can activate an enrollment.
    pub fn answer_challenge(
        &self, trust: &egressio_evidence::signature_verification::CandidateTrust,
        expected: &egressio_evidence::signature_verification::ExpectedEnrollment<'_>,
        wrapper: &[u8], now_ms: u64,
    ) -> Result<Zeroizing<String>, Error> {
        if wrapper.len() > 32 * 1024 { return Err(Error::Limit); }
        // Exact JCS wrapper with two unescaped ASCII compact JWS strings.
        // The general JSON string cap is 4 KiB, not the wrapper's 32 KiB.
        let text=std::str::from_utf8(wrapper).map_err(|_| Error::Payload)?;
        let text=text.strip_prefix(r#"{"certificate":""#).ok_or(Error::Payload)?;
        let (certificate,challenge)=text.split_once(r#"","challenge":""#).ok_or(Error::Payload)?;
        let challenge=challenge.strip_suffix(r#""}"#).ok_or(Error::Payload)?;
        let jws=|s:&str|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.'));
        if !jws(certificate)||!jws(challenge){return Err(Error::Payload);}
        if certificate.len()>16*1024{return Err(Error::Limit);}
        let checked = trust.verify_hybrid_challenge(certificate.as_bytes(),challenge.as_bytes(),expected,now_ms)
            .map_err(Error::Authentication)?;
        if checked.tenant() != self.tenant || checked.recipient_kid() != &self.kid() {
            return Err(Error::Key);
        }
        let mut body = [0u8;CHALLENGE_BODY_BYTES];
        body[..ENCAP_BYTES].copy_from_slice(checked.enc());
        body[ENCAP_BYTES..].copy_from_slice(checked.ciphertext());
        let answer = self.open_domain(&body, checked.aad(), Purpose::Challenge)?;
        if answer.len() != 32 { return Err(Error::Payload); }
        // Every identifier has already passed the strict ASCII ID grammar.
        // Canonical sorted keys; do not materialize the answer in a JSON tree.
        let mut response = Zeroizing::new(String::with_capacity(1024));
        response.push_str(r#"{"answer":""#);
        URL_SAFE_NO_PAD.encode_string(answer.as_slice(), &mut *response);
        response.push_str(&format!(r#"","challenge_id":"{}","enrollment_id":"{}","profile":"egressio-evidence-v2","recipient_kid":"{}","tenant":"{}"}}"#,
            checked.challenge_id(), checked.enrollment_id(), URL_SAFE_NO_PAD.encode(self.kid()), self.tenant));
        Ok(response)
    }

    fn encode_plaintext(&self) -> Zeroizing<String> {
        // Exact canonical field order. Only the secret string is sensitive;
        // append it directly to the wiping buffer without a JSON Value.
        let mut out = Zeroizing::new(String::with_capacity(MAX_PLAINTEXT));
        out.push_str(r#"{"key_type":"recipient-xwing","profile":"egressio-evidence-v2","public_key":"#);
        out.push_str(&self.public_key());
        out.push_str(r#","secret":""#);
        URL_SAFE_NO_PAD.encode_string(&self.secret[..], &mut *out);
        out.push_str(r#"","tenant":""#);
        out.push_str(&self.tenant);
        out.push_str(r#""}"#);
        out
    }

    fn parse_plaintext(bytes: &[u8], tenant: &str) -> Result<Self, Error> {
        if !valid_tenant(tenant) { return Err(Error::Tenant); }
        if bytes.len() > MAX_PLAINTEXT { return Err(Error::Limit); }
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Payload)?;
        let rest = text.strip_prefix(r#"{"key_type":"recipient-xwing","profile":"egressio-evidence-v2","public_key":{"kem":"X-Wing","pk":""#)
            .ok_or(Error::Payload)?;
        let (x, rest) = rest.split_once(r#""},"secret":""#).ok_or(Error::Payload)?;
        let (secret, rest) = rest.split_once(r#"","tenant":""#).ok_or(Error::Payload)?;
        let declared_tenant = rest.strip_suffix(r#""}"#).ok_or(Error::Payload)?;
        if !valid_tenant(declared_tenant) { return Err(Error::Payload); }
        if declared_tenant != tenant { return Err(Error::Tenant); }
        if x.len() != (PUBLIC_BYTES * 8).div_ceil(6) || secret.len() != 43 { return Err(Error::Payload); }
        // Decode into an owned wiping buffer, including the decoder's
        // rounded-up capacity. Re-encoding below verifies canonical bytes.
        let mut decoded = Zeroizing::new([0u8; 33]);
        let n = URL_SAFE_NO_PAD.decode_slice(secret, decoded.as_mut()).map_err(|_| Error::Payload)?;
        if n != 32 { return Err(Error::Payload); }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&decoded[..32]);
        let recipient = Self::from_secret(tenant, key)?;
        // Includes public/private correspondence, canonical base64 and
        // rejection of duplicate/extra fields or alternate encodings.
        if recipient.encode_plaintext().as_bytes() != bytes { return Err(Error::Payload); }
        Ok(recipient)
    }

    fn protect_with_bounds(&self, passphrase: SecretString, work: u8, min: u8, max: u8)
        -> Result<Vec<u8>, Error>
    {
        if !(min..=max).contains(&work) { return Err(Error::WorkFactor); }
        let mut recipient = age::scrypt::Recipient::new(passphrase);
        recipient.set_work_factor(work);
        let encryptor = age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .map_err(|_| Error::Encrypt)?;
        let mut encrypted = Vec::new();
        let mut writer = encryptor.wrap_output(&mut encrypted).map_err(|_| Error::Encrypt)?;
        writer.write_all(self.encode_plaintext().as_bytes()).map_err(|_| Error::Encrypt)?;
        writer.finish().map_err(|_| Error::Encrypt)?;
        check_header(&encrypted, min, max)?;
        Ok(encrypted)
    }

    fn unlock_with_bounds(file: &[u8], tenant: &str, passphrase: SecretString, min: u8, max: u8)
        -> Result<Self, Error>
    {
        if !valid_tenant(tenant) { return Err(Error::Tenant); }
        // Strict bounded header admission BEFORE any expensive KDF.
        check_header(file, min, max)?;
        let d = age::Decryptor::new(file).map_err(|_| Error::Header)?;
        if !d.is_scrypt() { return Err(Error::Header); }
        let mut identity = age::scrypt::Identity::new(passphrase);
        identity.set_max_work_factor(max);
        let mut reader = d.decrypt(std::iter::once(&identity as &dyn age::Identity)).map_err(|_| Error::Decrypt)?;
        // Preallocate once so growing plaintext does not leave old heap
        // allocations. Read through authenticated EOF, at most cap + 1.
        let mut plain = Zeroizing::new(Vec::with_capacity(MAX_PLAINTEXT + 1));
        reader.by_ref().take((MAX_PLAINTEXT + 1) as u64).read_to_end(&mut plain)
            .map_err(|_| Error::Decrypt)?;
        if plain.len() > MAX_PLAINTEXT { return Err(Error::Limit); }
        Self::parse_plaintext(&plain, tenant)
    }
}

fn base64_len(s: &[u8], bytes: usize) -> bool {
    if s.len() != (bytes * 8).div_ceil(6) { return false; }
    match STANDARD_NO_PAD.decode(s) {
        Ok(v) => v.len() == bytes && STANDARD_NO_PAD.encode(v).as_bytes() == s,
        Err(_) => false,
    }
}

/// Admit exactly the binary age-v1 header produced by a single scrypt
/// recipient. No armor, mixed stanza, wrapped body or arbitrary work.
fn check_header(file: &[u8], min: u8, max: u8) -> Result<(), Error> {
    if file.len() > MAX_FILE { return Err(Error::Limit); }
    let mut lines = file.splitn(5, |b| *b == b'\n');
    if lines.next() != Some(&b"age-encryption.org/v1"[..]) { return Err(Error::Header); }
    let stanza = lines.next().ok_or(Error::Header)?;
    let mut args = stanza.split(|b| *b == b' ');
    if args.next() != Some(&b"->"[..]) || args.next() != Some(&b"scrypt"[..]) {
        return Err(Error::Header);
    }
    let salt = args.next().ok_or(Error::Header)?;
    let work = args.next().ok_or(Error::Header)?;
    if args.next().is_some() || !base64_len(salt, 16) { return Err(Error::Header); }
    let work = std::str::from_utf8(work).map_err(|_| Error::WorkFactor)?;
    let value: u8 = work.parse().map_err(|_| Error::WorkFactor)?;
    if value.to_string() != work || !(min..=max).contains(&value) { return Err(Error::WorkFactor); }
    if !base64_len(lines.next().ok_or(Error::Header)?, 32) { return Err(Error::Header); }
    let mac = lines.next().ok_or(Error::Header)?.strip_prefix(b"--- ").ok_or(Error::Header)?;
    if !base64_len(mac, 32) { return Err(Error::Header); }
    // age nonce and at least one authenticated stream tag.
    if lines.next().ok_or(Error::Header)?.len() < 32 { return Err(Error::Header); }
    Ok(())
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose { Chunk, Challenge }
impl Purpose {
    pub fn info(self) -> &'static [u8] {
        match self {
            Self::Chunk => b"egressio-evidence-v2/chunk",
            Self::Challenge => b"egressio-evidence-v2/recipient-challenge",
        }
    }
}
pub fn body_length_valid(len: usize, purpose: Purpose) -> bool {
    match purpose {
        Purpose::Chunk => (CHUNK_OVERHEAD + 1..=MAX_BODY).contains(&len),
        Purpose::Challenge => len == CHALLENGE_BODY_BYTES,
    }
}
pub fn canonical_x25519(bytes: &[u8]) -> bool {
    if bytes.len() != 32 { return false; }
    let mut prime = [0xffu8; 32];
    prime[0] = 0xed;
    prime[31] = 0x7f;
    bytes.iter().rev().cmp(prime.iter().rev()).is_lt()
}
/// Strict public object shape and canonical serialized bytes, before
/// handing the complete key to the KEM library. This does not prove
/// possession or validate a certificate.
pub fn parse_public_key(wire: &[u8]) -> Result<[u8; PUBLIC_BYTES], Error> {
    let text = std::str::from_utf8(wire).map_err(|_| Error::Payload)?;
    let b64 = text.strip_prefix(r#"{"kem":"X-Wing","pk":""#)
        .and_then(|v| v.strip_suffix(r#""}"#)).ok_or(Error::Payload)?;
    if b64.len() != (PUBLIC_BYTES * 8).div_ceil(6) { return Err(Error::Key); }
    let bytes = URL_SAFE_NO_PAD.decode(b64).map_err(|_| Error::Key)?;
    let public: [u8; PUBLIC_BYTES] = bytes.try_into().map_err(|_| Error::Key)?;
    if URL_SAFE_NO_PAD.encode(public) != b64 || !canonical_x25519(&public[PUBLIC_BYTES-32..]) {
        return Err(Error::Key);
    }
    <Kem as KemTrait>::PublicKey::from_bytes(&public).map_err(|_| Error::Key)?;
    Ok(public)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::{aead::ChaCha20Poly1305, kdf::HkdfSha256, OpModeS};
    fn pass() -> SecretString { SecretString::from("fictional-test-passphrase".to_owned()) }
    fn seal(r: &Recipient, plaintext: &[u8], aad: &[u8], purpose: Purpose) -> Vec<u8> {
        let pk = <Kem as KemTrait>::PublicKey::from_bytes(&r.public).unwrap();
        let (enc, mut ctx) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeS::Base, &pk, purpose.info()
        ).unwrap();
        let mut body = enc.to_bytes().to_vec();
        body.extend(ctx.seal(plaintext, aad).unwrap());
        body
    }

    #[test]
    fn exact_suite_sizes_and_distinct_public_key_identity() {
        assert_eq!(Kem::KEM_ID, KEM_ID);
        let r = Recipient::generate("test-tenant").unwrap();
        assert_eq!(parse_public_key(r.public_key().as_bytes()).unwrap(), r.public);
        assert_eq!(r.kid(), <[u8;32]>::from(Sha256::digest(r.public_key().as_bytes())));
        let reloaded = Recipient::parse_plaintext(r.encode_plaintext().as_bytes(), "test-tenant").unwrap();
        assert_eq!(reloaded.kid(), r.kid());
        assert_eq!(reloaded.public, r.public);
        let old = r#"{"crv":"X25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#;
        assert!(parse_public_key(old.as_bytes()).is_err());
        let mut malformed = r.public;
        malformed[0] = 255; malformed[1] = 255;
        let bad = format!(r#"{{"kem":"X-Wing","pk":"{}"}}"#, URL_SAFE_NO_PAD.encode(malformed));
        // Some backends defer ML-KEM public-key validation until encapsulation.
        // Admission plus sealing must never succeed for a noncanonical key.
        if let Ok(bytes) = parse_public_key(bad.as_bytes()) {
            let pk = <Kem as KemTrait>::PublicKey::from_bytes(&bytes).unwrap();
            assert!(hpke::setup_sender::<ChaCha20Poly1305,HkdfSha256,Kem>(
                &OpModeS::Base,&pk,Purpose::Chunk.info()).is_err());
        }
    }

    #[test]
    fn hybrid_chunk_and_challenge_reject_cross_domain_and_tampering() {
        let r = Recipient::generate("test-tenant").unwrap();
        let wrong = Recipient::generate("test-tenant").unwrap();
        let aad = br#"{"profile":"egressio-evidence-v2"}"#;
        let answer = [0x73;32];
        let body = seal(&r, &answer, aad, Purpose::Challenge);
        assert_eq!(body.len(), CHALLENGE_BODY_BYTES);
        assert_eq!(r.open_domain(&body,aad,Purpose::Challenge).unwrap().as_slice(),answer);
        assert!(r.open_domain(&body,aad,Purpose::Chunk).is_err());
        assert!(wrong.open_domain(&body,aad,Purpose::Challenge).is_err());
        assert!(r.open_domain(&body,b"wrong",Purpose::Challenge).is_err());
        let second = seal(&r,&answer,aad,Purpose::Challenge);
        assert_ne!(body,second);
        for at in [0,1088,1119,body.len()-1] {
            let mut bad = body.clone(); bad[at] ^= 1;
            assert!(r.open_domain(&bad,aad,Purpose::Challenge).is_err());
        }
        // Keep the honestly encapsulated ML-KEM ciphertext; replace only
        // the X25519 component. Decapsulation itself must fail, not merely
        // the later AEAD tag. Check both canonical low-order u=0 and u=1.
        for point in [0u8,1]{
            let mut bad=body.clone();
            bad[1088..1120].fill(0);bad[1088]=point;
            let sk=<Kem as KemTrait>::PrivateKey::from_bytes(&r.secret[..]).unwrap();
            let enc=<Kem as KemTrait>::EncappedKey::from_bytes(&bad[..ENCAP_BYTES]).unwrap();
            assert!(hpke::setup_receiver::<ChaCha20Poly1305,HkdfSha256,Kem>(
                &hpke::OpModeR::Base,&sk,&enc,Purpose::Challenge.info()).is_err());
            assert!(r.open_domain(&bad,aad,Purpose::Challenge).is_err());
        }
        let chunk = seal(&r,b"synthetic records-v2",aad,Purpose::Chunk);
        assert_eq!(chunk.len(), CHUNK_OVERHEAD + 20);
        assert_eq!(r.open_domain(&chunk,aad,Purpose::Chunk).unwrap().as_slice(),b"synthetic records-v2");
        assert!(r.open_domain(&[0;80],aad,Purpose::Challenge).is_err());
        assert!(!body_length_valid(CHUNK_OVERHEAD,Purpose::Chunk));
        assert!(body_length_valid(MAX_BODY,Purpose::Chunk));
        assert!(!body_length_valid(MAX_BODY+1,Purpose::Chunk));
    }

    #[test]
    fn hybrid_seed_file_roundtrip_and_legacy_refusal() {
        let r = Recipient::generate("test-tenant").unwrap();
        let file = r.protect_with_bounds(pass(),4,4,4).unwrap();
        assert_eq!(Recipient::unlock(&file,"test-tenant",pass()).err(),Some(Error::WorkFactor));
        let restored = Recipient::unlock_with_bounds(&file,"test-tenant",pass(),4,4).unwrap();
        assert_eq!(restored.kid(),r.kid());
        let body = seal(&r,b"synthetic",b"aad",Purpose::Chunk);
        assert_eq!(restored.open_domain(&body,b"aad",Purpose::Chunk).unwrap().as_slice(),b"synthetic");
        assert!(Recipient::unlock_with_bounds(&file,"other",pass(),4,4).is_err());
        assert!(Recipient::unlock_with_bounds(&file,"test-tenant",SecretString::from("wrong".to_owned()),4,4).is_err());
        let mut tampered=file.clone(); *tampered.last_mut().unwrap() ^= 1;
        assert!(Recipient::unlock_with_bounds(&tampered,"test-tenant",pass(),4,4).is_err());
        let mut trailing=file.clone(); trailing.push(0);
        assert!(Recipient::unlock_with_bounds(&trailing,"test-tenant",pass(),4,4).is_err());
        let legacy = r.encode_plaintext().replace("recipient-xwing","recipient-x25519").replace(PROFILE,"egressio-evidence-v1");
        assert!(Recipient::parse_plaintext(legacy.as_bytes(),"test-tenant").is_err());
    }

    #[test]
    fn header_work_factors_and_extra_stanza_rejected_before_kdf(){
        let salt=STANDARD_NO_PAD.encode([1u8;16]);
        let wrapped=STANDARD_NO_PAD.encode([2u8;32]);
        let mac=STANDARD_NO_PAD.encode([3u8;32]);
        let make=|work:&str,extra:&str|format!("age-encryption.org/v1\n-> scrypt {salt} {work}\n{wrapped}\n{extra}--- {mac}\n{}", "x".repeat(32));
        // These are synthetic header bytes, not authenticated age files.
        for work in ["17","18"]{assert_eq!(check_header(make(work,"").as_bytes(),17,18),Ok(()));}
        for work in ["16","19","017"]{
            let file=make(work,"");
            assert_eq!(check_header(file.as_bytes(),17,18),Err(Error::WorkFactor));
            assert_eq!(Recipient::unlock(file.as_bytes(),"test-tenant",SecretString::from("fictional".to_owned())).err(),Some(Error::WorkFactor));
        }
        let extra=format!("-> scrypt {salt} 17\n{wrapped}\n");
        assert_eq!(check_header(make("17",&extra).as_bytes(),17,18),Err(Error::Header));
    }

}

#[cfg(test)]
mod authenticated_tests;

#[cfg(test)]
mod independent_kats;

use Recipient as WorkflowRecipient;
use Error as WorkflowRecipientError;
pub mod workflow;
pub mod file_workflow;
pub mod workflow_reports;
#[cfg(feature="qualification-demo")]
pub mod qualification_demo;

const WORKFLOW_WIRE_PROFILE:egressio_evidence::wire_profile::WireProfile=egressio_evidence::wire_profile::WireProfile::XWingV2;
