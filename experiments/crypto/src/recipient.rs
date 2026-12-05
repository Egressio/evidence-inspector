//! Isolated, unapproved recipient-key candidate. Never link to the
//! distributed client until the backend and secret lifecycle are qualified.
use age::secrecy::SecretString;
use base64::{Engine as _, engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD}};
use hpke::{Deserializable, Serializable, Kem as KemTrait, kem::X25519HkdfSha256};
use rand_core::{OsRng, TryRngCore};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use zeroize::Zeroizing;

type Kem = X25519HkdfSha256;
const MAX_FILE: usize = 16 * 1024;
const MAX_PLAINTEXT: usize = 2 * 1024;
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
    public: [u8; 32],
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
        let (sk, _) = Kem::derive_keypair(seed.as_ref());
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(&sk.to_bytes());
        Self::from_secret(tenant, secret)
    }

    fn from_secret(tenant: &str, secret: Zeroizing<[u8; 32]>) -> Result<Self, Error> {
        if !valid_tenant(tenant) { return Err(Error::Tenant); }
        let sk = <Kem as KemTrait>::PrivateKey::from_bytes(secret.as_ref()).map_err(|_| Error::Key)?;
        let mut public = [0; 32];
        public.copy_from_slice(&Kem::sk_to_pk(&sk).to_bytes());
        Ok(Self { tenant: tenant.to_owned(), secret, public })
    }

    pub fn public_jwk(&self) -> String {
        format!(r#"{{"crv":"X25519","kty":"OKP","x":"{}"}}"#, URL_SAFE_NO_PAD.encode(self.public))
    }

    pub fn kid(&self) -> [u8; 32] {
        Sha256::digest(self.public_jwk().as_bytes()).into()
    }

    pub fn tenant(&self) -> &str { &self.tenant }

    /// The candidate accepts only the proposed real work factors.
    pub fn protect(&self, passphrase: SecretString, work: u8) -> Result<Vec<u8>, Error> {
        self.protect_with_bounds(passphrase, work, MIN_WORK, MAX_WORK)
    }

    pub fn unlock(file: &[u8], tenant: &str, passphrase: SecretString) -> Result<Self, Error> {
        Self::unlock_with_bounds(file, tenant, passphrase, MIN_WORK, MAX_WORK)
    }

    // Internal only. The caller must first check the signed descriptor
    // and recipient binding. No generic decryption command or public bytes.
    pub(crate) fn open_chunk(&self, body: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.open_domain(body, aad, b"egressio-evidence-v1/chunk")
    }

    fn open_domain(&self, body: &[u8], aad: &[u8], info: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        use hpke::{aead::{AeadTag, ChaCha20Poly1305}, kdf::HkdfSha256, OpModeR};
        const MAX_BODY: usize = 8 * 1024 * 1024 + 48;
        if !(49..=MAX_BODY).contains(&body.len()) { return Err(Error::Limit); }
        let (enc, ct) = body.split_at(32);
        let mut prime = [0xffu8; 32];
        prime[0] = 0xed;
        prime[31] = 0x7f;
        if enc.iter().rev().cmp(prime.iter().rev()).is_ge() { return Err(Error::Key); }
        let sk = <Kem as KemTrait>::PrivateKey::from_bytes(self.secret.as_ref()).map_err(|_| Error::Key)?;
        let enc = <Kem as KemTrait>::EncappedKey::from_bytes(enc).map_err(|_| Error::Key)?;
        let mut ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeR::Base, &sk, &enc, info
        ).map_err(|_| Error::Decrypt)?;
        let (ciphertext, tag) = ct.split_at(ct.len() - 16);
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        let tag = AeadTag::<ChaCha20Poly1305>::from_bytes(tag).map_err(|_| Error::Decrypt)?;
        ctx.open_in_place_detached(plaintext.as_mut_slice(), aad, &tag).map_err(|_| Error::Decrypt)?;
        Ok(plaintext)
    }

    /// Persist only the encrypted key file, without replacing an existing
    /// path. The destination directory and ancestors must be user-controlled.
    /// No password or plaintext is written to the filesystem.
    pub fn save_new(&self, path: &std::path::Path, passphrase: SecretString, work: u8)
        -> Result<egressio_evidence::demo_reports::Durability, Error>
    {
        let encrypted = self.protect(passphrase, work)?;
        egressio_evidence::demo_reports::write_new_bytes(&encrypted, path).map_err(|_| Error::Encrypt)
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
        let checked = trust.verify_challenge(certificate.as_bytes(),challenge.as_bytes(),expected,now_ms)
            .map_err(Error::Authentication)?;
        if checked.tenant() != self.tenant || checked.recipient_kid() != &self.kid() {
            return Err(Error::Key);
        }
        let mut body = [0u8;80];
        body[..32].copy_from_slice(checked.enc());
        body[32..].copy_from_slice(checked.ciphertext());
        let answer = self.open_domain(&body, checked.aad(), b"egressio-evidence-v1/recipient-challenge")?;
        if answer.len() != 32 { return Err(Error::Payload); }
        // Every identifier has already passed the strict ASCII ID grammar.
        // Canonical sorted keys; do not materialize the answer in a JSON tree.
        let mut response = Zeroizing::new(String::with_capacity(1024));
        response.push_str(r#"{"answer":""#);
        URL_SAFE_NO_PAD.encode_string(answer.as_slice(), &mut *response);
        response.push_str(&format!(r#"","challenge_id":"{}","enrollment_id":"{}","profile":"egressio-evidence-v1","recipient_kid":"{}","tenant":"{}"}}"#,
            checked.challenge_id(), checked.enrollment_id(), URL_SAFE_NO_PAD.encode(self.kid()), self.tenant));
        Ok(response)
    }

    fn encode_plaintext(&self) -> Zeroizing<String> {
        // Exact canonical field order. Only the secret string is sensitive;
        // append it directly to the wiping buffer without a JSON Value.
        let mut out = Zeroizing::new(String::with_capacity(MAX_PLAINTEXT));
        out.push_str(r#"{"key_type":"recipient-x25519","profile":"egressio-evidence-v1","public_jwk":"#);
        out.push_str(&self.public_jwk());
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
        let rest = text.strip_prefix(r#"{"key_type":"recipient-x25519","profile":"egressio-evidence-v1","public_jwk":{"crv":"X25519","kty":"OKP","x":""#)
            .ok_or(Error::Payload)?;
        let (x, rest) = rest.split_once(r#""},"secret":""#).ok_or(Error::Payload)?;
        let (secret, rest) = rest.split_once(r#"","tenant":""#).ok_or(Error::Payload)?;
        let declared_tenant = rest.strip_suffix(r#""}"#).ok_or(Error::Payload)?;
        if !valid_tenant(declared_tenant) { return Err(Error::Payload); }
        if declared_tenant != tenant { return Err(Error::Tenant); }
        if x.len() != 43 || secret.len() != 43 { return Err(Error::Payload); }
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

#[cfg(test)]
mod tests {
    use super::*;
    fn pass() -> SecretString { SecretString::from("public-test-passphrase".to_owned()) }

    #[test]
    fn exact_key_payload_and_thumbprint_match_independent_fixture() {
        let f: serde_json::Value = serde_json::from_str(include_str!("../../../fixtures/synthetic-envelope-v1.json")).unwrap();
        let hex = f["recipient_secret_hex"].as_str().unwrap();
        let key = Zeroizing::new(std::array::from_fn(|i| u8::from_str_radix(&hex[2*i..2*i+2],16).unwrap()));
        let r = Recipient::from_secret("test-tenant", key).unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&r.public_jwk()).unwrap(), f["recipient_jwk"]);
        assert_eq!(URL_SAFE_NO_PAD.encode(r.kid()), f["binding"]["recipient_kid"].as_str().unwrap());
        let plain = r.encode_plaintext();
        let restored = Recipient::parse_plaintext(plain.as_bytes(), "test-tenant").unwrap();
        assert_eq!(restored.kid(), r.kid());
        assert_eq!(Recipient::parse_plaintext(plain.as_bytes(), "other").err(), Some(Error::Tenant));
        let duplicate=plain.replace(r#""tenant":"test-tenant""#,r#""tenant":"test-tenant","tenant":"test-tenant""#);
        assert_eq!(Recipient::parse_plaintext(duplicate.as_bytes(),"test-tenant").err(),Some(Error::Payload));
        // 32 bytes => 43 symbols; the final symbol has two unused bits.
        // Set one unused bit, preserving both the length and the decoded
        // bytes under a permissive decoder. Strict decoding must reject it.
        let canonical=URL_SAFE_NO_PAD.encode(&r.secret[..]);
        let alphabet=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut bad=canonical.as_bytes().to_vec();
        let last=alphabet.iter().position(|&b|b==bad[42]).unwrap();
        assert_eq!(last & 3,0);
        bad[42]=alphabet[last|1];
        let bad=String::from_utf8(bad).unwrap();
        assert_eq!(bad.len(),43);
        use base64::{alphabet,engine::{GeneralPurpose,GeneralPurposeConfig,DecodePaddingMode}};
        let permissive=GeneralPurpose::new(&alphabet::URL_SAFE,GeneralPurposeConfig::new()
            .with_encode_padding(false).with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true));
        assert_eq!(permissive.decode(&bad).unwrap(),r.secret[..]);
        assert!(URL_SAFE_NO_PAD.decode(&bad).is_err());
        let noncanonical=plain.replace(&canonical,&bad);
        assert_eq!(noncanonical.len(),plain.len());
        assert_eq!(Recipient::parse_plaintext(noncanonical.as_bytes(),"test-tenant").err(),Some(Error::Payload));
        let other=Recipient::generate("test-tenant").unwrap();
        let mismatched=plain.replace(&r.public_jwk(),&other.public_jwk());
        assert_eq!(mismatched.len(),plain.len());
        assert_eq!(Recipient::parse_plaintext(mismatched.as_bytes(),"test-tenant").err(),Some(Error::Payload));
        let bad = plain.replace("recipient-x25519", "recipient-x25518");
        assert_eq!(Recipient::parse_plaintext(bad.as_bytes(), "test-tenant").err(), Some(Error::Payload));
    }

    #[test]
    fn encrypted_roundtrip_wrong_passphrase_and_header_rejected() {
        let r = Recipient::generate("test-tenant").unwrap();
        let second = Recipient::generate("test-tenant").unwrap();
        assert_ne!(r.kid(), second.kid());
        // Tiny work factor for CI only, inaccessible through public API.
        let file = r.protect_with_bounds(pass(), 4, 4, 4).unwrap();
        assert_eq!(Recipient::unlock(&file, "test-tenant", pass()).err(), Some(Error::WorkFactor));
        let restored = Recipient::unlock_with_bounds(&file, "test-tenant", pass(), 4, 4).unwrap();
        assert_eq!(restored.kid(), r.kid());
        assert_eq!(Recipient::unlock_with_bounds(&file, "test-tenant", SecretString::from("wrong".to_owned()), 4, 4).err(), Some(Error::Decrypt));
        assert_eq!(Recipient::unlock_with_bounds(&file, "other", pass(), 4, 4).err(), Some(Error::Tenant));
        let mut corrupt = file.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(Recipient::unlock_with_bounds(&corrupt, "test-tenant", pass(), 4, 4).is_err());
        let mut trailing = file.clone();
        trailing.push(0);
        assert!(Recipient::unlock_with_bounds(&trailing, "test-tenant", pass(), 4, 4).is_err());
        assert!(Recipient::unlock_with_bounds(&file[..file.len()-1], "test-tenant", pass(), 4, 4).is_err());
        assert_eq!(check_header(&vec![0; MAX_FILE + 1], 4, 4), Err(Error::Limit));
        let extra = [b"-----BEGIN AGE ENCRYPTED FILE-----\n".as_slice(), file.as_slice()].concat();
        assert_eq!(check_header(&extra, 4, 4), Err(Error::Header));
    }

    #[test]
    fn signed_frame_opens_only_for_bound_recipient_and_valid_body() {
        use crate::checked_payload::{validate_candidate, Error as CheckedError};
        use ed25519_dalek::{Signer, SigningKey};
        use egressio_evidence::signature_verification::{CandidateTrust, ExpectedArtifact, Error as AuthError};
        use serde_json::{json, Value};

        fn fresh_signer() -> SigningKey {
            let mut seed = Zeroizing::new([0u8;32]);
            OsRng.try_fill_bytes(seed.as_mut()).unwrap();
            SigningKey::from_bytes(&seed)
        }
        fn jwk(key: &SigningKey) -> Value {
            json!({"crv":"Ed25519","kty":"OKP","x":URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())})
        }
        fn kid(key: &SigningKey) -> [u8;32] {
            Sha256::digest(serde_json::to_vec(&jwk(key)).unwrap()).into()
        }
        fn sign(v: &Value, key: &SigningKey, typ: &str) -> Vec<u8> {
            let header = json!({"alg":"Ed25519","kid":URL_SAFE_NO_PAD.encode(kid(key)),"typ":typ});
            let input = format!("{}.{}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap()));
            let sig = key.sign(input.as_bytes());
            format!("{}.{}",input,URL_SAFE_NO_PAD.encode(sig.to_bytes())).into_bytes()
        }
        fn claims(wire: &str) -> Value {
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(wire.split('.').nth(1).unwrap()).unwrap()).unwrap()
        }
        // Fresh temporary signing keys, not a bypass for published fixture
        // roots. The published fixture ciphertext is unchanged.
        let root = fresh_signer();
        let signer = fresh_signer();
        let status = sign(&json!({"profile":"egressio-evidence-v1","root_kid":URL_SAFE_NO_PAD.encode(kid(&root)),
            "sequence":"1","issued_ms":"50","revoked_signer_kids":[]}), &root, "egressio-evidence-status-v1");
        let trust = CandidateTrust::from_independent_root(&serde_json::to_vec(&jwk(&root)).unwrap(), &kid(&root), &status, 1).unwrap();
        let f: Value = serde_json::from_str(include_str!("../../../fixtures/synthetic-envelope-v1.json")).unwrap();
        let hex = f["recipient_secret_hex"].as_str().unwrap();
        let secret = Zeroizing::new(std::array::from_fn(|i| u8::from_str_radix(&hex[2*i..2*i+2],16).unwrap()));
        let recipient = Recipient::from_secret("test-tenant", secret).unwrap();
        let recipient_kid = recipient.kid();
        let expected = ExpectedArtifact { tenant:"test-tenant", site:"shop.example.invalid:8443", incident:"test-incident",
            chain:"test-chain", artifact:"test-artifact", capture:"test-capture", scope_id:"test-scope",
            recipient_revision:1, recipient_kid:&recipient_kid };
        let mut cert = claims(f["certificate_jws"].as_str().unwrap());
        cert["public_jwk"] = jwk(&signer);
        cert["subject_kid"] = json!(URL_SAFE_NO_PAD.encode(kid(&signer)));
        let cert = sign(&cert,&root,"egressio-evidence-signer-v1");
        let manifest = claims(f["manifest_jws"].as_str().unwrap());
        let signed = sign(&manifest,&signer,"egressio-evidence-manifest-v1");
        let body = URL_SAFE_NO_PAD.decode(f["chunk_body_b64"].as_str().unwrap()).unwrap();
        let frame = |wire: &[u8], body: &[u8]| {
            let mut bytes = egressio_evidence::evidence_frame::MAGIC.to_vec();
            for field in [wire, cert.as_slice()] {
                bytes.extend_from_slice(&(field.len() as u32).to_be_bytes());
                bytes.extend_from_slice(field);
            }
            bytes.extend_from_slice(&1u32.to_be_bytes());
            bytes.extend_from_slice(&1u64.to_be_bytes());
            bytes.extend_from_slice(&(body.len() as u32).to_be_bytes());
            bytes.extend_from_slice(body);
            bytes
        };
        let valid = frame(&signed,&body);
        let mut rebound=manifest.clone();rebound["chunks"][0]["binding"]["start_ms"]=json!("11");
        let rebound=frame(&sign(&rebound,&signer,"egressio-evidence-manifest-v1"),&body);
        assert_eq!(validate_candidate(&[&rebound],&trust,&expected,&recipient),Err(CheckedError::Crypto(Error::Decrypt)));
        assert_eq!(validate_candidate(&[valid.as_slice();33],&trust,&expected,&recipient),Err(CheckedError::Limit));
        let oversized=vec![0u8;2*1024*1024+1];
        assert_eq!(validate_candidate(&[oversized.as_slice();32],&trust,&expected,&recipient),Err(CheckedError::Limit));
        let other=Recipient::generate("test-tenant").unwrap();
        let mut wrong_kid=manifest.clone();
        let other_kid=URL_SAFE_NO_PAD.encode(other.kid());
        wrong_kid["recipient_kid"]=json!(other_kid);
        wrong_kid["chunks"][0]["binding"]["recipient_kid"]=json!(other_kid);
        let wrong_frame=frame(&sign(&wrong_kid,&signer,"egressio-evidence-manifest-v1"),&body);
        assert_eq!(validate_candidate(&[&wrong_frame],&trust,&expected,&recipient),Err(CheckedError::Authentication(AuthError::ExpectedArtifact)));
        let got = validate_candidate(&[&valid],&trust,&expected,&recipient).unwrap();
        assert_eq!(got.unique_records,1);
        assert_eq!(got.records_with_keys,1);
        // Full candidate path with real keyed BLAKE3 and freshly sealed
        // synthetic CSV values; no producer service or customer data.
        {
            use crate::{workflow,workflow_reports};
            use egressio_evidence::{candidate_matching::{Normalizer,Profile,InvalidCell},
                csv_input::Delimiter,demo_reconciliation::{Kind,Mapping},demo_reports::Format};
            use hpke::{aead::ChaCha20Poly1305,kdf::HkdfSha256,OpModeS};
            struct TestAdapter;
            impl Normalizer for TestAdapter{
                fn supports(&self,p:Profile<'_>)->bool{p.detector=="test-only"&&p.normalization=="test-only"&&p.hash=="test-only"&&p.kind==Kind::Email}
                fn normalize(&self,_:Profile<'_>,cell:&str,out:&mut[u8;254])->Result<usize,InvalidCell>{
                    if !cell.starts_with("demo-")||cell.len()>out.len(){return Err(InvalidCell);}
                    out[..cell.len()].copy_from_slice(cell.as_bytes());Ok(cell.len())
                }
            }
            let mut payload=f["payload"].clone();
            let key:[u8;32]=URL_SAFE_NO_PAD.decode(payload["keys"][0]["value_key"].as_str().unwrap()).unwrap().try_into().unwrap();
            payload["records"][0]["fingerprint"]=json!(URL_SAFE_NO_PAD.encode(&blake3::keyed_hash(&key,b"demo-alice").as_bytes()[..16]));
            let pk=<Kem as KemTrait>::PublicKey::from_bytes(&recipient.public).unwrap();
            let aad=serde_json::to_vec(&payload["binding"]).unwrap();
            let mut rng=OsRng.unwrap_err();
            let (enc,mut sender)=hpke::setup_sender::<ChaCha20Poly1305,HkdfSha256,Kem,_>(&OpModeS::Base,&pk,b"egressio-evidence-v1/chunk",&mut rng).unwrap();
            let ct=sender.seal(&serde_json::to_vec(&payload).unwrap(),&aad).unwrap();
            let mut body2=enc.to_bytes().to_vec();body2.extend(ct);
            let mut claims2=manifest.clone();
            claims2["chunks"][0]["bytes"]=json!(body2.len().to_string());
            claims2["chunks"][0]["sha256"]=json!(URL_SAFE_NO_PAD.encode(Sha256::digest(&body2)));
            let signed2=sign(&claims2,&signer,"egressio-evidence-manifest-v1");
            let full=frame(&signed2,&body2);
            let selection=[full.as_slice()];
            let artifact=workflow::ArtifactInput{frames:&selection,trust:&trust,recipient:&recipient,expected:ExpectedArtifact{
                tenant:expected.tenant,site:expected.site,incident:expected.incident,chain:expected.chain,artifact:expected.artifact,
                capture:expected.capture,scope_id:expected.scope_id,recipient_revision:expected.recipient_revision,recipient_kid:expected.recipient_kid}};
            let run=workflow::reconcile(&[artifact],b"email\ndemo-alice\ndemo-other\n".as_slice(),Delimiter::Comma,&[Mapping{column:0,kind:Kind::Email}],&TestAdapter,||false,|_|{}).unwrap();
            assert_eq!(run.report().unwrap().matches().len(),1);
            // Exercise the real public file entry point, including its
            // actual minimum scrypt work factor; all inputs are fictional.
            {
                use crate::file_workflow::{self,FileArtifact};
                let dir=std::env::temp_dir().join(format!("ei-file-flow-{}-{}",std::process::id(),
                    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
                std::fs::create_dir(&dir).unwrap();
                let proof=dir.join("proof.egress");let key_file=dir.join("recipient.age");let csv_file=dir.join("input.csv");
                std::fs::write(&proof,&full).unwrap();
                std::fs::write(&csv_file,b"email\ndemo-alice\ndemo-other\n").unwrap();
                let frames=[proof];
                let input=||FileArtifact{frames:&frames,key_file:&key_file,passphrase:pass(),trust:&trust,expected};
                let mapping=[Mapping{column:0,kind:Kind::Email}];
                assert!(matches!(file_workflow::reconcile_files(vec![input()],&dir.join("missing.csv"),
                    Delimiter::Comma,&mapping,&TestAdapter,||false,|_|{}),Err(file_workflow::Error::Csv(_))));
                recipient.save_new(&key_file,pass(),17).unwrap();
                let disk=file_workflow::reconcile_files(vec![input()],&csv_file,Delimiter::Comma,&mapping,
                    &TestAdapter,||false,|_|{}).unwrap();
                let report=disk.report().unwrap();
                assert_eq!(report.rows(),2);assert_eq!(report.matches().len(),1);
                assert_eq!(report.matches()[0].row,1);
                assert!(matches!(file_workflow::reconcile_files(vec![input()],&csv_file,Delimiter::Comma,
                    &mapping,&TestAdapter,||true,|_|{}),Err(file_workflow::Error::Cancelled)));
                std::fs::remove_dir_all(&dir).unwrap();
            }
            let csv=workflow_reports::render(&run,Format::Csv).unwrap();
            let json_bytes=workflow_reports::render(&run,Format::Json).unwrap();
            let pdf=workflow_reports::render(&run,Format::Pdf).unwrap();
            assert!(pdf.starts_with(b"%PDF-"));
            assert!(!String::from_utf8_lossy(&csv).contains("demo-alice"));
            let report:Value=serde_json::from_slice(&json_bytes).unwrap();
            assert_eq!(report["matching"]["matched_rows"],1);
            assert_eq!(report["artifacts"][0]["trust"]["status_sequence"],"1");
            assert!(!String::from_utf8_lossy(&json_bytes).contains(payload["keys"][0]["value_key"].as_str().unwrap()));

            // Signed service deletion with no selected historical body:
            // coverage-only, never a successful zero-match CSV result.
            claims2["chunks"][0]["availability"]=json!("deleted");
            let signed3=sign(&claims2,&signer,"egressio-evidence-manifest-v1");
            let mut empty=egressio_evidence::evidence_frame::MAGIC.to_vec();
            for field in [signed3.as_slice(),cert.as_slice()]{
                empty.extend_from_slice(&(field.len() as u32).to_be_bytes());empty.extend_from_slice(field);
            }
            empty.extend_from_slice(&0u32.to_be_bytes());
            let selection=[empty.as_slice()];
            let artifact=workflow::ArtifactInput{frames:&selection,trust:&trust,recipient:&recipient,expected:ExpectedArtifact{
                tenant:expected.tenant,site:expected.site,incident:expected.incident,chain:expected.chain,artifact:expected.artifact,
                capture:expected.capture,scope_id:expected.scope_id,recipient_revision:expected.recipient_revision,recipient_kid:expected.recipient_kid}};
            let run=workflow::reconcile(&[artifact],b"not scanned".as_slice(),Delimiter::Comma,&[Mapping{column:0,kind:Kind::Email}],&TestAdapter,||false,|_|{}).unwrap();
            assert!(run.report().is_none());
            assert!(matches!(workflow_reports::render(&run,Format::Csv),Err(workflow_reports::Error::NoMatchableEvidence)));
            let summary:Value=serde_json::from_slice(&workflow_reports::render(&run,Format::Json).unwrap()).unwrap();
            assert_eq!(summary["status"],"no_matchable_evidence");
            assert!(summary["matching"].is_null());
            // Another selected artifact has a signed unavailable chunk.
            // A zero-match CSV must not conceal that coverage gap.
            claims2["artifact"]=json!("other-artifact");
            claims2["chunks"][0]["binding"]["artifact"]=json!("other-artifact");
            let deleted=sign(&claims2,&signer,"egressio-evidence-manifest-v1");
            let mut unavailable=egressio_evidence::evidence_frame::MAGIC.to_vec();
            for field in [deleted.as_slice(),cert.as_slice()]{
                unavailable.extend_from_slice(&(field.len() as u32).to_be_bytes());unavailable.extend_from_slice(field);
            }
            unavailable.extend_from_slice(&0u32.to_be_bytes());
            let present=[full.as_slice()];let absent=[unavailable.as_slice()];
            let inputs=[workflow::ArtifactInput{frames:&present,trust:&trust,recipient:&recipient,expected},
                workflow::ArtifactInput{frames:&absent,trust:&trust,recipient:&recipient,expected:ExpectedArtifact{artifact:"other-artifact",..expected}}];
            let run=workflow::reconcile(&inputs,b"email\ndemo-other\n".as_slice(),Delimiter::Comma,&[Mapping{column:0,kind:Kind::Email}],&TestAdapter,||false,|_|{}).unwrap();
            assert!(run.partial_coverage());
            assert_eq!(run.report().unwrap().matches().len(),0);
            let summary:Value=serde_json::from_slice(&workflow_reports::render(&run,Format::Json).unwrap()).unwrap();
            assert_eq!(summary["status"],"partial_coverage");
            assert_eq!(summary["matching"]["matched_rows"],0);
            let csv=String::from_utf8(workflow_reports::render(&run,Format::Csv).unwrap()).unwrap();
            assert!(csv.lines().any(|line|line.starts_with("summary,")&&line.ends_with(",partial")));
            assert!(String::from_utf8_lossy(&workflow_reports::render(&run,Format::Pdf).unwrap()).contains("Coverage: partial"));

        }
        let wrong = Recipient::generate("test-tenant").unwrap();
        assert_eq!(validate_candidate(&[&valid],&trust,&expected,&wrong),Err(CheckedError::Recipient));
        let mut bad = valid.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(validate_candidate(&[&valid,&bad],&trust,&expected,&recipient),Err(CheckedError::Authentication(AuthError::BodyDigest)));
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(validate_candidate(&[&trailing],&trust,&expected,&recipient),
            Err(CheckedError::Frame(egressio_evidence::evidence_frame::Kind::TrailingBytes)));
        // A modified ciphertext with a new valid signed digest must still
        // fail the AEAD check, not reach the plaintext parser.
        let mut bad_body = body.clone();
        *bad_body.last_mut().unwrap() ^= 1;
        let mut changed = manifest;
        changed["chunks"][0]["sha256"] = json!(URL_SAFE_NO_PAD.encode(Sha256::digest(&bad_body)));
        let changed = sign(&changed,&signer,"egressio-evidence-manifest-v1");
        let bad_tag = frame(&changed,&bad_body);
        assert_eq!(validate_candidate(&[&bad_tag],&trust,&expected,&recipient),
            Err(CheckedError::Crypto(Error::Decrypt)));
    }


    #[test]
    fn signed_challenge_answer_is_bound_and_expires() {
        use ed25519_dalek::{Signer, SigningKey};
        use egressio_evidence::signature_verification::{CandidateTrust, ExpectedEnrollment, Error as AuthError};
        use hpke::{aead::ChaCha20Poly1305, kdf::HkdfSha256, OpModeS};
        use rand_core::UnwrapErr;
        use serde_json::{json, Value};
        fn key() -> SigningKey {
            let mut seed = Zeroizing::new([0u8;32]);
            OsRng.try_fill_bytes(seed.as_mut()).unwrap();
            SigningKey::from_bytes(&seed)
        }
        fn jwk(k: &SigningKey) -> Value {
            json!({"crv":"Ed25519","kty":"OKP","x":URL_SAFE_NO_PAD.encode(k.verifying_key().as_bytes())})
        }
        fn kid(k: &SigningKey) -> [u8;32] {
            Sha256::digest(serde_json::to_vec(&jwk(k)).unwrap()).into()
        }
        fn sign(v: &Value, k: &SigningKey, typ: &str) -> String {
            let h = json!({"alg":"Ed25519","kid":URL_SAFE_NO_PAD.encode(kid(k)),"typ":typ});
            let input = format!("{}.{}",URL_SAFE_NO_PAD.encode(serde_json::to_vec(&h).unwrap()),URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap()));
            format!("{}.{}",input,URL_SAFE_NO_PAD.encode(k.sign(input.as_bytes()).to_bytes()))
        }
        let root = key();
        let signer = key();
        let status = sign(&json!({"profile":"egressio-evidence-v1","root_kid":URL_SAFE_NO_PAD.encode(kid(&root)),
            "sequence":"1","issued_ms":"50","revoked_signer_kids":[]}),&root,"egressio-evidence-status-v1");
        let trust = CandidateTrust::from_independent_root(&serde_json::to_vec(&jwk(&root)).unwrap(),&kid(&root),status.as_bytes(),1).unwrap();
        let recipient = Recipient::generate("tenant-a").unwrap();
        let recipient_kid = recipient.kid();
        let expected = ExpectedEnrollment { tenant:"tenant-a", site:"example.invalid", enrollment_id:"pending-a", recipient_kid:&recipient_kid };
        let mut cert = json!({"profile":"egressio-evidence-v1","issuer":"issuer-a","subject_kid":URL_SAFE_NO_PAD.encode(kid(&signer)),
            "public_jwk":jwk(&signer),"purpose":"recipient-challenge","not_before_ms":"1","not_after_ms":"1000",
            "scope":{"tenant":"tenant-a","site":"example.invalid"}});
        let mut claims = json!({"profile":"egressio-evidence-v1","issuer":"issuer-a","issued_ms":"100","expires_ms":"200",
            "tenant":"tenant-a","recipient_kid":URL_SAFE_NO_PAD.encode(recipient_kid),"challenge_id":"challenge-a","enrollment_id":"pending-a"});
        let aad = serde_json::to_vec(&claims).unwrap();
        let pk = <Kem as KemTrait>::PublicKey::from_bytes(&recipient.public).unwrap();
        let mut rng = UnwrapErr(OsRng);
        let (enc, mut ctx) = hpke::setup_sender::<ChaCha20Poly1305,HkdfSha256,Kem,_>(&OpModeS::Base,&pk,b"egressio-evidence-v1/recipient-challenge",&mut rng).unwrap();
        let answer = [0x73;32];
        let ct = ctx.seal(&answer,&aad).unwrap();
        claims["enc"] = json!(URL_SAFE_NO_PAD.encode(enc.to_bytes()));
        claims["ciphertext"] = json!(URL_SAFE_NO_PAD.encode(ct));
        let wrapper = |claims:&Value,cert:&Value| serde_json::to_vec(&json!({
            "certificate":sign(cert,&root,"egressio-evidence-signer-v1"),
            "challenge":sign(claims,&signer,"egressio-evidence-challenge-v1")
        })).unwrap();
        let wire = wrapper(&claims,&cert);
        let response = recipient.answer_challenge(&trust,&expected,&wire,150).unwrap();
        let parsed: Value = serde_json::from_str(&response).unwrap();
        assert_eq!(parsed["answer"],URL_SAFE_NO_PAD.encode(answer));
        assert_eq!(parsed["enrollment_id"],"pending-a");
        assert_eq!(recipient.answer_challenge(&trust,&expected,&wire,200).err(),Some(Error::Authentication(AuthError::Validity)));
        let wrong = ExpectedEnrollment { enrollment_id:"pending-b", ..expected };
        assert_eq!(recipient.answer_challenge(&trust,&wrong,&wire,150).err(),Some(Error::Authentication(AuthError::ExpectedArtifact)));
        let wrong_site=ExpectedEnrollment{site:"elsewhere.invalid",..wrong};
        assert_eq!(recipient.answer_challenge(&trust,&wrong_site,&wire,150).err(),Some(Error::Authentication(AuthError::Scope)));
        cert["purpose"] = json!("incident-evidence");
        assert_eq!(recipient.answer_challenge(&trust,&expected,&wrapper(&claims,&cert),150).err(),Some(Error::Authentication(AuthError::Purpose)));
        cert["purpose"] = json!("recipient-challenge");
        let mut too_long=claims.clone();too_long["expires_ms"]=json!("600101");
        assert_eq!(recipient.answer_challenge(&trust,&expected,&wrapper(&too_long,&cert),150).err(),Some(Error::Authentication(AuthError::Validity)));
        let revoked=sign(&json!({"profile":"egressio-evidence-v1","root_kid":URL_SAFE_NO_PAD.encode(kid(&root)),
            "sequence":"2","issued_ms":"51","revoked_signer_kids":[URL_SAFE_NO_PAD.encode(kid(&signer))]}),&root,"egressio-evidence-status-v1");
        let revoked=CandidateTrust::from_independent_root(&serde_json::to_vec(&jwk(&root)).unwrap(),&kid(&root),revoked.as_bytes(),2).unwrap();
        assert_eq!(recipient.answer_challenge(&revoked,&expected,&wire,150).err(),Some(Error::Authentication(AuthError::RevokedSigner)));
        let outsider=key();
        let wrong_cert=serde_json::to_vec(&json!({"certificate":sign(&cert,&outsider,"egressio-evidence-signer-v1"),"challenge":sign(&claims,&signer,"egressio-evidence-challenge-v1")})).unwrap();
        assert_eq!(recipient.answer_challenge(&trust,&expected,&wrong_cert,150).err(),Some(Error::Authentication(AuthError::KeyId)));
        // Valid new signature with modified AAD must not decrypt.
        claims["challenge_id"] = json!("challenge-b");
        assert_eq!(recipient.answer_challenge(&trust,&expected,&wrapper(&claims,&cert),150).err(),Some(Error::Decrypt));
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
