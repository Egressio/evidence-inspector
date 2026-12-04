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
}
