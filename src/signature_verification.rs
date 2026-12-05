//! Candidate cryptographic verification, not a production trust store.
//!
//! The caller MUST obtain root bytes, fingerprint and initial status floor
//! independently from an authenticated release/trust update. Nothing in a
//! bundle may establish that trust. No production roots are installed, no
//! persistent rollback protection, no decryption or reconciliation here.

use crate::{canonical_json, jws, manifest,wire_profile::WireProfile};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Jws(jws::Error),
    Schema,
    KeyEncoding,
    WeakKey,
    KeyId,
    Signature,
    RootAsSigner,
    Scope,
    Purpose,
    Issuer,
    Validity,
    ExpectedArtifact,
    RevokedSigner,
    RevokedRoot,
    StatusRollback,
    StatusConflict,
    StatusOrder,
    Manifest(manifest::Error),
    UnexpectedChunk,
    BodyLength,
    BodyDigest,
    WrongWireProfile,
}

impl From<jws::Error> for Error {
    fn from(e: jws::Error) -> Self { Self::Jws(e) }
}
impl From<manifest::Error> for Error {
    fn from(_: manifest::Error) -> Self { Self::Schema }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Candidate evidence verification: {self:?}")
    }
}
impl std::error::Error for Error {}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

// Ed25519 compressed points encode a little-endian y coordinate and the
// sign of x. Reject y >= 2^255-19 rather than relying on a decompressor
// reducing noncanonical encodings. Weak points are rejected separately.
fn canonical_point(bytes: &[u8; 32]) -> bool {
    let mut y = *bytes;
    y[31] &= 0x7f;
    let mut prime = [0xff; 32];
    prime[0] = 0xed;
    prime[31] = 0x7f;
    y.iter().rev().cmp(prime.iter().rev()).is_lt()
}

fn key_from_bytes(bytes: &[u8; 32]) -> Result<VerifyingKey, Error> {
    if !canonical_point(bytes) { return Err(Error::KeyEncoding); }
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| Error::KeyEncoding)?;
    if key.is_weak() { return Err(Error::WeakKey); }
    Ok(key)
}

#[derive(Clone, Copy)]
enum Mode {
    Candidate,
    Hybrid,
    #[cfg(test)]
    Fixture,
}

impl Mode {
    fn parse(self, wire: &[u8], kind: jws::ObjectKind) -> Result<jws::UntrustedJws<'_>, Error> {
        match self {
            Self::Candidate => Ok(jws::parse_untrusted(wire, kind)?),
            Self::Hybrid => Ok(jws::parse_hybrid_untrusted(wire,kind)?),
            #[cfg(test)]
            Self::Fixture => Ok(jws::parse_fixture(wire, kind)?),
        }
    }

    fn wire(self)->WireProfile{
        match self{Self::Hybrid=>WireProfile::XWingV2,_=>WireProfile::ClassicalDraft}
    }

    fn key_allowed(self, kid: &[u8; 32]) -> Result<(), Error> {
        match self {
            Self::Candidate | Self::Hybrid => Ok(jws::reject_public_fixture_key(kid)?),
            #[cfg(test)]
            Self::Fixture => Ok(()),
        }
    }
}

struct PublicKey {
    key: VerifyingKey,
    kid: [u8; 32],
}

impl PublicKey {
    fn from_jwk(v: &Value, mode: Mode) -> Result<Self, Error> {
        let o = manifest::object(v, &["crv", "kty", "x"])?;
        if manifest::string(&o["crv"])? != "Ed25519"
            || manifest::string(&o["kty"])? != "OKP" {
            return Err(Error::KeyEncoding);
        }
        let bytes: [u8; 32] = manifest::fixed(&o["x"])?;
        // Fixed ASCII member names and canonical base64url value, in
        // RFC 7638 order. Do not depend on serde_json map iteration order.
        let canonical = format!(
            r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
            URL_SAFE_NO_PAD.encode(bytes)
        );
        let kid = digest(canonical.as_bytes());
        mode.key_allowed(&kid)?;
        Ok(Self { key: key_from_bytes(&bytes)?, kid })
    }

    fn verify(&self, signed: &jws::UntrustedJws<'_>) -> Result<(), Error> {
        if signed.key_id() != &self.kid { return Err(Error::KeyId); }
        let signature = signed.signature();
        let r: &[u8; 32] = signature[..32].try_into().map_err(|_| Error::Signature)?;
        if !canonical_point(r) { return Err(Error::Signature); }
        self.key.verify_strict(signed.signing_input(), &Signature::from_bytes(signature))
            .map_err(|_| Error::Signature)
    }
}

/// A root-signed status snapshot, authenticated under the independently
/// supplied root. Its issued time is a claim, not a trusted timestamp.
struct Status {
    sequence: u64,
    issued_ms: u64,
    revoked: BTreeSet<[u8; 32]>,
    claims: Vec<u8>,
}

impl Status {
    fn parse(root: &PublicKey, wire: &[u8], mode: Mode) -> Result<Self, Error> {
        let signed = mode.parse(wire, jws::ObjectKind::Status)?;
        root.verify(&signed)?;
        let value: Value = serde_json::from_slice(signed.payload()).map_err(|_| Error::Schema)?;
        let o = manifest::object(&value, &[
            "profile", "root_kid", "sequence", "issued_ms", "revoked_signer_kids",
        ])?;
        let root_kid: [u8; 32] = manifest::fixed(&o["root_kid"])?;
        if root_kid != root.kid { return Err(Error::KeyId); }
        let items = o["revoked_signer_kids"].as_array().ok_or(Error::Schema)?;
        let mut previous: Option<&str> = None;
        let mut revoked = BTreeSet::new();
        for v in items {
            let text = manifest::string(v)?;
            // The profile uses lexical order of the encoded identifiers.
            if previous.is_some_and(|p| p >= text) { return Err(Error::StatusOrder); }
            previous = Some(text);
            let kid: [u8; 32] = manifest::fixed(v)?;
            if kid == root.kid { return Err(Error::RevokedRoot); }
            revoked.insert(kid);
        }
        Ok(Self {
            sequence: manifest::decimal(&o["sequence"], true)?,
            issued_ms: manifest::decimal(&o["issued_ms"], false)?,
            revoked,
            claims: signed.payload().to_vec(),
        })
    }
}

/// Independent expected identity from the authenticated console, not copied
/// from the incoming bundle by the verifier. All fields are exact matches.
#[derive(Clone,Copy)]
pub struct ExpectedArtifact<'a> {
    pub tenant: &'a str,
    pub site: &'a str,
    pub incident: &'a str,
    pub chain: &'a str,
    pub artifact: &'a str,
    pub capture: &'a str,
    pub scope_id: &'a str,
    pub recipient_revision: u64,
    pub recipient_kid: &'a [u8; 32],
}

impl ExpectedArtifact<'_> {
    fn matches(&self, actual: &manifest::ArtifactIdentity) -> bool {
        self.tenant == actual.tenant()
            && self.site == actual.site()
            && self.incident == actual.incident()
            && self.chain == actual.chain()
            && self.artifact == actual.artifact()
            && self.capture == actual.capture()
            && self.scope_id == actual.scope_id()
            && self.recipient_revision == actual.recipient_revision()
            && self.recipient_kid == actual.recipient_kid()
    }
}

/// Candidate verifier for a single independently authorized root. This is
/// NOT a production trust bootstrap. Initial status, root authorization and
/// sequence floor are the responsibility of an authenticated release/trust
/// store; this increment does not implement that store or persistence.
/// Status advances are monotonic within this instance only.
pub struct CandidateTrust {
    root: PublicKey,
    status: Status,
    mode: Mode,
}

impl CandidateTrust {
    pub fn from_independent_root(
        root_jwk: &[u8],
        expected_kid: &[u8; 32],
        baseline_status: &[u8],
        minimum_sequence: u64,
    ) -> Result<Self, Error> {
        Self::new(root_jwk, expected_kid, baseline_status, minimum_sequence, Mode::Candidate)
    }

    /// Explicit hybrid-only trust namespace; no classical fallback.
    pub fn from_independent_hybrid_root(root_jwk:&[u8],expected_kid:&[u8;32],baseline_status:&[u8],minimum_sequence:u64)->Result<Self,Error>{
        Self::new(root_jwk,expected_kid,baseline_status,minimum_sequence,Mode::Hybrid)
    }
    pub fn wire_profile(&self)->WireProfile{self.mode.wire()}
    fn new(
        root_jwk: &[u8],
        expected_kid: &[u8; 32],
        baseline_status: &[u8],
        minimum_sequence: u64,
        mode: Mode,
    ) -> Result<Self, Error> {
        if root_jwk.len() > 1024 { return Err(Error::Schema); }
        canonical_json::validate_object(root_jwk).map_err(|_| Error::Schema)?;
        let v: Value = serde_json::from_slice(root_jwk).map_err(|_| Error::Schema)?;
        let root = PublicKey::from_jwk(&v, mode)?;
        if &root.kid != expected_kid { return Err(Error::KeyId); }
        let status = Status::parse(&root, baseline_status, mode)?;
        if minimum_sequence == 0 || status.sequence < minimum_sequence {
            return Err(Error::StatusRollback);
        }
        Ok(Self { root, status, mode })
    }

    pub fn status_fingerprint(&self)->[u8;32]{digest(&self.status.claims)}
    pub fn status_sequence(&self) -> u64 { self.status.sequence }
    pub fn status_issued_ms(&self) -> u64 { self.status.issued_ms }
    pub fn root_kid(&self) -> &[u8; 32] { &self.root.kid }

    /// Validate an update without changing the current trust; used for
    /// durable publication before making the update visible.
    pub(crate) fn check_update(&self, wire: &[u8]) -> Result<u64, Error> {
        let next=Status::parse(&self.root,wire,self.mode)?;
        if next.sequence<self.status.sequence{return Err(Error::StatusRollback);}
        if next.sequence==self.status.sequence {
            return if next.claims==self.status.claims{Ok(next.sequence)}else{Err(Error::StatusConflict)};
        }
        if next.issued_ms<self.status.issued_ms || !self.status.revoked.is_subset(&next.revoked){
            return Err(Error::StatusRollback);
        }
        Ok(next.sequence)
    }
    /// Compare a separately authenticated release baseline with newer
    /// installed status; reject conflicting or forgotten revocations.
    pub(crate) fn check_older_status(&self,wire:&[u8])->Result<(),Error>{
        let older=Status::parse(&self.root,wire,self.mode)?;
        if older.sequence==self.status.sequence {
            return if older.claims==self.status.claims{Ok(())}else{Err(Error::StatusConflict)};
        }
        if older.sequence>self.status.sequence || older.issued_ms>self.status.issued_ms
            || !older.revoked.is_subset(&self.status.revoked){return Err(Error::StatusRollback);}
        Ok(())
    }

    /// Reject rollback, same-sequence conflicting claims, date regression
    /// and removal of any known revocation. Failed updates leave state intact.
    /// No persistence or root rollover is implied by successful update.
    pub fn advance_status(&mut self, wire: &[u8]) -> Result<(), Error> {
        let next = Status::parse(&self.root, wire, self.mode)?;
        if next.sequence < self.status.sequence { return Err(Error::StatusRollback); }
        if next.sequence == self.status.sequence {
            return if next.claims == self.status.claims { Ok(()) } else { Err(Error::StatusConflict) };
        }
        if next.issued_ms < self.status.issued_ms || !self.status.revoked.is_subset(&next.revoked) {
            return Err(Error::StatusRollback);
        }
        self.status = next;
        Ok(())
    }

    /// Verify a signed enrollment challenge before any private-key operation.
    /// Tenant and enrollment are independently supplied from the console.
    /// This draft accepts only the exact tenant/site certificate scope already
    /// implemented for manifests; the independent console site is required.
    pub fn verify_challenge(
        &self, certificate: &[u8], wire: &[u8], expected: &ExpectedEnrollment<'_>,
        now_ms: u64,
    ) -> Result<CheckedChallenge, Error> {
        if self.wire_profile()!=WireProfile::ClassicalDraft{return Err(Error::WrongWireProfile);}
        self.verify_challenge_for(certificate,wire,expected,now_ms)
    }

    pub fn verify_hybrid_challenge(&self,certificate:&[u8],wire:&[u8],expected:&ExpectedEnrollment<'_>,now_ms:u64)
        ->Result<CheckedChallenge<1120>,Error>{
        if self.wire_profile()!=WireProfile::XWingV2{return Err(Error::WrongWireProfile);}
        self.verify_challenge_for(certificate,wire,expected,now_ms)
    }
    fn verify_challenge_for<const N:usize>(
        &self,certificate:&[u8],wire:&[u8],expected:&ExpectedEnrollment<'_>,now_ms:u64,
    )->Result<CheckedChallenge<N>,Error>{
        let cert = self.mode.parse(certificate, jws::ObjectKind::Signer)?;
        self.root.verify(&cert)?;
        let value: Value = serde_json::from_slice(cert.payload()).map_err(|_| Error::Schema)?;
        let c = manifest::object(&value, &["profile","issuer","subject_kid","public_jwk",
            "purpose","not_before_ms","not_after_ms","scope"])?;
        if manifest::string(&c["purpose"])? != "recipient-challenge" {
            return Err(Error::Purpose);
        }
        let signer = PublicKey::from_jwk(&c["public_jwk"], self.mode)?;
        let subject: [u8;32] = manifest::fixed(&c["subject_kid"])?;
        if subject != signer.kid { return Err(Error::KeyId); }
        if signer.kid == self.root.kid { return Err(Error::RootAsSigner); }
        if self.status.revoked.contains(&signer.kid) { return Err(Error::RevokedSigner); }
        let scope = manifest::object(&c["scope"], &["tenant","site"]).map_err(|_| Error::Scope)?;
        if manifest::id(&scope["tenant"],false)? != expected.tenant
            || manifest::id(&scope["site"],true)? != expected.site { return Err(Error::Scope); }
        let signed = self.mode.parse(wire, jws::ObjectKind::Challenge)?;
        signer.verify(&signed)?;
        let mut v: Value = serde_json::from_slice(signed.payload()).map_err(|_| Error::Schema)?;
        let o = manifest::object(&v, &["profile","issuer","issued_ms","expires_ms","tenant",
            "recipient_kid","challenge_id","enrollment_id","enc","ciphertext"])?;
        if manifest::id(&o["issuer"],false)? != manifest::id(&c["issuer"],false)? {
            return Err(Error::Issuer);
        }
        let issued = manifest::decimal(&o["issued_ms"],false)?;
        let expires = manifest::decimal(&o["expires_ms"],false)?;
        let start = manifest::decimal(&c["not_before_ms"],false)?;
        let end = manifest::decimal(&c["not_after_ms"],false)?;
        if issued < start || issued >= end || expires <= issued
            || expires - issued > 600_000 || now_ms < issued || now_ms >= expires {
            return Err(Error::Validity);
        }
        let tenant = manifest::id(&o["tenant"],false)?;
        let enrollment = manifest::id(&o["enrollment_id"],false)?;
        let challenge = manifest::id(&o["challenge_id"],false)?;
        let kid: [u8;32] = manifest::fixed(&o["recipient_kid"])?;
        if tenant != expected.tenant || enrollment != expected.enrollment_id
            || &kid != expected.recipient_kid { return Err(Error::ExpectedArtifact); }
        let enc: [u8;N] = manifest::fixed(&o["enc"])?;
        let ciphertext: [u8;48] = manifest::fixed(&o["ciphertext"])?;
        let object = v.as_object_mut().ok_or(Error::Schema)?;
        object.remove("enc");
        object.remove("ciphertext");
        let aad = serde_json::to_vec(&v).map_err(|_| Error::Schema)?;
        canonical_json::validate_object(&aad).map_err(|_| Error::Schema)?;
        Ok(CheckedChallenge { tenant, enrollment, challenge, kid, enc, ciphertext, aad })
    }

    /// Authenticate a manifest under the supplied candidate trust context.
    /// The only currently supported certificate scope is an exact tenant/site
    /// pair. Service-wide grants and challenge purpose are rejected here.
    /// Status is checked even for historic signatures. No current online
    /// trust, independent timestamp, evidence coverage or decryption claim.
    pub fn verify_manifest(
        &self,
        certificate: &[u8],
        wire: &[u8],
        expected: &ExpectedArtifact<'_>,
    ) -> Result<SignatureCheckedManifest, Error> {
        let certificate = self.mode.parse(certificate, jws::ObjectKind::Signer)?;
        self.root.verify(&certificate)?;
        let v: Value = serde_json::from_slice(certificate.payload()).map_err(|_| Error::Schema)?;
        let c = manifest::object(&v, &[
            "profile", "issuer", "subject_kid", "public_jwk", "purpose",
            "not_before_ms", "not_after_ms", "scope",
        ])?;
        if manifest::string(&c["purpose"])? != "incident-evidence" {
            return Err(Error::Purpose);
        }
        let signer = PublicKey::from_jwk(&c["public_jwk"], self.mode)?;
        let subject: [u8; 32] = manifest::fixed(&c["subject_kid"])?;
        if subject != signer.kid { return Err(Error::KeyId); }
        if signer.kid == self.root.kid { return Err(Error::RootAsSigner); }
        if self.status.revoked.contains(&signer.kid) { return Err(Error::RevokedSigner); }
        let issuer = manifest::id(&c["issuer"], false)?;
        let start = manifest::decimal(&c["not_before_ms"], false)?;
        let end = manifest::decimal(&c["not_after_ms"], false)?;
        if start >= end { return Err(Error::Validity); }
        let scope = manifest::object(&c["scope"], &["tenant", "site"]).map_err(|_| Error::Scope)?;
        let tenant = manifest::id(&scope["tenant"], false)?;
        let site = manifest::id(&scope["site"], true)?;

        let signed = self.mode.parse(wire, jws::ObjectKind::Manifest)?;
        signer.verify(&signed)?;
        let manifest = manifest::parse_for(signed.payload(),self.wire_profile()).map_err(Error::Manifest)?;
        if manifest.issuer() != issuer { return Err(Error::Issuer); }
        if manifest.identity().tenant() != tenant || manifest.identity().site() != site {
            return Err(Error::Scope);
        }
        if manifest.issued_ms() < start || manifest.issued_ms() >= end {
            return Err(Error::Validity);
        }
        if !expected.matches(manifest.identity()) { return Err(Error::ExpectedArtifact); }

        Ok(SignatureCheckedManifest {
            manifest,
            root_kid: self.root.kid,
            signer_kid: signer.kid,
            status_sequence: self.status.sequence,
            status_issued_ms: self.status.issued_ms,
        })
    }
}

/// Independently supplied pending enrollment reference. The site field is
/// used only to constrain the candidate exact-site signer certificate.
pub struct ExpectedEnrollment<'a> {
    pub tenant: &'a str,
    pub site: &'a str,
    pub enrollment_id: &'a str,
    pub recipient_kid: &'a [u8;32],
}

/// Authenticated challenge, not an activation or replay-prevention receipt.
/// Replay and actual expiry are enforced by the server.
pub struct CheckedChallenge<const N:usize=32> {
    tenant: String,
    enrollment: String,
    challenge: String,
    kid: [u8;32],
    enc: [u8;N],
    ciphertext: [u8;48],
    aad: Vec<u8>,
}
impl<const N:usize> CheckedChallenge<N> {
    pub fn tenant(&self) -> &str { &self.tenant }
    pub fn enrollment_id(&self) -> &str { &self.enrollment }
    pub fn challenge_id(&self) -> &str { &self.challenge }
    pub fn recipient_kid(&self) -> &[u8;32] { &self.kid }
    pub fn enc(&self) -> &[u8;N] { &self.enc }
    pub fn ciphertext(&self) -> &[u8;48] { &self.ciphertext }
    pub fn aad(&self) -> &[u8] { &self.aad }
}

/// Result bound to the exact root/status snapshot used for verification.
/// This does not constitute a complete evidence verification result.
/// No constructor accepting unauthenticated claims.
pub struct SignatureCheckedManifest {
    manifest: manifest::UntrustedManifest,
    root_kid: [u8; 32],
    signer_kid: [u8; 32],
    status_sequence: u64,
    status_issued_ms: u64,
}

impl SignatureCheckedManifest {
    pub fn manifest(&self) -> &manifest::UntrustedManifest { &self.manifest }
    pub fn root_kid(&self) -> &[u8; 32] { &self.root_kid }
    pub fn signer_kid(&self) -> &[u8; 32] { &self.signer_kid }
    pub fn status_sequence(&self) -> u64 { self.status_sequence }
    pub fn status_issued_ms(&self) -> u64 { self.status_issued_ms }

    /// Check one complete body against its signed immutable descriptor.
    /// Does not authorize an AEAD operation or validate all selected bodies.
    pub fn check_body(&self, sequence: u64, body: &[u8]) -> Result<(), Error> {
        let descriptors = self.manifest.descriptors();
        let i = descriptors.binary_search_by_key(&sequence, |d| d.binding().sequence())
            .map_err(|_| Error::UnexpectedChunk)?;
        let descriptor = &descriptors[i];
        if body.len() != descriptor.bytes() as usize { return Err(Error::BodyLength); }
        if &digest(body) != descriptor.digest() { return Err(Error::BodyDigest); }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../fixtures/synthetic-envelope-v1.json")).unwrap()
    }
    fn root_key() -> SigningKey { SigningKey::from_bytes(&[0x41; 32]) }
    fn signer_key() -> SigningKey { SigningKey::from_bytes(&[0x42; 32]) }
    fn jwk(key: &SigningKey) -> Value {
        json!({"crv":"Ed25519","kty":"OKP","x":URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())})
    }
    fn kid(key: &SigningKey) -> [u8; 32] {
        digest(&canonical_json::test_encode(&jwk(key)))
    }
    fn sign(value: &Value, key: &SigningKey, typ: &str) -> Vec<u8> {
        let header = json!({"alg":"Ed25519","kid":URL_SAFE_NO_PAD.encode(kid(key)),"typ":typ});
        let input = format!("{}.{}", URL_SAFE_NO_PAD.encode(canonical_json::test_encode(&header)),
            URL_SAFE_NO_PAD.encode(canonical_json::test_encode(value)));
        let signature = key.sign(input.as_bytes());
        format!("{}.{}",input,URL_SAFE_NO_PAD.encode(signature.to_bytes())).into_bytes()
    }
    fn claims(wire: &str) -> Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(wire.split('.').nth(1).unwrap()).unwrap()).unwrap()
    }
    fn status(sequence: u64, issued: u64, revoked: &[[u8; 32]]) -> Vec<u8> {
        let mut ids: Vec<_> = revoked.iter().map(|k|URL_SAFE_NO_PAD.encode(k)).collect();
        ids.sort();
        sign(&json!({"profile":"egressio-evidence-v1","root_kid":URL_SAFE_NO_PAD.encode(kid(&root_key())),
            "sequence":sequence.to_string(),"issued_ms":issued.to_string(),"revoked_signer_kids":ids}),
            &root_key(),"egressio-evidence-status-v1")
    }
    fn trust() -> CandidateTrust {
        let root = root_key();
        CandidateTrust::new(&canonical_json::test_encode(&jwk(&root)), &kid(&root),
            &status(1,50,&[]),1,Mode::Fixture).unwrap()
    }
    fn expected(kid: &[u8;32]) -> ExpectedArtifact<'_> {
        ExpectedArtifact { tenant:"test-tenant",site:"shop.example.invalid:8443",incident:"test-incident",
            chain:"test-chain",artifact:"test-artifact",capture:"test-capture",scope_id:"test-scope",
            recipient_revision:1,recipient_kid:kid }
    }
    fn verify_fixture(trust: &CandidateTrust) -> Result<SignatureCheckedManifest, Error> {
        let f = fixture();
        let recipient: [u8; 32] = manifest::fixed(&f["binding"]["recipient_kid"]).unwrap();
        trust.verify_manifest(f["certificate_jws"].as_str().unwrap().as_bytes(),
            f["manifest_jws"].as_str().unwrap().as_bytes(), &expected(&recipient))
    }
    fn hex<const N: usize>(text: &str) -> [u8; N] {
        assert_eq!(text.len(), N*2);
        std::array::from_fn(|i|u8::from_str_radix(&text[i*2..i*2+2],16).unwrap())
    }

    #[test]
    fn rfc8032_and_strict_point_validation() {
        let public = hex::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let signature = hex::<64>(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"));
        let key = key_from_bytes(&public).unwrap();
        assert!(key.verify_strict(b"", &Signature::from_bytes(&signature)).is_ok());
        assert!(key.verify_strict(b"x", &Signature::from_bytes(&signature)).is_err());
        let mut noncanonical = [0xff; 32];
        noncanonical[0] = 0xed;
        noncanonical[31] = 0x7f;
        assert!(matches!(key_from_bytes(&noncanonical),Err(Error::KeyEncoding)));
        let mut identity = [0; 32];
        identity[0] = 1;
        assert!(matches!(key_from_bytes(&identity),Err(Error::WeakKey)));
    }

    #[test]
    fn independent_fixture_signatures_thumbprints_and_body() {
        let f = fixture();
        let t = trust();
        let checked = verify_fixture(&t).unwrap();
        assert_eq!(checked.root_kid(), &kid(&root_key()));
        assert_eq!(checked.signer_kid(), &kid(&signer_key()));
        assert_eq!(checked.status_sequence(),1);
        assert_eq!(checked.status_issued_ms(),50);
        let mut body = URL_SAFE_NO_PAD.decode(f["chunk_body_b64"].as_str().unwrap()).unwrap();
        assert_eq!(checked.check_body(1,&body),Ok(()));
        assert_eq!(checked.check_body(2,&body),Err(Error::UnexpectedChunk));
        assert_eq!(checked.check_body(1,&body[..body.len()-1]),Err(Error::BodyLength));
        body[32] ^= 1;
        assert_eq!(checked.check_body(1,&body),Err(Error::BodyDigest));
        // Historical validity is based on the certified claimed issue time.
        // Advancing the status beyond certificate expiry does not reject it.
        let mut t = t;
        t.advance_status(&status(2,1000,&[])).unwrap();
        assert!(verify_fixture(&t).is_ok());
    }

    #[test]
    fn known_revocation_and_monotonic_status() {
        let mut t = trust();
        assert_eq!(t.advance_status(&status(1,51,&[])),Err(Error::StatusConflict));
        assert_eq!(t.advance_status(&status(2,49,&[])),Err(Error::StatusRollback));
        assert_eq!(t.status_sequence(),1);
        t.advance_status(&status(2,60,&[kid(&signer_key())])).unwrap();
        assert_eq!(verify_fixture(&t).err(),Some(Error::RevokedSigner));
        assert_eq!(t.advance_status(&status(1,50,&[])),Err(Error::StatusRollback));
        assert_eq!(t.advance_status(&status(3,70,&[])),Err(Error::StatusRollback));
        assert_eq!(t.advance_status(&status(3,70,&[kid(&root_key())])),Err(Error::RevokedRoot));
        assert_eq!(t.status_sequence(),2);
        assert!(t.advance_status(&status(2,60,&[kid(&signer_key())])).is_ok());
    }

    #[test]
    fn rejects_scope_purpose_issuer_validity_and_bad_signatures() {
        let f = fixture();
        let t = trust();
        let recipient: [u8; 32] = manifest::fixed(&f["binding"]["recipient_kid"]).unwrap();
        let cert_wire=f["certificate_jws"].as_str().unwrap();
        let manifest_wire=f["manifest_jws"].as_str().unwrap().as_bytes();
        let mut wanted = expected(&recipient);
        wanted.site = "shop.example.invalid";
        assert_eq!(t.verify_manifest(cert_wire.as_bytes(),manifest_wire,&wanted).err(),Some(Error::ExpectedArtifact));
        for (field, value, err) in [
            ("purpose",json!("recipient-challenge"),Error::Purpose),
            ("scope",json!({"tenant":"test-tenant","site":"shop.example.invalid"}),Error::Scope),
            ("issuer",json!("another-issuer"),Error::Issuer),
            ("not_after_ms",json!("40"),Error::Validity),
            ("subject_kid",json!(URL_SAFE_NO_PAD.encode([9;32])),Error::KeyId),
            ("scope",json!({"service_wide":true}),Error::Scope),
        ] {
            let mut c = claims(cert_wire);
            c[field]=value;
            let cert=sign(&c,&root_key(),"egressio-evidence-signer-v1");
            assert_eq!(t.verify_manifest(&cert,manifest_wire,&expected(&recipient)).err(),Some(err));
        }
        let wire = String::from_utf8(manifest_wire.to_vec()).unwrap();
        let (prefix, sig) = wire.rsplit_once('.').unwrap();
        let mut bytes=URL_SAFE_NO_PAD.decode(sig).unwrap();
        bytes[0]^=1;
        let tampered=format!("{}.{}",prefix,URL_SAFE_NO_PAD.encode(bytes));
        assert_eq!(t.verify_manifest(cert_wire.as_bytes(),tampered.as_bytes(),&expected(&recipient)).err(),Some(Error::Signature));
        let wrong=sign(&claims(cert_wire),&signer_key(),"egressio-evidence-signer-v1");
        assert_eq!(t.verify_manifest(&wrong,manifest_wire,&expected(&recipient)).err(),Some(Error::KeyId));
    }

    #[test]
    fn public_fixture_root_cannot_bootstrap_candidate_trust() {
        let r = root_key();
        let root=canonical_json::test_encode(&jwk(&r));
        assert!(matches!(CandidateTrust::from_independent_root(&root,&kid(&r),&status(1,50,&[]),1),
            Err(Error::Jws(jws::Error::PublicFixtureKey))));
        assert!(matches!(CandidateTrust::new(&root,&[0;32],&status(1,50,&[]),1,Mode::Fixture),Err(Error::KeyId)));
        assert!(matches!(CandidateTrust::new(&root,&kid(&r),&status(1,50,&[]),2,Mode::Fixture),Err(Error::StatusRollback)));
    }

    fn framed(manifest: &[u8], cert: &[u8], body: Option<&[u8]>) -> Vec<u8> {
        let mut frame = crate::evidence_frame::MAGIC.to_vec();
        for field in [manifest, cert] {
            frame.extend_from_slice(&(field.len() as u32).to_be_bytes());
            frame.extend_from_slice(field);
        }
        frame.extend_from_slice(&u32::from(body.is_some()).to_be_bytes());
        if let Some(body) = body {
            frame.extend_from_slice(&1u64.to_be_bytes());
            frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
            frame.extend_from_slice(body);
        }
        frame
    }

    #[test]
    fn selection_authenticates_every_copy_and_unions_historical_bodies() {
        use crate::authenticated_selection::{verify_selection, Error as SelectionError};
        let f = fixture();
        let recipient: [u8; 32] = manifest::fixed(&f["binding"]["recipient_kid"]).unwrap();
        let wanted = expected(&recipient);
        let t = trust();
        let wire = f["manifest_jws"].as_str().unwrap();
        let cert = f["certificate_jws"].as_str().unwrap().as_bytes();
        let body = URL_SAFE_NO_PAD.decode(f["chunk_body_b64"].as_str().unwrap()).unwrap();
        let old = framed(wire.as_bytes(), cert, Some(&body));
        let mut latest = claims(wire);
        let revision = manifest::decimal(&latest["revision"], true).unwrap();
        latest["revision"] = json!((revision + 1).to_string());
        latest["chunks"][0]["availability"] = json!("expired");
        let later_wire = sign(&latest, &signer_key(), "egressio-evidence-manifest-v1");
        let later = framed(&later_wire, cert, None);
        let result = verify_selection(vec![later.as_slice(), old.as_slice()], &t, &wanted).unwrap();
        assert_eq!(result.selected_revisions, vec![revision, revision + 1]);
        assert_eq!(result.frame_sha256,vec![digest(&later),digest(&old)]);
        assert_eq!(result.historical_chunks, 1);
        assert_eq!(result.present_chunks, 0);
        assert_eq!(result.unavailable_chunks, 0);
        let only_later = verify_selection(vec![later.as_slice()], &t, &wanted).unwrap();
        assert_eq!(only_later.unavailable_chunks, 1);
        let missing = framed(wire.as_bytes(), cert, None);
        assert_eq!(
            verify_selection(vec![missing.as_slice(), later.as_slice()], &t, &wanted),
            Err(SelectionError::Plan(crate::revision_plan::Error::MissingRequiredBody))
        );
        let mut corrupt = old.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert_eq!(
            verify_selection(vec![old.as_slice(), corrupt.as_slice()], &t, &wanted),
            Err(SelectionError::Authentication(Error::BodyDigest))
        );
        // Both copies are independently signed and each supplied body digest
        // is valid, yet revisions may not rewrite the immutable descriptor.
        let mut different=body.clone();different[0]^=1;
        let mut modified=claims(wire);
        modified["chunks"][0]["sha256"]=json!(URL_SAFE_NO_PAD.encode(digest(&different)));
        let same_revision=framed(&sign(&modified,&signer_key(),"egressio-evidence-manifest-v1"),cert,Some(&different));
        assert_eq!(verify_selection(vec![old.as_slice(),same_revision.as_slice()],&t,&wanted),Err(SelectionError::Plan(crate::revision_plan::Error::ConflictingRevision)));
        modified["revision"]=json!((revision+1).to_string());
        let different_revision=framed(&sign(&modified,&signer_key(),"egressio-evidence-manifest-v1"),cert,Some(&different));
        assert_eq!(verify_selection(vec![old.as_slice(),different_revision.as_slice()],&t,&wanted),Err(SelectionError::Plan(crate::revision_plan::Error::ConflictingDescriptor)));
        let bad_signature=framed(&sign(&claims(wire),&root_key(),"egressio-evidence-manifest-v1"),cert,Some(&body));
        assert!(matches!(verify_selection(vec![old.as_slice(),bad_signature.as_slice()],&t,&wanted),Err(SelectionError::Authentication(_))));
        assert_eq!(verify_selection(vec![old.as_slice();33],&t,&wanted),Err(SelectionError::Limit));
        let short=framed(wire.as_bytes(),cert,Some(&body[..body.len()-1]));
        assert_eq!(verify_selection(vec![short.as_slice()],&t,&wanted),Err(SelectionError::Authentication(Error::BodyLength)));
        let mut unexpected=old.clone();
        let body_start=unexpected.len()-body.len();
        unexpected[body_start-12..body_start-4].copy_from_slice(&2u64.to_be_bytes());
        assert_eq!(verify_selection(vec![unexpected.as_slice()],&t,&wanted),Err(SelectionError::Authentication(Error::UnexpectedChunk)));
        let budget=2*old.len() as u64-1;
        assert_eq!(crate::authenticated_selection::verify_with_test_budget(vec![old.as_slice(),old.as_slice()],&t,&wanted,budget),Err(SelectionError::Limit));
        let mut trailing = old.clone();
        trailing.push(0);
        assert_eq!(
            verify_selection(vec![trailing.as_slice()], &t, &wanted),
            Err(SelectionError::Frame(crate::evidence_frame::Kind::TrailingBytes))
        );
        let mut wrong = expected(&recipient);
        wrong.site = "shop.example.invalid";
        assert_eq!(
            verify_selection(vec![old.as_slice()], &t, &wrong),
            Err(SelectionError::Authentication(Error::ExpectedArtifact))
        );
        let mut revoked = t;
        revoked.advance_status(&status(2, 60, &[kid(&signer_key())])).unwrap();
        assert_eq!(
            verify_selection(vec![old.as_slice()], &revoked, &wanted),
            Err(SelectionError::Authentication(Error::RevokedSigner))
        );
    }

}
