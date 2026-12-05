//! Strict untrusted compact JWS decoding for the proposed v1 profile.
//! No signature, key authenticity, certificate or trust verification here.
use crate::{canonical_json,wire_profile::WireProfile};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;
use std::fmt;

const PROFILE: &str = WireProfile::ClassicalDraft.name();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectKind {
    Manifest,
    Signer,
    Status,
    Challenge,
}
impl ObjectKind {
    fn typ(self) -> &'static str {
        match self {
            Self::Manifest => "egressio-evidence-manifest-v1",
            Self::Signer => "egressio-evidence-signer-v1",
            Self::Status => "egressio-evidence-status-v1",
            Self::Challenge => "egressio-evidence-challenge-v1",
        }
    }
    fn hybrid_typ(self)->&'static str {
        match self{
            Self::Manifest=>"egressio-evidence-manifest-v2",
            Self::Signer=>"egressio-evidence-signer-v2",
            Self::Status=>"egressio-evidence-status-v2",
            Self::Challenge=>"egressio-evidence-challenge-v2",
        }
    }
    fn max_bytes(self) -> usize {
        match self {
            Self::Manifest | Self::Status => 4 * 1024 * 1024,
            Self::Signer => 16 * 1024,
            Self::Challenge => 32 * 1024,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Size,
    Segments,
    Base64,
    SignatureLength,
    Header,
    Payload,
    Type,
    Profile,
    KeyId,
    PublicFixtureKey,
    Canonical(canonical_json::Error),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Untrusted JWS: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Parsed but not verified. Do not derive Debug or expose payload in errors.
pub struct UntrustedJws<'a> {
    signing_input: &'a [u8],
    kid: [u8; 32],
    signature: [u8; 64],
    payload: Vec<u8>,
}
impl UntrustedJws<'_> {
    pub fn signing_input(&self) -> &[u8] { self.signing_input }
    pub fn key_id(&self) -> &[u8; 32] { &self.kid }
    pub fn signature(&self) -> &[u8; 64] { &self.signature }
    pub fn payload(&self) -> &[u8] { &self.payload }
}

/// Strict unpadded RFC 4648 URL-safe base64, including zero unused bits.
pub(crate) fn decode(segment: &[u8]) -> Result<Vec<u8>, Error> {
    if segment.is_empty() || !segment.iter().all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_')) {
        return Err(Error::Base64);
    }
    let bytes = URL_SAFE_NO_PAD.decode(segment).map_err(|_| Error::Base64)?;
    if URL_SAFE_NO_PAD.encode(&bytes).as_bytes() != segment {
        return Err(Error::Base64);
    }
    Ok(bytes)
}

// Public fixture signers are known compromised by construction. The
// production-format decoder refuses them even before signature verification.
// Future trust import must also reject the corresponding computed RFC 7638
// thumbprints, including any public fixture root under a different label.
const PUBLIC_FIXTURE_KIDS: [&str; 3] = [
    "1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y",
    "E0CSb-w15cUHJPSFMINrp2eDqDH0QLz9ijj-sqUNsSU",
    "nEArpjG3kYMcxbdzInyGlBEYQUw7RfAfe3Tw1fZvAA0",
];

pub fn reject_public_fixture_key(kid: &[u8; 32]) -> Result<(), Error> {
    if PUBLIC_FIXTURE_KIDS.iter().any(|known| URL_SAFE_NO_PAD.encode(kid) == *known) {
        return Err(Error::PublicFixtureKey);
    }
    Ok(())
}

pub fn parse_untrusted(input: &[u8], expected: ObjectKind) -> Result<UntrustedJws<'_>, Error> {
    let parsed = parse(input, expected.typ(), PROFILE, expected.max_bytes())?;
    reject_public_fixture_key(parsed.key_id())?;
    Ok(parsed)
}

/// Explicit v2 decoder, with the same known public-fixture-key denial.
/// Never falls back to the classical draft after an error.
pub fn parse_hybrid_untrusted(input:&[u8],expected:ObjectKind)->Result<UntrustedJws<'_>,Error>{
    let parsed=parse(input,expected.hybrid_typ(),WireProfile::XWingV2.name(),expected.max_bytes())?;
    reject_public_fixture_key(parsed.key_id())?;
    Ok(parsed)
}

// Only the compiled unit-test crate can exercise the exact production wire
// syntax using known fixture keys. No feature or public bypass in releases.
#[cfg(test)]
pub(crate) fn parse_fixture(input: &[u8], expected: ObjectKind) -> Result<UntrustedJws<'_>, Error> {
    parse(input, expected.typ(), PROFILE, expected.max_bytes())
}

fn parse<'a>(input: &'a [u8], typ: &str, profile: &str, max: usize) -> Result<UntrustedJws<'a>, Error> {
    if input.len() > max {
        return Err(Error::Size);
    }
    let mut parts = input.split(|&b| b == b'.');
    let header = parts.next().ok_or(Error::Segments)?;
    let payload = parts.next().ok_or(Error::Segments)?;
    let signature = parts.next().ok_or(Error::Segments)?;
    if parts.next().is_some() || header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(Error::Segments);
    }
    // A small fixed header and exact 64-byte signature prevent large
    // allocations for either field. The payload is bounded by the file cap.
    if header.len() > 1024 {
        return Err(Error::Header);
    }
    if signature.len() != 86 {
        return Err(Error::SignatureLength);
    }
    let signature: [u8; 64] = decode(signature)?.try_into().map_err(|_| Error::SignatureLength)?;
    let header_bytes = decode(header)?;
    canonical_json::validate_object(&header_bytes).map_err(Error::Canonical)?;
    let header_value: Value = serde_json::from_slice(&header_bytes).map_err(|_| Error::Header)?;
    let obj = header_value.as_object().ok_or(Error::Header)?;
    if obj.len() != 3 || obj.get("alg").and_then(Value::as_str) != Some("Ed25519") {
        return Err(Error::Header);
    }
    if obj.get("typ").and_then(Value::as_str) != Some(typ) {
        return Err(Error::Type);
    }
    let kid = obj.get("kid").and_then(Value::as_str).ok_or(Error::KeyId)?;
    if kid.len() != 43 {
        return Err(Error::KeyId);
    }
    let kid: [u8; 32] = decode(kid.as_bytes()).map_err(|_| Error::KeyId)?
        .try_into().map_err(|_| Error::KeyId)?;
    let payload_bytes = decode(payload)?;
    let actual = canonical_json::validate_and_profile(&payload_bytes).map_err(Error::Canonical)?;
    let expected = serde_json::to_vec(profile).map_err(|_| Error::Payload)?;
    if actual != Some(expected.as_slice()) {
        return Err(Error::Profile);
    }
    Ok(UntrustedJws {
        signing_input: &input[..header.len() + 1 + payload.len()],
        kid,
        signature,
        payload: payload_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../fixtures/jws-serialization-v1.json")).unwrap()
    }
    fn encoded(header: &str, payload: &str) -> String {
        format!("{}.{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(payload), URL_SAFE_NO_PAD.encode([0; 64]))
    }
    fn header(typ: &str) -> String {
        format!(r#"{{"alg":"Ed25519","kid":"{}","typ":"{}"}}"#, URL_SAFE_NO_PAD.encode([1; 32]), typ)
    }

    #[test]
    fn synthetic_fixture_is_test_only_and_signing_input_is_exact() {
        let f = fixture();
        let jws = f["jws"].as_str().unwrap();
        let p = parse(jws.as_bytes(), "egressio-test-jws-serialization-v1", "egressio-test-serialization-v1", 4096).unwrap();
        assert_eq!(p.payload(), f["canonical_payload"].as_str().unwrap().as_bytes());
        assert_eq!(p.signing_input(), jws.rsplit_once('.').unwrap().0.as_bytes());
        assert_eq!(URL_SAFE_NO_PAD.encode(p.key_id()), f["kid"].as_str().unwrap());
        for kind in [ObjectKind::Manifest, ObjectKind::Signer, ObjectKind::Status, ObjectKind::Challenge] {
            assert!(matches!(parse_untrusted(jws.as_bytes(), kind), Err(Error::Type)));
        }
        // This tests serialization only; no signature validity is claimed.
    }

    #[test]
    fn rejects_wrong_type_alg_header_and_profile() {
        let h = header(ObjectKind::Manifest.typ());
        let payload = r#"{"profile":"egressio-evidence-v1"}"#;
        let valid = encoded(&h, payload);
        assert!(parse_untrusted(valid.as_bytes(), ObjectKind::Manifest).is_ok());
        for bad in [
            h.replace("Ed25519", "EdDSA"),
            h.replace("Ed25519", "none"),
            h.replace("manifest-v1", "challenge-v1"),
            h.replace(r#""alg":"Ed25519""#, r#""alg":"Ed25519","crit":[]"#),
            h.replace(r#""alg":"Ed25519""#, r#""alg":"Ed25519","alg":"Ed25519""#),
        ] {
            assert!(parse_untrusted(encoded(&bad, payload).as_bytes(), ObjectKind::Manifest).is_err());
        }
        let bad = encoded(&h, r#"{"profile":"egressio-test-serialization-v1"}"#);
        assert!(matches!(parse_untrusted(bad.as_bytes(), ObjectKind::Manifest), Err(Error::Profile)));
    }

    #[test]
    fn canonical_base64_and_segment_count() {
        assert_eq!(decode(b"AA").unwrap(), [0]);
        for bad in [b"AB".as_slice(), b"AA=", b"A", b"A+", b"A/", b"A A", b""] {
            assert!(decode(bad).is_err());
        }
        for bad in [b"a.b".as_slice(), b".a.b", b"a..b", b"a.b.", b"a.b.c.d"] {
            assert!(matches!(parse_untrusted(bad, ObjectKind::Manifest), Err(Error::Segments)));
        }
        let h = header(ObjectKind::Manifest.typ());
        let valid = encoded(&h, r#"{"profile":"egressio-evidence-v1"}"#);
        assert!(parse_untrusted(valid.as_bytes(), ObjectKind::Manifest).is_ok());
        let oversized = vec![b'A'; ObjectKind::Signer.max_bytes() + 1];
        assert!(matches!(parse_untrusted(&oversized, ObjectKind::Signer), Err(Error::Size)));
    }
    #[test]
    fn only_top_level_profile_counts_and_tail_is_validated() {
        let h = header(ObjectKind::Manifest.typ());
        for body in [
            r#"{"nested":{"profile":"egressio-evidence-v1"}}"#,
            r#"{"profile":null}"#,
            r#"{"profile":["egressio-evidence-v1"]}"#,
            r#"{"profile":"egressio-evidence-v1","z":null,"z":null}"#,
            r#"{"profile":"egressio-evidence-v1","z":[null,]}"#,
        ] {
            let input = encoded(&h, body);
            assert!(parse_untrusted(input.as_bytes(), ObjectKind::Manifest).is_err());
        }
        let input = encoded(&h, r#"{"nested":{"profile":"different"},"profile":"egressio-evidence-v1","z":[null]}"#);
        assert!(parse_untrusted(input.as_bytes(), ObjectKind::Manifest).is_ok());
    }

    #[test]
    fn mismatched_wire_type_and_profile_are_refused(){
        let h=header(ObjectKind::Manifest.hybrid_typ());
        let bad=encoded(&h,r#"{"profile":"egressio-evidence-v1"}"#);
        assert_eq!(parse_hybrid_untrusted(bad.as_bytes(),ObjectKind::Manifest).err(),Some(Error::Profile));
        let old=header(ObjectKind::Manifest.typ());
        let bad=encoded(&old,r#"{"profile":"egressio-evidence-v2"}"#);
        assert_eq!(parse_hybrid_untrusted(bad.as_bytes(),ObjectKind::Manifest).err(),Some(Error::Type));
        let large=encoded(&header(ObjectKind::Signer.hybrid_typ()),&format!(r#"{{"profile":"egressio-evidence-v2","a":"{}","b":"{}"}}"#,"x".repeat(3000),"y".repeat(3000)));
        assert!(large.len()>4096 && large.len()<ObjectKind::Signer.max_bytes());
        // Construct the canonical key order for a syntactically valid
        // large JWS. Actual certificate schema checking is separate.
        let payload=serde_json::to_string(&serde_json::json!({"profile":"egressio-evidence-v2","a":"x".repeat(3000),"b":"y".repeat(3000)})).unwrap();
        let large=encoded(&header(ObjectKind::Signer.hybrid_typ()),&payload);
        assert!(parse_hybrid_untrusted(large.as_bytes(),ObjectKind::Signer).is_ok());
    }

}
