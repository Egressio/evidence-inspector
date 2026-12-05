//! Structural v1 manifest schema and immutable descriptor validation.
//! Every value in this module is untrusted. A structurally valid manifest
//! is not a signed/authorized manifest and cannot authorize decryption.
use crate::{canonical_json, evidence_frame, jws,wire_profile::WireProfile};
use serde_json::{Map, Value};
use std::fmt;

#[cfg(test)]
pub(crate) const PROFILE: &str = "egressio-evidence-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Canonical,
    Object,
    Fields,
    Type,
    Profile,
    Identifier,
    Number,
    Interval,
    Bytes,
    Enum,
    Binding,
    Sequence,
    Limit,
    Coverage,
    PublicationTime,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Untrusted evidence manifest: {self:?}")
    }
}
impl std::error::Error for Error {}

pub(crate) type Obj = Map<String, Value>;

pub(crate) fn object<'a>(v: &'a Value, fields: &[&str]) -> Result<&'a Obj, Error> {
    let o = v.as_object().ok_or(Error::Object)?;
    if o.len() != fields.len() || !fields.iter().all(|f| o.contains_key(*f)) {
        return Err(Error::Fields);
    }
    Ok(o)
}
pub(crate) fn string(v: &Value) -> Result<&str, Error> {
    v.as_str().ok_or(Error::Type)
}
pub(crate) fn id(v: &Value, site: bool) -> Result<String, Error> {
    let s = string(v)?;
    let cap = if site { 512 } else { 128 };
    if s.is_empty() || s.len() > cap || !s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
            || site && matches!(b, b':' | b'[' | b']')
    }) {
        return Err(Error::Identifier);
    }
    Ok(s.to_owned())
}
pub(crate) fn decimal(v: &Value, positive: bool) -> Result<u64, Error> {
    let s = string(v)?;
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0')) {
        return Err(Error::Number);
    }
    let n: u64 = s.parse().map_err(|_| Error::Number)?;
    if positive && n == 0 { return Err(Error::Number); }
    Ok(n)
}
fn nullable_decimal(v: &Value) -> Result<Option<u64>, Error> {
    if v.is_null() { Ok(None) } else { decimal(v, false).map(Some) }
}
pub(crate) fn fixed<const N: usize>(v: &Value) -> Result<[u8; N], Error> {
    let s = string(v)?;
    if s.len() != (N * 8).div_ceil(6) { return Err(Error::Bytes); }
    jws::decode(s.as_bytes()).map_err(|_| Error::Bytes)?.try_into().map_err(|_| Error::Bytes)
}
pub(crate) fn profile(v: &Value, expected: &str) -> Result<(), Error> {
    if string(v)? != expected { return Err(Error::Profile); }
    Ok(())
}
pub(crate) fn one_of(v: &Value, allowed: &[&str]) -> Result<String, Error> {
    let s = string(v)?;
    if !allowed.contains(&s) { return Err(Error::Enum); }
    Ok(s.to_owned())
}
pub(crate) fn optional_enum(v: &Value, allowed: &[&str]) -> Result<Option<String>, Error> {
    if v.is_null() { Ok(None) } else { one_of(v, allowed).map(Some) }
}
pub(crate) fn interval(start: u64, end: u64) -> Result<(), Error> {
    if start >= end { Err(Error::Interval) } else { Ok(()) }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ArtifactIdentity {
    wire: WireProfile,
    tenant: String,
    site: String,
    incident: String,
    chain: String,
    artifact: String,
    capture: String,
    recipient_revision: u64,
    recipient_kid: [u8; 32],
    scope_id: String,
}
impl ArtifactIdentity {
    fn parse(o: &Obj,wire:WireProfile) -> Result<Self, Error> {
        Ok(Self {
            wire,
            tenant: id(&o["tenant"], false)?,
            site: id(&o["site"], true)?,
            incident: id(&o["incident"], false)?,
            chain: id(&o["chain"], false)?,
            artifact: id(&o["artifact"], false)?,
            capture: id(&o["capture"], false)?,
            recipient_revision: decimal(&o["recipient_revision"], true)?,
            recipient_kid: fixed(&o["recipient_kid"])?,
            scope_id: id(&o["scope_id"], false)?,
        })
    }
    pub fn wire_profile(&self)->WireProfile{self.wire}
    pub fn tenant(&self) -> &str { &self.tenant }
    pub fn site(&self) -> &str { &self.site }
    pub fn incident(&self) -> &str { &self.incident }
    pub fn artifact(&self) -> &str { &self.artifact }
    pub fn chain(&self) -> &str { &self.chain }
    pub fn scope_id(&self) -> &str { &self.scope_id }
    pub fn capture(&self) -> &str { &self.capture }
    pub fn recipient_revision(&self) -> u64 { self.recipient_revision }
    pub fn recipient_kid(&self) -> &[u8; 32] { &self.recipient_kid }
}

#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    identity: ArtifactIdentity,
    sequence: u64,
    start_ms: u64,
    end_ms: u64,
    /// Exact canonical binding bytes for future HPKE AAD. All binding field
    /// names are ASCII; serde_json's sorted object order is JCS for this
    /// schema, and all values are scalar strings.
    aad: Vec<u8>,
}
impl Binding {
    pub(crate) fn parse_for(v: &Value,wire:WireProfile) -> Result<Self, Error> {
        let o = object(v, &[
            "profile","tenant","site","incident","chain","artifact","capture",
            "recipient_revision","recipient_kid","sequence","scope_id","start_ms",
            "end_ms","payload_schema",
        ])?;
        profile(&o["profile"], wire.name())?;
        profile(&o["payload_schema"], "records-v2")?;
        let start_ms = decimal(&o["start_ms"], false)?;
        let end_ms = decimal(&o["end_ms"], false)?;
        interval(start_ms, end_ms)?;
        let aad = serde_json::to_vec(v).map_err(|_| Error::Binding)?;
        canonical_json::validate_object(&aad).map_err(|_| Error::Canonical)?;
        Ok(Self {
            identity: ArtifactIdentity::parse(o,wire)?,
            sequence: decimal(&o["sequence"], true)?,
            start_ms, end_ms, aad,
        })
    }
    pub fn sequence(&self) -> u64 { self.sequence }
    pub fn aad(&self) -> &[u8] { &self.aad }
    pub fn interval(&self) -> (u64, u64) { (self.start_ms, self.end_ms) }
    pub fn identity(&self) -> &ArtifactIdentity { &self.identity }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Availability { Available, Expired, Deleted }

#[derive(Clone, Eq, PartialEq)]
pub struct Descriptor {
    binding: Binding,
    bytes: u32,
    digest: [u8; 32],
    published_ms: u64,
    availability: Availability,
}
impl Descriptor {
    fn parse(v: &Value,wire:WireProfile) -> Result<Self, Error> {
        let o = object(v, &["binding","bytes","sha256","published_ms","availability"])?;
        let bytes = u32::try_from(decimal(&o["bytes"], true)?).map_err(|_| Error::Bytes)?;
        if !(wire.min_body()..=wire.max_body()).contains(&bytes) {
            return Err(Error::Bytes);
        }
        let availability = match string(&o["availability"])? {
            "available" => Availability::Available,
            "expired" => Availability::Expired,
            "deleted" => Availability::Deleted,
            _ => return Err(Error::Enum),
        };
        Ok(Self {
            binding: Binding::parse_for(&o["binding"],wire)?,
            bytes,
            digest: fixed(&o["sha256"])?,
            published_ms: decimal(&o["published_ms"], false)?,
            availability,
        })
    }
    pub fn binding(&self) -> &Binding { &self.binding }
    pub fn bytes(&self) -> u32 { self.bytes }
    pub fn digest(&self) -> &[u8; 32] { &self.digest }
    pub fn published_ms(&self) -> u64 { self.published_ms }
    pub fn availability(&self) -> Availability { self.availability }
    /// Availability is signed mutable metadata, not immutable chunk identity.
    pub fn same_immutable(&self, other: &Self) -> bool {
        self.binding == other.binding && self.bytes == other.bytes
            && self.digest == other.digest && self.published_ms == other.published_ms
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct Coverage {
    start_ms: u64,
    end_ms: u64,
    scope_id: String,
    kind: Option<String>,
    outcome: Option<String>,
    state: String,
    reason: Option<String>,
    _known_count: Option<u64>,
    key_ref: Option<String>,
}
impl Coverage {
    pub fn interval(&self)->(u64,u64){(self.start_ms,self.end_ms)}
    pub fn scope_id(&self)->&str{&self.scope_id}
    pub fn kind(&self)->Option<&str>{self.kind.as_deref()}
    pub fn outcome(&self)->Option<&str>{self.outcome.as_deref()}
    pub fn state(&self)->&str{&self.state}
    pub fn reason(&self)->Option<&str>{self.reason.as_deref()}
    pub fn known_count(&self)->Option<u64>{self._known_count}
    pub fn key_ref(&self)->Option<&str>{self.key_ref.as_deref()}
    fn parse(v: &Value) -> Result<Self, Error> {
        let o = object(v, &["start_ms","end_ms","scope_id","kind","outcome","state","reason","known_count","key_ref"])?;
        let start_ms = decimal(&o["start_ms"], false)?;
        let end_ms = decimal(&o["end_ms"], false)?;
        interval(start_ms, end_ms)?;
        // The reason registry is still a producer-review item. Accept only
        // opaque bounded identifiers here; no reason authorizes matching.
        let reason = if o["reason"].is_null() { None } else { Some(id(&o["reason"], false)?) };
        let key_ref = if o["key_ref"].is_null() { None } else { Some(id(&o["key_ref"], false)?) };
        if reason.as_deref() == Some("missing_epoch_key")
            || (reason.as_deref() == Some("missing_value_key") && key_ref.is_none()) {
            return Err(Error::Coverage);
        }
        Ok(Self {
            start_ms, end_ms,
            scope_id: id(&o["scope_id"], false)?,
            kind: optional_enum(&o["kind"], &["email","phone","iban","card"])?,
            outcome: optional_enum(&o["outcome"], &["observed_only","forwarded","uncertain"])?,
            state: one_of(&o["state"], &["complete","partial","pending","lost","unknown"])?,
            reason,
            _known_count: nullable_decimal(&o["known_count"])?,
            key_ref,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum State { Admitting, Draining, Final }

/// No Debug to avoid accidental metadata logging. This is intentionally not
/// named VerifiedManifest. It has no authorization or trust semantics.
pub struct UntrustedManifest {
    claims: Vec<u8>,
    identity: ArtifactIdentity,
    revision: u64,
    issued_ms: u64,
    issuer: String,
    state: State,
    scope_label: String,
    descriptors: Vec<Descriptor>,
    observation_start_ms: u64,
    observation_end_ms: Option<u64>,
    coverage: Vec<Coverage>,
}
impl UntrustedManifest {
    pub(crate) fn declares_missing_key(&self, key_ref: &str, observed_ms: u64, kind: &str, outcome: &str) -> bool {
        self.coverage.iter().any(|c| {
            c.reason.as_deref() == Some("missing_value_key") && matches!(c.state.as_str(), "partial" | "lost" | "unknown")
                && c.key_ref.as_deref() == Some(key_ref) && c.start_ms <= observed_ms && observed_ms < c.end_ms
                && c.kind.as_deref().is_none_or(|k| k == kind) && c.outcome.as_deref().is_none_or(|o| o == outcome)
        })
    }
    pub fn coverage_entries(&self)->&[Coverage]{&self.coverage}
    pub fn claims(&self) -> &[u8] { &self.claims }
    pub fn identity(&self) -> &ArtifactIdentity { &self.identity }
    pub fn revision(&self) -> u64 { self.revision }
    pub fn issuer(&self) -> &str { &self.issuer }
    pub fn state(&self) -> State { self.state }
    pub fn scope_label(&self) -> &str { &self.scope_label }
    pub fn issued_ms(&self) -> u64 { self.issued_ms }
    pub fn descriptors(&self) -> &[Descriptor] { &self.descriptors }
    pub fn observation_bounds(&self) -> (u64, Option<u64>) {
        (self.observation_start_ms, self.observation_end_ms)
    }
}

/// Validate a decoded canonical manifest payload. Not an authentication
/// function. The caller still needs the exact JWS and a certified signer.
pub fn parse_untrusted(payload: &[u8]) -> Result<UntrustedManifest, Error> {
    parse_for(payload,WireProfile::ClassicalDraft)
}
pub fn parse_hybrid_untrusted(payload:&[u8])->Result<UntrustedManifest,Error>{
    parse_for(payload,WireProfile::XWingV2)
}
pub(crate) fn parse_for(payload:&[u8],wire:WireProfile)->Result<UntrustedManifest,Error>{
    if payload.len() > evidence_frame::MAX_MANIFEST_BYTES as usize { return Err(Error::Limit); }
    canonical_json::validate_object(payload).map_err(|_| Error::Canonical)?;
    let root: Value = serde_json::from_slice(payload).map_err(|_| Error::Object)?;
    let o = object(&root, &[
        "profile","issuer","issued_ms","tenant","site","incident","chain","artifact",
        "capture","recipient_revision","recipient_kid","revision","scope_id",
        "scope_label","observation_start_ms","observation_end_ms","state","coverage","chunks",
    ])?;
    profile(&o["profile"], wire.name())?;
    let identity = ArtifactIdentity::parse(o,wire)?;
    let revision = decimal(&o["revision"], true)?;
    let issued_ms = decimal(&o["issued_ms"], false)?;
    let issuer = id(&o["issuer"], false)?;
    let scope_label = string(&o["scope_label"])?.to_owned();
    let start = decimal(&o["observation_start_ms"], false)?;
    let end = nullable_decimal(&o["observation_end_ms"])?;
    if let Some(end) = end { interval(start, end)?; }
    let state = match string(&o["state"])? {
        "admitting" => State::Admitting,
        "draining" => State::Draining,
        "final" => State::Final,
        _ => return Err(Error::Enum),
    };
    if state == State::Final && end.is_none() { return Err(Error::Interval); }
    let entries = o["coverage"].as_array().ok_or(Error::Type)?;
    let mut coverage = Vec::new();
    coverage.try_reserve_exact(entries.len()).map_err(|_| Error::Limit)?;
    for v in entries {
        let c = Coverage::parse(v)?;
        if c.scope_id != identity.scope_id || c.start_ms < start
            || end.is_some_and(|e| c.end_ms > e) {
            return Err(Error::Coverage);
        }
        coverage.push(c);
    }
    let chunks = o["chunks"].as_array().ok_or(Error::Type)?;
    if chunks.len() > evidence_frame::MAX_CHUNKS as usize { return Err(Error::Limit); }
    let mut descriptors = Vec::new();
    descriptors.try_reserve_exact(chunks.len()).map_err(|_| Error::Limit)?;
    let mut previous = 0;
    for v in chunks {
        let d = Descriptor::parse(v,wire)?;
        if d.published_ms > issued_ms { return Err(Error::PublicationTime); }
        if d.binding.identity != identity || d.binding.start_ms < start
            || end.is_some_and(|e| d.binding.end_ms > e) {
            return Err(Error::Binding);
        }
        if d.binding.sequence <= previous { return Err(Error::Sequence); }
        previous = d.binding.sequence;
        descriptors.push(d);
    }
    Ok(UntrustedManifest {
        claims: payload.to_vec(),
        identity, revision, issued_ms, issuer, state, scope_label, descriptors,
        observation_start_ms: start, observation_end_ms: end, coverage,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    fn binding(seq: &str) -> Value {
        json!({
            "profile": PROFILE, "tenant":"tenant-test", "site":"example.invalid:8443",
            "incident":"i1","chain":"c1","artifact":"a1","capture":"c2",
            "recipient_revision":"1","recipient_kid": URL_SAFE_NO_PAD.encode([1;32]),
            "scope_id":"s1","sequence":seq,"start_ms":"10","end_ms":"20",
            "payload_schema":"records-v2"
        })
    }
    fn descriptor(seq: &str) -> Value {
        json!({"binding":binding(seq),"bytes":"49","sha256":URL_SAFE_NO_PAD.encode([2;32]),
            "published_ms":"30","availability":"available"})
    }
    fn manifest() -> Value {
        json!({"profile":PROFILE,"issuer":"issuer-test","issued_ms":"31","tenant":"tenant-test",
            "site":"example.invalid:8443","incident":"i1","chain":"c1","artifact":"a1","capture":"c2",
            "recipient_revision":"1","recipient_kid":URL_SAFE_NO_PAD.encode([1;32]),
            "revision":"1","scope_id":"s1","scope_label":"redacted","observation_start_ms":"10",
            "observation_end_ms":"20","state":"final","coverage":[],"chunks":[descriptor("1")]})
    }
    fn parse(v: &Value) -> Result<UntrustedManifest, Error> { parse_untrusted(&crate::canonical_json::test_encode(v)) }
    fn kind(v: &Value) -> Error { parse(v).err().unwrap() }

    #[test]
    fn exact_identity_and_aad() {
        let m = parse(&manifest()).unwrap();
        assert_eq!(m.identity().site(), "example.invalid:8443");
        assert_eq!(m.revision(),1);
        assert_eq!(m.descriptors()[0].binding().aad(),crate::canonical_json::test_encode(&binding("1")));
        assert_eq!(m.descriptors()[0].availability(),Availability::Available);
    }
    #[test]
    fn canonical_decimals_and_intervals() {
        for v in [json!(""),json!("01"),json!("-1"),json!("+1"),json!("18446744073709551616"),json!("0")] {
            assert!(decimal(&v,true).is_err());
        }
        assert_eq!(decimal(&json!("18446744073709551615"),true).unwrap(),u64::MAX);
        assert!(decimal(&json!(1),true).is_err());
        for v in ["9","10"] {
            let mut m = manifest(); m["observation_end_ms"]=json!(v);
            assert_eq!(kind(&m),Error::Interval);
        }
        let mut m = manifest(); m["observation_end_ms"]=Value::Null;
        assert_eq!(kind(&m), Error::Interval);
        m["state"]=json!("admitting");
        assert!(parse(&m).is_ok());
    }
    #[test]
    fn exact_fields_and_binding_must_agree() {
        let mut m=manifest(); m["extra"]=json!("x"); assert_eq!(kind(&m),Error::Fields);
        let mut m=manifest(); m["chunks"][0]["binding"]["site"]=json!("example.invalid");
        assert_eq!(kind(&m),Error::Binding);
        let mut m=manifest(); m["chunks"][0]["binding"]["end_ms"]=json!("21");
        assert_eq!(kind(&m),Error::Binding);
        let mut m=manifest(); m["chunks"]=json!([descriptor("1"),descriptor("1")]);
        assert_eq!(kind(&m),Error::Sequence);
        let mut m=manifest(); m["chunks"][0]["bytes"]=json!("48"); assert_eq!(kind(&m),Error::Bytes);
    }
    #[test]
    fn availability_not_part_of_immutable_descriptor() {
        let old=parse(&manifest()).unwrap();
        let mut m=manifest(); m["chunks"][0]["availability"]=json!("expired");
        let later=parse(&m).unwrap();
        assert!(old.descriptors()[0].same_immutable(&later.descriptors()[0]));
        m["issued_ms"]=json!("32");
        m["chunks"][0]["published_ms"]=json!("32");
        let changed=parse(&m).unwrap();
        assert!(!old.descriptors()[0].same_immutable(&changed.descriptors()[0]));
    }
    #[test]
    fn coverage_requires_consistent_scope_and_declared_missing_key_reference() {
        let mut m=manifest();
        m["coverage"]=json!([{"start_ms":"10","end_ms":"20","scope_id":"s1","kind":null,
            "outcome":null,"state":"partial","reason":"missing_value_key","known_count":null,"key_ref":null}]);
        assert_eq!(kind(&m),Error::Coverage);
        m["coverage"][0]["key_ref"]=json!("k1");
        assert!(parse(&m).is_ok());
        m["coverage"][0]["reason"]=json!("missing_epoch_key");
        assert_eq!(kind(&m),Error::Coverage);
        m["coverage"][0]["reason"]=json!("missing_value_key");
        m["coverage"][0]["scope_id"]=json!("s2");
        assert_eq!(kind(&m),Error::Coverage);
    }
    #[test]
    fn state_scope_and_publication_time() {
        let m = parse(&manifest()).unwrap();
        assert_eq!(m.state(), State::Final);
        assert_eq!(m.scope_label(), "redacted");
        assert_eq!(m.identity().chain(), "c1");
        assert_eq!(m.identity().scope_id(), "s1");
        let mut m = manifest();
        m["chunks"][0]["published_ms"] = json!("32");
        assert_eq!(kind(&m), Error::PublicationTime);
        m["issued_ms"] = json!("32");
        assert!(parse(&m).is_ok());
    }

    #[test]
    fn legacy_payload_schema_is_not_accepted() {
        let mut m = manifest();
        m["chunks"][0]["binding"]["payload_schema"] = json!("records-v1");
        assert_eq!(kind(&m), Error::Profile);
    }

}
