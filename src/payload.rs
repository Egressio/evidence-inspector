//! Structural payload validation for synthetic EI-0 fixtures only.
//! No HPKE, no authentication, no normalization or hashing. This module
//! deliberately does not expose a production decrypt/match API. Real
//! plaintext must not be passed before secret-memory handling is qualified.
use crate::{canonical_json, manifest::{self, Binding, UntrustedManifest}};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};
use std::{collections::{BTreeMap, BTreeSet}, fmt, net::IpAddr};

const MAX_KEYS: usize = 2048;
const MAX_RECORDS: usize = 100_000;
const MAX_TOTAL_RECORDS: usize = 100_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Canonical,
    Schema,
    Binding,
    Limit,
    IdentityConflict,
    SecretConflict,
    RecordConflict,
    ChunkConflict,
    UnreferencedKey,
    MissingKey,
    AddressPrefix,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Synthetic payload validation: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<manifest::Error> for Error {
    fn from(_: manifest::Error) -> Self { Error::Schema }
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct KeyIdentity {
    // Tenant is fixed by the validated artifact identity for this entire run.
    pub(crate) site: String,
    pub(crate) kind: String,
    pub(crate) hash_version: String,
    pub(crate) authority: String,
    pub(crate) generation: String,
    pub(crate) epoch: u32,
}
impl KeyIdentity {
    fn parse(o: &manifest::Obj, site: &str) -> Result<Self, Error> {
        Ok(Self {
            site: site.to_owned(),
            kind: manifest::one_of(&o["kind"], &["email", "phone", "iban", "card"])?,
            hash_version: manifest::id(&o["hash_version"], false)?,
            authority: manifest::id(&o["authority"],false)?,
            generation: manifest::id(&o["generation"],false)?,
            epoch: u32::try_from(manifest::decimal(&o["epoch"],false)?).map_err(|_|Error::Schema)?,
        })
    }
}
struct Key {
    reference: String,
    identity: KeyIdentity,
    value_key: Zeroizing<[u8;32]>,
}
impl Key {
    fn parse(v: &Value, binding: &Binding) -> Result<Self, Error> {
        let o=manifest::object(v,&["key_ref","authority","generation","epoch","site","kind","hash_version","value_key"])?;
        let site = manifest::id(&o["site"], true)?;
        if site != binding.identity().site() { return Err(Error::Binding); }
        Ok(Self {
            reference:manifest::id(&o["key_ref"],false)?,
            identity:KeyIdentity::parse(o, &site)?,
            value_key:decode_value_key(&o["value_key"])?,
        })
    }
}
// Best-effort wiping of the parsed tree, including malformed schema
// returns. The canonical gate runs first; serde_json internals/allocator
// copies and OS memory remain separate qualification requirements.
struct WipingValue(Value);
impl Drop for WipingValue {
    fn drop(&mut self) {
        fn wipe(v: &mut Value) {
            match v {
                Value::String(s) => s.zeroize(),
                Value::Array(a) => a.iter_mut().for_each(wipe),
                Value::Object(o) => {
                    for (mut key, mut value) in std::mem::take(o) {
                        key.zeroize();
                        wipe(&mut value);
                    }
                }
                _ => (),
            }
        }
        wipe(&mut self.0);
    }
}
fn decode_value_key(v:&Value)->Result<Zeroizing<[u8;32]>,Error>{
    use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
    let text=manifest::string(v)?;
    if text.len()!=43 || !text.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'){
        return Err(Error::Schema);
    }
    let mut scratch=Zeroizing::new([0u8;33]);
    if URL_SAFE_NO_PAD.decode_slice(text,&mut scratch[..]).map_err(|_|Error::Schema)?!=32{
        return Err(Error::Schema);
    }
    let mut key=Zeroizing::new([0u8;32]);
    key.copy_from_slice(&scratch[..32]);
    let mut encoded=Zeroizing::new([0u8;43]);
    if URL_SAFE_NO_PAD.encode_slice(&key[..],&mut encoded[..]).map_err(|_|Error::Schema)?!=43
        || encoded[..]!=text.as_bytes()[..] {return Err(Error::Schema);}
    Ok(key)
}
fn decode_fingerprint(v:&Value)->Result<SensitiveFingerprint,Error>{
    use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
    let text=manifest::string(v)?;
    if text.len()!=22{return Err(Error::Schema);}
    let mut scratch=Zeroizing::new([0u8;18]);
    if URL_SAFE_NO_PAD.decode_slice(text,&mut scratch[..]).map_err(|_|Error::Schema)?!=16{return Err(Error::Schema);}
    let mut fp=SensitiveFingerprint([0u8;16]);
    fp.0.copy_from_slice(&scratch[..16]);
    let mut encoded=Zeroizing::new([0u8;22]);
    if URL_SAFE_NO_PAD.encode_slice(&fp.0,&mut encoded[..]).map_err(|_|Error::Schema)?!=22 || encoded[..]!=text.as_bytes()[..]{
        return Err(Error::Schema);
    }
    Ok(fp)
}
fn optional_id(v:&Value) -> Result<Option<String>,Error> {
    if v.is_null() { Ok(None) } else { Ok(Some(manifest::id(v,false)?)) }
}
fn optional_text(v:&Value) -> Result<Option<String>,Error> {
    if v.is_null() { Ok(None) } else { Ok(Some(manifest::string(v)?.to_owned())) }
}
fn prefix(v:&Value) -> Result<Option<String>,Error> {
    if v.is_null() { return Ok(None); }
    let raw=manifest::string(v)?;
    let (address, bits)=raw.split_once('/').ok_or(Error::AddressPrefix)?;
    let ip:IpAddr=address.parse().map_err(|_|Error::AddressPrefix)?;
    if ip.to_string()!=address { return Err(Error::AddressPrefix); }
    match ip {
        IpAddr::V4(a) if bits=="24" && u32::from(a)&0xff==0 => (),
        IpAddr::V6(a) if bits=="64" && u128::from(a)&u128::from(u64::MAX)==0 => (),
        _=>return Err(Error::AddressPrefix),
    }
    Ok(Some(raw.to_owned()))
}
#[derive(Clone,Eq,PartialEq,Ord,PartialOrd)]
pub(crate) struct SensitiveFingerprint(pub(crate) [u8;16]);
impl Drop for SensitiveFingerprint{fn drop(&mut self){self.0.zeroize();}}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Record {
    pub(crate) reference:String,
    pub(crate) identity:KeyIdentity,
    pub(crate) detector:String,
    pub(crate) normalization:String,
    pub(crate) fingerprint:SensitiveFingerprint,
    pub(crate) observed_ms:u64,
    pub(crate) outcome:String,
    endpoint:Option<String>,
    context:Option<String>,
    prefix:Option<String>,
}
impl Record {
    fn parse(v:&Value,binding:&Binding) -> Result<(String,Self),Error> {
        let o=manifest::object(v,&[
            "id","key_ref","authority","generation","epoch","kind","detector_version",
            "normalization_version","hash_version","fingerprint","observed_ms","outcome",
            "endpoint_template","context_label","ip_prefix",
        ])?;
        let observed_ms=manifest::decimal(&o["observed_ms"],false)?;
        let (start,end)=binding.interval();
        if observed_ms<start || observed_ms>=end { return Err(Error::Binding); }
        Ok((manifest::id(&o["id"],false)?,Self{
            reference:manifest::id(&o["key_ref"],false)?,
            identity:KeyIdentity::parse(o, binding.identity().site())?,
            // Registry validation and normalisation parity are separate gates.
            detector:manifest::id(&o["detector_version"],false)?,
            normalization:manifest::id(&o["normalization_version"],false)?,
            fingerprint:decode_fingerprint(&o["fingerprint"])?,
            observed_ms,
            outcome:manifest::one_of(&o["outcome"],&["observed_only","forwarded","uncertain"])?,
            endpoint:optional_text(&o["endpoint_template"])?,
            context:optional_id(&o["context_label"])?,
            prefix:prefix(&o["ip_prefix"])?,
        }))
    }
}

/// A selected synthetic payload and its proposed outer descriptor. The
/// associated manifest and descriptor MUST later be authenticated; this
/// test foundation uses only untrusted structures, not real customer data.
pub struct Candidate<'a> {
    pub manifest:&'a UntrustedManifest,
    pub sequence:u64,
    pub plaintext:&'a [u8],
}
#[derive(Debug,Eq,PartialEq)]
pub struct SyntheticSummary {
    pub unique_records:usize,
    pub records_with_keys:usize,
    pub records_declared_missing_key:usize,
    pub locally_recovered_key_records:usize,
}
struct RecordState {
    record:Record,
    all_occurrences_declare_gap:bool,
    some_occurrence_declares_gap:bool,
}

/// Check synthetic plaintext chunks belonging to ONE immutable recipient
/// artifact. Never count records as matches; unknown profiles remain
/// unqualified. On real evidence the caller would first verify all JWS,
/// descriptors and AEAD, and use a memory-safe secret handling design.
pub fn validate_synthetic(candidates:&[Candidate<'_>]) -> Result<SyntheticSummary,Error> {
    validate_for_index(candidates).map(|p|p.summary)
}

/// Validated structure only, not a signature/AEAD proof. Private to the
/// crate; no key export or successful real-data result at this boundary.
pub(crate) struct ValidatedPayload {
    pub(crate) summary: SyntheticSummary,
    pub(crate) identity: manifest::ArtifactIdentity,
    pub(crate) keys: BTreeMap<KeyIdentity,Zeroizing<[u8;32]>>,
    pub(crate) records: Vec<(String,Record,bool)>,
}

pub(crate) fn validate_for_index(candidates:&[Candidate<'_>]) -> Result<ValidatedPayload,Error> {
    if candidates.is_empty() || candidates.len()>2048 { return Err(Error::Limit); }
    let identity=candidates[0].manifest.identity();
    let mut refs:BTreeMap<String,KeyIdentity>=BTreeMap::new();
    let mut value_keys:BTreeMap<KeyIdentity,Zeroizing<[u8;32]>>=BTreeMap::new();
    let mut keys_present:BTreeMap<String,KeyIdentity>=BTreeMap::new();
    let mut records:BTreeMap<String,RecordState>=BTreeMap::new();
    let mut total=0usize;
    let mut seen_chunks: BTreeMap<u64, (&manifest::Descriptor, &[u8])> = BTreeMap::new();
    for c in candidates {
        let mut local_keys = BTreeSet::new();
        let mut referenced = BTreeSet::new();
        if c.manifest.identity()!=identity { return Err(Error::Binding); }
        let descriptor=c.manifest.descriptors().binary_search_by_key(&c.sequence,|d|d.binding().sequence())
            .ok().map(|i|&c.manifest.descriptors()[i]).ok_or(Error::Binding)?;
        // Compare both the immutable outer descriptor and exact canonical
        // plaintext of every repeated sequence; never merge different bodies.
        if let Some((old_descriptor, old_plaintext)) = seen_chunks.get(&c.sequence) {
            if !old_descriptor.same_immutable(descriptor) || *old_plaintext != c.plaintext {
                return Err(Error::ChunkConflict);
            }
        } else {
            seen_chunks.insert(c.sequence, (descriptor, c.plaintext));
        }
        // Re-evaluate the coverage claim for each selected occurrence, even
        // when the body is identical, to preserve missing-key semantics.
        canonical_json::validate_object(c.plaintext).map_err(|_|Error::Canonical)?;
        let value=WipingValue(serde_json::from_slice(c.plaintext).map_err(|_|Error::Canonical)?);
        let o=manifest::object(&value.0,&["binding","keys","records"])?;
        let binding=Binding::parse_for(&o["binding"],descriptor.binding().identity().wire_profile())?;
        if &binding!=descriptor.binding() { return Err(Error::Binding); }
        let keys=o["keys"].as_array().ok_or(Error::Schema)?;
        let rows=o["records"].as_array().ok_or(Error::Schema)?;
        if keys.len()>MAX_KEYS || rows.len()>MAX_RECORDS { return Err(Error::Limit); }
        total=total.checked_add(rows.len()).ok_or(Error::Limit)?;
        if total>MAX_TOTAL_RECORDS { return Err(Error::Limit); }
        for k in keys {
            let k=Key::parse(k, &binding)?;
            local_keys.insert(k.reference.clone());
            check_ref(&mut refs,&k.reference,&k.identity)?;
            if let Some(old)=value_keys.get(&k.identity) {
                if old[..]!=k.value_key[..] { return Err(Error::SecretConflict); }
            } else {
                if value_keys.len()>=MAX_KEYS { return Err(Error::Limit); }
                // Catch accidental reuse under distinct full identities. This
                // does not prove a key was derived rather than a parent secret.
                if value_keys.values().any(|old|old[..]==k.value_key[..]){return Err(Error::SecretConflict);}
                value_keys.insert(k.identity.clone(),k.value_key);
            }
            if !keys_present.contains_key(&k.reference) && keys_present.len()>=MAX_KEYS {
                return Err(Error::Limit);
            }
            keys_present.insert(k.reference,k.identity);
        }
        for v in rows {
            let (id,r)=Record::parse(v,&binding)?;
            check_ref(&mut refs,&r.reference,&r.identity)?;
            referenced.insert(r.reference.clone());
            let gap=c.manifest.declares_missing_key(&r.reference,r.observed_ms,&r.identity.kind,&r.outcome);
            if let Some(old)=records.get_mut(&id) {
                if old.record!=r { return Err(Error::RecordConflict); }
                old.all_occurrences_declare_gap &= gap;
                old.some_occurrence_declares_gap |= gap;
            } else {
                records.insert(id,RecordState{
                    record:r,all_occurrences_declare_gap:gap,some_occurrence_declares_gap:gap,
                });
            }
        }
        // Each included key must be justified by a record in this payload.
        // A different chunk cannot legitimize an otherwise unused key.
        // Missing-key recovery still uses the global, validated key map.
        if !local_keys.is_subset(&referenced) {
            return Err(Error::UnreferencedKey);
        }
    }
    let mut summary=SyntheticSummary {
        unique_records:records.len(),records_with_keys:0,
        records_declared_missing_key:0,locally_recovered_key_records:0,
    };
    let mut checked_records=Vec::new();
    for (id,state) in records {
        let r=state.record;
        // A missing reference cannot silently alias a different reference,
        // even if the full identity happens to be known elsewhere.
        let matchable=keys_present.get(&r.reference)==Some(&r.identity);
        if matchable {
            summary.records_with_keys+=1;
            if state.some_occurrence_declares_gap { summary.locally_recovered_key_records+=1; }
        } else if state.all_occurrences_declare_gap {
            summary.records_declared_missing_key+=1;
        } else { return Err(Error::MissingKey); }
        checked_records.push((id,r,matchable));
    }
    Ok(ValidatedPayload{summary,identity:identity.clone(),keys:value_keys,records:checked_records})
}
fn check_ref(refs:&mut BTreeMap<String,KeyIdentity>,reference:&str,identity:&KeyIdentity)->Result<(),Error>{
    if let Some(old)=refs.get(reference) {
        if old!=identity { return Err(Error::IdentityConflict); }
    } else {
        if refs.len()>=MAX_KEYS { return Err(Error::Limit); }
        refs.insert(reference.to_owned(),identity.clone());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
    fn binding(seq:u64)->Value {
        json!({"profile":"egressio-evidence-v1","tenant":"t1","site":"example.invalid",
            "incident":"i1","chain":"c1","artifact":"a1","capture":"c2","recipient_revision":"1",
            "recipient_kid":URL_SAFE_NO_PAD.encode([1;32]),"scope_id":"s1",
            "sequence":seq.to_string(),"start_ms":"10","end_ms":"20","payload_schema":"records-v2"})
    }
    fn manifest(gap:bool)->UntrustedManifest {
        let coverage=if gap {json!([{"start_ms":"10","end_ms":"20","scope_id":"s1","kind":"email",
            "outcome":"forwarded","state":"partial","reason":"missing_value_key","known_count":"1","key_ref":"k1"}])}
            else {json!([])};
        let chunks:Vec<_>=(1..=2).map(|seq|json!({"binding":binding(seq),"bytes":"49",
            "sha256":URL_SAFE_NO_PAD.encode([2;32]),"published_ms":"30","availability":"available"})).collect();
        let v=json!({"profile":"egressio-evidence-v1","issuer":"issuer-test","issued_ms":"40",
            "tenant":"t1","site":"example.invalid","incident":"i1","chain":"c1","artifact":"a1","capture":"c2",
            "recipient_revision":"1","recipient_kid":URL_SAFE_NO_PAD.encode([1;32]),"revision":"1",
            "scope_id":"s1","scope_label":"redacted","observation_start_ms":"10","observation_end_ms":"20",
            "state":"final","coverage":coverage,"chunks":chunks});
        manifest::parse_untrusted(&crate::canonical_json::test_encode(&v)).unwrap()
    }
    fn key()->Value {json!({"key_ref":"k1","authority":"a1","generation":"g1","epoch":"7","site":"example.invalid","kind":"email","hash_version":"test","value_key":URL_SAFE_NO_PAD.encode([3;32])})}
    fn record()->Value {json!({"id":"r1","key_ref":"k1","authority":"a1","generation":"g1","epoch":"7",
        "kind":"email","detector_version":"test","normalization_version":"test","hash_version":"test",
        "fingerprint":URL_SAFE_NO_PAD.encode([4;16]),"observed_ms":"15","outcome":"forwarded",
        "endpoint_template":null,"context_label":"random-label","ip_prefix":"192.0.2.0/24"})}
    fn payload(seq:u64,keys:Value,records:Value)->Vec<u8>{
        crate::canonical_json::test_encode(&json!({"binding":binding(seq),"keys":keys,"records":records}))
    }
    fn candidate<'a>(m:&'a UntrustedManifest,seq:u64,p:&'a [u8])->Candidate<'a>{
        Candidate{manifest:m,sequence:seq,plaintext:p}
    }
    #[test]
    fn declared_gap_is_not_a_match_and_can_be_recovered() {
        let m=manifest(true);
        let a=payload(1,json!([]),json!([record()]));
        let b=payload(2,json!([key()]),json!([record()]));
        let s=validate_synthetic(&[candidate(&m,1,&a)]).unwrap();
        assert_eq!(s.records_declared_missing_key,1); assert_eq!(s.records_with_keys,0);
        let s=validate_synthetic(&[candidate(&m,1,&a),candidate(&m,2,&b)]).unwrap();
        assert_eq!(s.unique_records,1);assert_eq!(s.records_with_keys,1);
        assert_eq!(s.locally_recovered_key_records,1);
        let m=manifest(false);
        assert_eq!(validate_synthetic(&[candidate(&m,1,&a)]),Err(Error::MissingKey));
    }
    #[test]
    fn mismatched_key_identity_fails_even_with_gap() {
        let m=manifest(true);
        let mut r=record();r["epoch"]=json!("8");
        let p=payload(1,json!([key()]),json!([r]));
        assert_eq!(validate_synthetic(&[candidate(&m,1,&p)]),Err(Error::IdentityConflict));
        let mut k=key();k["value_key"]=json!(URL_SAFE_NO_PAD.encode([5;32]));
        let p=payload(1,json!([key(),k]),json!([record()]));
        assert_eq!(validate_synthetic(&[candidate(&m,1,&p)]),Err(Error::SecretConflict));
    }
    #[test]
    fn record_conflict_and_scope_are_rejected() {
        let m=manifest(true);
        let mut r=record();r["outcome"]=json!("uncertain");
        let p=payload(1,json!([key()]),json!([record(),r]));
        assert_eq!(validate_synthetic(&[candidate(&m,1,&p)]),Err(Error::RecordConflict));
        let mut r=record();r["observed_ms"]=json!("20");
        let p=payload(1,json!([key()]),json!([r]));
        assert_eq!(validate_synthetic(&[candidate(&m,1,&p)]),Err(Error::Binding));
        let p=payload(2,json!([key()]),json!([record()]));
        assert_eq!(validate_synthetic(&[candidate(&m,1,&p)]),Err(Error::Binding));
    }
    #[test]
    fn only_canonical_truncated_network_prefixes() {
        for p in ["192.0.2.0/24","2001:db8::/64"] { assert!(prefix(&json!(p)).is_ok()); }
        for p in ["192.0.2.1/24","192.0.2.0/32","2001:db8::1/64","2001:0db8::/64","2001:db8::/128"] {
            assert_eq!(prefix(&json!(p)),Err(Error::AddressPrefix));
        }
    }
    #[test]
    fn same_sequence_cannot_have_different_plaintext() {
        let m=manifest(false);
        let a=payload(1,json!([key()]),json!([record()]));
        let mut r=record(); r["id"]=json!("r2");
        let b=payload(1,json!([key()]),json!([record(),r]));
        assert_eq!(validate_synthetic(&[candidate(&m,1,&a),candidate(&m,1,&b)]),Err(Error::ChunkConflict));
        let s=validate_synthetic(&[candidate(&m,1,&a),candidate(&m,1,&a)]).unwrap();
        assert_eq!(s.unique_records,1);
    }
    #[test]
    fn unused_keys_are_rejected_but_cross_chunk_recovery_is_allowed() {
        let m=manifest(true);
        let a=payload(1,json!([key()]),json!([]));
        assert_eq!(validate_synthetic(&[candidate(&m,1,&a)]),Err(Error::UnreferencedKey));
        let b=payload(2,json!([]),json!([record()]));
        assert_eq!(validate_synthetic(&[candidate(&m,1,&a),candidate(&m,2,&b)]),Err(Error::UnreferencedKey));
        assert_eq!(validate_synthetic(&[candidate(&m,2,&b),candidate(&m,1,&a)]),Err(Error::UnreferencedKey));

        // A key legitimately referenced by a different record in its own
        // payload can still recover an identical missing key in another.
        let mut r=record(); r["id"]=json!("r2");
        let a=payload(1,json!([key()]),json!([r]));
        let s=validate_synthetic(&[candidate(&m,2,&b),candidate(&m,1,&a)]).unwrap();
        assert_eq!(s.unique_records,2);
        assert_eq!(s.records_with_keys,2);
        assert_eq!(s.locally_recovered_key_records,2);
    }

    #[test]
    fn legacy_parent_secret_and_cross_domain_references_fail() {
        let m = manifest(true);
        let mut old = key();
        let fields = old.as_object_mut().unwrap();
        let bytes = fields.remove("value_key").unwrap();
        for field in ["site", "kind", "hash_version"] {
            fields.remove(field);
        }
        fields.insert("secret".to_owned(), bytes);
        let p = payload(1, json!([old]), json!([record()]));
        assert_eq!(validate_synthetic(&[candidate(&m,1,&p)]), Err(Error::Schema));

        let mut wrong_site = key();
        wrong_site["site"] = json!("example.invalid:8443");
        let p = payload(1, json!([wrong_site]), json!([record()]));
        assert_eq!(validate_synthetic(&[candidate(&m,1,&p)]), Err(Error::Binding));
        for (field, wrong) in [("kind","phone"), ("hash_version","other-hash")] {
            let mut k = key();
            k[field] = json!(wrong);
            let p = payload(1, json!([k]), json!([record()]));
            assert_eq!(validate_synthetic(&[candidate(&m,1,&p)]), Err(Error::IdentityConflict));
            let mut r = record();
            r[field] = json!(wrong);
            let a = payload(1, json!([]), json!([record()]));
            let b = payload(2, json!([key()]), json!([r]));
            assert_eq!(validate_synthetic(&[candidate(&m,1,&a),candidate(&m,2,&b)]), Err(Error::IdentityConflict));
        }
    }

    #[test]
    fn different_kinds_in_one_epoch_use_separate_derived_keys() {
        let m = manifest(false);
        let mut k2 = key();
        k2["key_ref"] = json!("k2");
        k2["kind"] = json!("phone");
        k2["value_key"] = json!(URL_SAFE_NO_PAD.encode([5;32]));
        let mut r2 = record();
        r2["id"] = json!("r2");
        r2["key_ref"] = json!("k2");
        r2["kind"] = json!("phone");
        let p = payload(1, json!([key(),k2]), json!([record(),r2]));
        let result = validate_synthetic(&[candidate(&m,1,&p)]).unwrap();
        assert_eq!(result.records_with_keys, 2);
        let mut reused=key();reused["key_ref"]=json!("k2");reused["kind"]=json!("phone");
        let mut second=record();second["id"]=json!("r2");second["key_ref"]=json!("k2");second["kind"]=json!("phone");
        let p=payload(1,json!([key(),reused]),json!([record(),second]));
        assert_eq!(validate_synthetic(&[candidate(&m,1,&p)]),Err(Error::SecretConflict));
    }

}
