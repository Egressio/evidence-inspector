//! Bounded candidate reconciliation against records-v2 derived value keys.
//! The normalizer/registry is an explicit dependency of the caller; no
//! producer detector tables or implicit profile fallback is embedded here.
//! Structural construction alone does not establish authentication. The
//! isolated crypto bridge verifies the entire selection before using this
//! API. Do not expose it as a production import until qualification passes.
use crate::{
    csv_input::{self, Delimiter, ScanError},
    demo_reconciliation::{Kind, Mapping, Outcomes},
    manifest::ArtifactIdentity,
    payload::{self, KeyIdentity, SensitiveFingerprint, SyntheticSummary},
};
use std::{collections::{BTreeMap, BTreeSet}, io::BufRead,sync::Arc};
use zeroize::Zeroizing;

const MAX_DOMAINS: usize = 64;
const MAX_ARTIFACTS: usize = 16;
const MAX_KEYS: usize = 2048;
const MAX_RECORDS: usize = 100_000;
const MAX_ROWS: u64 = 1_000_000;
const MAX_FIELDS: usize = 32;
const MAX_GROUP_LINKS: usize = 2_000_000;
const MAX_MATCHED_ROWS: usize = 100_000;
const MAX_HASHES: usize = 64_000_000;
const MAX_CANONICAL: usize = 254;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile<'a> {
    pub detector: &'a str,
    pub normalization: &'a str,
    pub hash: &'a str,
    pub kind: Kind,
}
/// Implementations must explicitly support the complete version tuple
/// and emit the producer's exact canonical bytes for every accepted whole typed cell.
/// Additional normalizable cells need not satisfy the producer detector.
/// The candidate caller, not an evidence file, selects this adapter.
pub trait Normalizer {
    fn supports(&self, profile: Profile<'_>) -> bool;
    fn normalize(&self, profile: Profile<'_>, cell: &str, out: &mut [u8;MAX_CANONICAL]) -> Result<usize, InvalidCell>;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidCell;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Payload(payload::Error),
    Profile,
    Mapping,
    NoMatchableEvidence,
    Selection,
    ConflictingKey,
    Limit,
    Cancelled,
    Adapter,
    Csv(csv_input::CsvError),
}
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct Domain {
    key: KeyIdentity,
    detector: String,
    normalization: String,
}
fn kind(s:&str)->Kind {
    match s {
        "email"=>Kind::Email, "phone"=>Kind::Phone, "iban"=>Kind::Iban, "card"=>Kind::Card,
        _=>unreachable!("validated payload kind"),
    }
}
/// Proposed exact shared registry. Never treat a detector label as a
/// hash algorithm identifier or accept an arbitrary caller-supplied tuple.
pub const PII_V1: &str = "pii-v1";
pub const PII_V1_HASH: &str = "blake3-keyed-128-v1";

pub fn is_pii_v1(p:Profile<'_>)->bool {
    p.detector == PII_V1 && p.normalization == PII_V1 && p.hash == PII_V1_HASH
}

fn supported_profile(wire:crate::wire_profile::WireProfile,p:Profile<'_>)->bool{
    let fictional=p.hash=="test-only" && p.detector=="test-only" && p.normalization=="test-only";
    fictional || (cfg!(feature="qualification-pii-v1")
        && wire==crate::wire_profile::WireProfile::XWingV2 && is_pii_v1(p))
}
impl Domain {
    fn profile(&self)->Profile<'_>{
        Profile{detector:&self.detector,normalization:&self.normalization,hash:&self.key.hash_version,kind:kind(&self.key.kind)}
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hit {
    /// 1-based selection ordinal; use the associated artifact metadata.
    pub artifact: usize,
    pub record_id: String,
    pub observed_ms: u64,
    pub outcomes: Outcomes,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MatchedField {
    pub column: usize,
    pub kind: Kind,
    pub outcomes: Outcomes,
    pub hits: HitGroups,
}
/// One group is stored once per matched fingerprint/domain. The report
/// contains references to observation groups, not per-row copies of records.
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct ObservationGroup {
    pub id:usize,
    pub hits:Vec<Hit>,
    pub outcomes:Outcomes,
}
#[derive(Clone,Debug,Eq,PartialEq,Default)]
pub struct HitGroups(Vec<Arc<ObservationGroup>>);
impl HitGroups{
    pub fn groups(&self)->impl Iterator<Item=&ObservationGroup>{self.0.iter().map(Arc::as_ref)}
    pub fn iter(&self)->impl Iterator<Item=&Hit>{self.groups().flat_map(|g|g.hits.iter())}
    pub fn len(&self)->usize{self.groups().map(|g|g.hits.len()).sum()}
    pub fn is_empty(&self)->bool{self.0.is_empty()}
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MatchedRow {
    pub row: u64,
    pub fields: Vec<MatchedField>,
    pub outcomes: Outcomes,
}
fn merge_outcomes(a:&mut Outcomes,b:Outcomes){
    a.forwarded|=b.forwarded;
    a.observed_only|=b.observed_only;
    a.uncertain|=b.uncertain;
}
fn outcome(s:&str)->Outcomes {
    Outcomes{forwarded:s=="forwarded",observed_only:s=="observed_only",uncertain:s=="uncertain"}
}
type Fingerprints = BTreeMap<SensitiveFingerprint,Vec<Hit>>;

/// Owns bounded in-memory key buffers. No Debug, Clone, key export,
/// serialization, or public constructor accepting a bare fingerprint.
pub struct StructuralIndex {
    identity: ArtifactIdentity,
    coverage: SyntheticSummary,
    data: IndexData,
}
struct IndexData {
    wire: crate::wire_profile::WireProfile,
    keys: BTreeMap<KeyIdentity,Zeroizing<[u8;32]>>,
    profiles: BTreeSet<Domain>,
    domains: BTreeMap<Domain,Fingerprints>,
}

/// This entry point intentionally says "structural"; the candidate crypto
/// crate calls it only with authenticated/decrypted selected frames.
pub fn prepare_structural_candidate(candidates:&[payload::Candidate<'_>])->Result<StructuralIndex,Error>{
    let p=payload::validate_for_index(candidates).map_err(Error::Payload)?;
    if p.records.len()>MAX_RECORDS {return Err(Error::Limit);}
    let mut profiles=BTreeSet::new();
    let mut domains:BTreeMap<Domain,Fingerprints>=BTreeMap::new();
    let wire=p.identity.wire_profile();
    for (record_id,r,matchable) in p.records {
        let domain=Domain{key:r.identity,detector:r.detector,normalization:r.normalization};
        // The engine, not a caller-supplied normalizer, selects the hash.
        // Real profile only in explicitly enabled hybrid qualification.
        if !supported_profile(wire,domain.profile()){return Err(Error::Profile);}
        profiles.insert(domain.clone());
        if profiles.len()>MAX_DOMAINS{return Err(Error::Limit);}
        let h=Hit{artifact:1,record_id,observed_ms:r.observed_ms,outcomes:outcome(&r.outcome)};
        if matchable {
            if !p.keys.contains_key(&domain.key){return Err(Error::Adapter);}
            domains.entry(domain).or_default().entry(r.fingerprint).or_default().push(h);
        } // Missing-key observations retain their signed coverage counts only.
    }
    Ok(StructuralIndex{identity:p.identity,coverage:p.summary,data:IndexData{wire,keys:p.keys,profiles,domains}})
}

/// A metadata-only selected artifact with authenticated unavailable chunks
/// must be represented explicitly, not fabricated as a zero-match result.
/// Structural constructor only; the candidate crypto caller must verify
/// the revision union before using it.
pub fn prepare_empty_structural_candidate(identity:&ArtifactIdentity)->StructuralIndex{
    StructuralIndex{identity:identity.clone(),coverage:SyntheticSummary{unique_records:0,records_with_keys:0,
        records_declared_missing_key:0,locally_recovered_key_records:0},data:IndexData{
        wire:identity.wire_profile(),keys:BTreeMap::new(),profiles:BTreeSet::new(),domains:BTreeMap::new()}}
}

/// Completed candidate computation only. Does not claim current service
/// coverage, exposure of natural persons, or clearance on a non-match.
pub struct CandidateReport {
    pub(crate) rows: u64,
    pub(crate) mapped_fields: u64,
    pub(crate) empty_fields: u64,
    pub(crate) invalid_fields: u64,
    pub(crate) no_key_fields: u64,
    pub(crate) matches: Vec<MatchedRow>,
}
impl CandidateReport {
    pub fn rows(&self)->u64{self.rows}
    pub fn mapped_fields(&self)->u64{self.mapped_fields}
    pub fn empty_fields(&self)->u64{self.empty_fields}
    pub fn invalid_fields(&self)->u64{self.invalid_fields}
    pub fn no_key_fields(&self)->u64{self.no_key_fields}
    pub fn matches(&self)->&[MatchedRow]{&self.matches}
}
impl StructuralIndex {
    pub fn identity(&self)->&ArtifactIdentity{&self.identity}
    pub fn coverage(&self)->&SyntheticSummary{&self.coverage}

    pub fn reconcile<R:BufRead>(&self,input:R,delimiter:Delimiter,mapping:&[Mapping],
        adapter:&impl Normalizer,cancelled:impl FnMut()->bool,progress:impl FnMut(u64))
        ->Result<CandidateReport,Error>{
        self.data.reconcile(input,delimiter,mapping,adapter,cancelled,progress)
    }
}

/// One explicitly selected artifact with independently checked identity.
pub struct ArtifactSummary {
    identity: ArtifactIdentity,
    coverage: SyntheticSummary,
}
impl ArtifactSummary {
    pub fn identity(&self)->&ArtifactIdentity{&self.identity}
    pub fn coverage(&self)->&SyntheticSummary{&self.coverage}
}

/// Same-tenant selection of distinct artifacts. A repeated artifact must
/// instead be combined by the historical revision planner. Row matches
/// are merged in one CSV pass; evidence records retain their namespaces.
pub struct StructuralSelection {
    artifacts: Vec<ArtifactSummary>,
    data: IndexData,
}
impl StructuralSelection {
    pub fn new(indices:Vec<StructuralIndex>)->Result<Self,Error>{
        if indices.is_empty() || indices.len()>MAX_ARTIFACTS{return Err(Error::Selection);}
        let tenant=indices[0].identity.tenant().to_owned();
        let wire=indices[0].identity.wire_profile();
        let mut artifacts:Vec<ArtifactSummary>=Vec::new();
        let mut data=IndexData{wire,keys:BTreeMap::new(),profiles:BTreeSet::new(),domains:BTreeMap::new()};
        let mut total=0usize;
        // Cross-artifact missing-key recovery is not authorized by the current
        // producer contract. Only locally resolved records enter the selection.
        for index in indices {
            if index.identity.tenant()!=tenant || index.identity.wire_profile()!=wire || artifacts.iter().any(|a|a.identity.artifact()==index.identity.artifact()){
                return Err(Error::Selection);
            }
            total=total.checked_add(index.coverage.unique_records).ok_or(Error::Limit)?;
            if total>MAX_RECORDS{return Err(Error::Limit);}
            let ordinal=artifacts.len()+1;
            artifacts.push(ArtifactSummary{identity:index.identity,coverage:index.coverage});
            // The common tenant and full recorded domain select a single
            // value key. Conflicting copies are never resolved by guessing.
            for (identity,key) in index.data.keys {
                if let Some(old)=data.keys.get(&identity){
                    if old[..]!=key[..]{return Err(Error::ConflictingKey);}
                }else{
                    if data.keys.values().any(|old|old[..]==key[..]){return Err(Error::ConflictingKey);}
                    data.keys.insert(identity,key);
                }
                if data.keys.len()>MAX_KEYS{return Err(Error::Limit);}
            }
            data.profiles.extend(index.data.profiles);
            if data.profiles.len()>MAX_DOMAINS{return Err(Error::Limit);}
            for (domain,fingerprints) in index.data.domains {
                let target=data.domains.entry(domain).or_default();
                for (fp,mut hits) in fingerprints {
                    for hit in &mut hits{hit.artifact=ordinal;}
                    target.entry(fp).or_default().extend(hits);
                }
            }
        }
        // Keep signed missing-key counts unchanged. Do not recover a
        // missing reference from an unrelated artifact, even if its domain
        // is identical. This needs an explicit producer-contract revision.
        Ok(Self{artifacts,data})
    }
    pub fn artifacts(&self)->&[ArtifactSummary]{&self.artifacts}
    pub fn reconcile<R:BufRead>(&self,input:R,delimiter:Delimiter,mapping:&[Mapping],
        adapter:&impl Normalizer,cancelled:impl FnMut()->bool,progress:impl FnMut(u64))
        ->Result<CandidateReport,Error>{
        self.data.reconcile(input,delimiter,mapping,adapter,cancelled,progress)
    }
}
impl IndexData {
    /// Match only using exact supplied derived keys; no epoch KDF, no raw
    /// PII result, no cross-domain probing and no partial successful output.
    /// The caller must pass the reviewed registry/normalizer implementation.
    /// Empty matchable evidence is distinct from a legitimate zero-match run.
    fn reconcile<R:BufRead>(&self,input:R,delimiter:Delimiter,mapping:&[Mapping],
        adapter:&impl Normalizer,mut cancelled:impl FnMut()->bool,mut progress:impl FnMut(u64))
        ->Result<CandidateReport,Error>{
        if self.profiles.iter().any(|d|!supported_profile(self.wire,d.profile())||!adapter.supports(d.profile())) {return Err(Error::Profile);}
        if self.domains.is_empty(){return Err(Error::NoMatchableEvidence);}
        if mapping.is_empty() || mapping.len()>MAX_FIELDS
            || mapping.iter().map(|m|m.column).collect::<BTreeSet<_>>().len()!=mapping.len(){
            return Err(Error::Mapping);
        }
        let mut report=CandidateReport{rows:0,mapped_fields:0,empty_fields:0,invalid_fields:0,no_key_fields:0,matches:Vec::new()};
        let mut attempts=0usize;
        let mut links=0usize;
        let mut groups:BTreeMap<(&Domain,&SensitiveFingerprint),Arc<ObservationGroup>>=BTreeMap::new();
        let result=csv_input::scan_checked(input,delimiter,|number,fields|{
            if cancelled(){return Err(Error::Cancelled);}
            if number==1 {
                if mapping.iter().any(|m|m.column>=fields.len()){return Err(Error::Mapping);}
                return Ok(());
            }
            let row=number-1;
            if row>MAX_ROWS{return Err(Error::Limit);}
            let mut row_matches=Vec::new();
            let mut row_outcomes=Outcomes::default();
            for map in mapping {
                if cancelled(){return Err(Error::Cancelled);}
                report.mapped_fields+=1;
                let cell=&fields[map.column];
                if cell.is_empty(){report.empty_fields+=1;continue;}
                let mut compatible=false;
                let mut accepted=false;
                let mut hits=HitGroups::default();
                let mut flags=Outcomes::default();
                for (domain,index) in &self.domains {
                    if cancelled(){return Err(Error::Cancelled);}
                    let profile=domain.profile();
                    if profile.kind!=map.kind{continue;}
                    compatible=true;
                    attempts=attempts.checked_add(1).ok_or(Error::Limit)?;
                    if attempts>MAX_HASHES{return Err(Error::Limit);}
                    let mut canonical=Zeroizing::new([0u8;MAX_CANONICAL]);
                    let n=match adapter.normalize(profile,cell,&mut canonical){
                        Ok(n) if (1..=MAX_CANONICAL).contains(&n)=>n,
                        Ok(_)=>return Err(Error::Adapter),
                        Err(InvalidCell)=>continue,
                    };
                    accepted=true;
                    let key=self.keys.get(&domain.key).ok_or(Error::Adapter)?;
                    let digest=blake3::keyed_hash(key,&canonical[..n]);
                    let fp=SensitiveFingerprint(digest.as_bytes()[..16].try_into().map_err(|_|Error::Adapter)?);
                    if let Some((stored,found))=index.get_key_value(&fp){
                        links=links.checked_add(1).ok_or(Error::Limit)?;
                        if links>MAX_GROUP_LINKS{return Err(Error::Limit);}
                        let next_id=groups.len()+1;
                        let group=groups.entry((domain,stored)).or_insert_with(||{
                            let mut outcomes=Outcomes::default();
                            for h in found{merge_outcomes(&mut outcomes,h.outcomes);}
                            Arc::new(ObservationGroup{id:next_id,hits:found.clone(),outcomes})
                        });
                        merge_outcomes(&mut flags,group.outcomes);
                        hits.0.push(Arc::clone(group));
                    }
                }
                if !compatible{report.no_key_fields+=1;}
                else if !accepted{report.invalid_fields+=1;}
                if !hits.is_empty(){
                    merge_outcomes(&mut row_outcomes,flags);
                    row_matches.push(MatchedField{column:map.column+1,kind:map.kind,outcomes:flags,hits});
                }
            }
            if !row_matches.is_empty(){
                if report.matches.len()>=MAX_MATCHED_ROWS{return Err(Error::Limit);}
                report.matches.push(MatchedRow{row,fields:row_matches,outcomes:row_outcomes});
            }
            report.rows=row;
            progress(row);
            Ok(())
        });
        match result {
            Ok(s) if s.rows==report.rows && !cancelled()=>Ok(report),
            Ok(_) if cancelled()=>Err(Error::Cancelled),
            Ok(_)=>Err(Error::Limit),
            Err(ScanError::Csv(e))=>Err(Error::Csv(e)),
            Err(ScanError::Consumer(e))=>Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json,Value};
    use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
    use crate::{canonical_json,manifest};
    struct FixtureNormalizer;
    impl Normalizer for FixtureNormalizer {
        fn supports(&self,p:Profile<'_>)->bool{p.detector=="test-only"&&p.normalization=="test-only"&&p.hash=="test-only"}
        fn normalize(&self,_:Profile<'_>,cell:&str,out:&mut[u8;MAX_CANONICAL])->Result<usize,InvalidCell>{
            // Deliberately only synthetic canonical values; NOT pii-v1.
            if !cell.starts_with("demo-")||cell.len()>out.len()||!cell.is_ascii(){return Err(InvalidCell);}
            out[..cell.len()].copy_from_slice(cell.as_bytes());Ok(cell.len())
        }
    }
    #[test]
    fn exact_keyed_matching_preserves_rows_and_outcomes(){
        let f:Value=serde_json::from_str(include_str!("../fixtures/synthetic-envelope-v1.json")).unwrap();
        let wire=f["manifest_jws"].as_str().unwrap();
        let decoded=URL_SAFE_NO_PAD.decode(wire.split('.').nth(1).unwrap()).unwrap();
        let m=manifest::parse_untrusted(&decoded).unwrap();
        let mut p=f["payload"].clone();
        let key:[u8;32]=URL_SAFE_NO_PAD.decode(p["keys"][0]["value_key"].as_str().unwrap()).unwrap().try_into().unwrap();
        p["records"][0]["fingerprint"]=json!(URL_SAFE_NO_PAD.encode(&blake3::keyed_hash(&key,b"demo-alice").as_bytes()[..16]));
        let p=canonical_json::test_encode(&p);
        let index=prepare_structural_candidate(&[payload::Candidate{manifest:&m,sequence:1,plaintext:&p}]).unwrap();
        let map=[Mapping{column:0,kind:Kind::Email},Mapping{column:1,kind:Kind::Phone}];
        let r=index.reconcile(b"email;phone\ndemo-alice;demo-alice\ndemo-alice;\ndemo-bob;\ninvalid;\n".as_slice(),
            Delimiter::Semicolon,&map,&FixtureNormalizer,||false,|_|{}).unwrap();
        assert_eq!(r.rows(),4);
        assert_eq!(r.matches().len(),2);
        assert_eq!(r.matches()[0].fields.len(),1);
        assert!(r.matches()[0].outcomes.forwarded);
        assert_eq!(r.matches()[1].row,2);
        assert_eq!(r.no_key_fields(),1);
        assert_eq!(r.invalid_fields(),1);
        assert!(matches!(index.reconcile(b"email\ndemo-alice\n".as_slice(),Delimiter::Comma,&map[..1],&FixtureNormalizer,||true,|_|{}),Err(Error::Cancelled)));
        assert!(matches!(index.reconcile(b"email;phone\ndemo-alice;x\nbroken\n".as_slice(),Delimiter::Semicolon,&map,&FixtureNormalizer,||false,|_|{}),Err(Error::Csv(_))));
    }

    fn artifact_index(artifact:&str,tenant:&str,key_byte:u8)->StructuralIndex{
        let f:Value=serde_json::from_str(include_str!("../fixtures/synthetic-envelope-v1.json")).unwrap();
        let wire=f["manifest_jws"].as_str().unwrap();
        let decoded=URL_SAFE_NO_PAD.decode(wire.split('.').nth(1).unwrap()).unwrap();
        let mut m:Value=serde_json::from_slice(&decoded).unwrap();
        m["artifact"]=json!(artifact);m["tenant"]=json!(tenant);
        m["chunks"][0]["binding"]["artifact"]=json!(artifact);
        m["chunks"][0]["binding"]["tenant"]=json!(tenant);
        let m=manifest::parse_untrusted(&canonical_json::test_encode(&m)).unwrap();
        let mut p=f["payload"].clone();
        p["binding"]["artifact"]=json!(artifact);
        p["binding"]["tenant"]=json!(tenant);
        let key=[key_byte;32];
        p["keys"][0]["value_key"]=json!(URL_SAFE_NO_PAD.encode(key));
        p["records"][0]["fingerprint"]=json!(URL_SAFE_NO_PAD.encode(&blake3::keyed_hash(&key,b"demo-alice").as_bytes()[..16]));
        let p=canonical_json::test_encode(&p);
        prepare_structural_candidate(&[payload::Candidate{manifest:&m,sequence:1,plaintext:&p}]).unwrap()
    }
    #[test]
    fn union_same_tenant_artifacts_without_double_counting_csv_rows(){
        assert!(matches!(StructuralSelection::new(Vec::new()),Err(Error::Selection)));
        assert!(matches!(StructuralSelection::new((0..17).map(|i|artifact_index(&format!("a-{i}"),"t",7)).collect()),Err(Error::Selection)));
        let select=StructuralSelection::new(vec![artifact_index("a","t",7),artifact_index("b","t",7)]).unwrap();
        let r=select.reconcile(b"email\ndemo-alice\n".as_slice(),Delimiter::Comma,&[Mapping{column:0,kind:Kind::Email}],
            &FixtureNormalizer,||false,|_|{}).unwrap();
        assert_eq!(r.matches().len(),1);
        let hits=&r.matches()[0].fields[0].hits;
        assert_eq!(hits.len(),2);
        assert_eq!(hits.iter().map(|h|h.artifact).collect::<Vec<_>>(),[1,2]);
        assert_eq!(select.artifacts()[1].identity().artifact(),"b");
        assert!(matches!(StructuralSelection::new(vec![artifact_index("a","t",7),artifact_index("b","other",7)]),Err(Error::Selection)));
        assert!(matches!(StructuralSelection::new(vec![artifact_index("a","t",7),artifact_index("a","t",7)]),Err(Error::Selection)));
        assert!(matches!(StructuralSelection::new(vec![artifact_index("a","t",7),artifact_index("b","t",8)]),Err(Error::ConflictingKey)));
    }

    #[test]
    fn large_repeated_observations_share_groups_without_expanded_hit_limit(){
        let mut a=artifact_index("a","t",7);
        let observations=a.data.domains.values_mut().next().unwrap().values_mut().next().unwrap();
        let base=observations[0].clone();
        for n in 1..1000{let mut h=base.clone();h.record_id=format!("record-{n}");observations.push(h);}
        let csv=format!("email\n{}","demo-alice\n".repeat(300));
        let report=a.reconcile(csv.as_bytes(),Delimiter::Comma,&[Mapping{column:0,kind:Kind::Email}],&FixtureNormalizer,||false,|_|{}).unwrap();
        assert_eq!(report.matches().len(),300);
        let first=&report.matches()[0].fields[0].hits.0[0];
        let last=&report.matches()[299].fields[0].hits.0[0];
        assert!(Arc::ptr_eq(first,last));assert_eq!(first.hits.len(),1000);
    }
    #[test]
    fn unknown_hash_is_not_authorized_by_a_permissive_normalizer(){
        let mut a=artifact_index("a","t",7);
        let mut d=a.data.profiles.pop_first().unwrap();d.key.hash_version="future".to_owned();a.data.profiles.insert(d);
        struct Permissive;
        impl Normalizer for Permissive{
            fn supports(&self,_:Profile<'_>)->bool{true}
            fn normalize(&self,_:Profile<'_>,_:&str,_:&mut[u8;MAX_CANONICAL])->Result<usize,InvalidCell>{panic!("must not scan")}
        }
        assert!(matches!(a.reconcile(b"email\ndemo-alice\n".as_slice(),Delimiter::Comma,&[Mapping{column:0,kind:Kind::Email}],&Permissive,||false,|_|{}),Err(Error::Profile)));
    }
    #[test]
    fn declared_gap_is_not_recovered_across_artifacts(){
        let mut a=artifact_index("a","t",7);
        a.data.domains.clear();a.data.keys.clear();
        a.coverage.records_with_keys=0;a.coverage.records_declared_missing_key=1;
        let alone=StructuralSelection::new(vec![a]).unwrap();
        assert_eq!(alone.artifacts()[0].coverage().records_declared_missing_key,1);
        assert_eq!(alone.artifacts()[0].coverage().locally_recovered_key_records,0);
        assert!(matches!(alone.reconcile(b"email\ndemo-alice\n".as_slice(),Delimiter::Comma,&[Mapping{column:0,kind:Kind::Email}],&FixtureNormalizer,||false,|_|{}),Err(Error::NoMatchableEvidence)));
        let mut a=artifact_index("a","t",7);
        a.data.domains.clear();a.data.keys.clear();
        a.coverage.records_with_keys=0;a.coverage.records_declared_missing_key=1;
        let s=StructuralSelection::new(vec![a,artifact_index("b","t",7)]).unwrap();
        assert_eq!(s.artifacts()[0].coverage().locally_recovered_key_records,0);
        assert_eq!(s.artifacts()[0].coverage().records_declared_missing_key,1);
        let report=s.reconcile(b"email\ndemo-alice\n".as_slice(),Delimiter::Comma,&[Mapping{column:0,kind:Kind::Email}],&FixtureNormalizer,||false,|_|{}).unwrap();
        assert_eq!(report.matches()[0].fields[0].hits.len(),1);
        assert_eq!(report.matches()[0].fields[0].hits.iter().next().unwrap().artifact,2);
    }

    #[test]
    fn exact_pii_registry_is_opt_in_hybrid_only(){
        use crate::wire_profile::WireProfile::*;
        let p=Profile{detector:PII_V1,normalization:PII_V1,hash:PII_V1_HASH,kind:Kind::Phone};
        assert!(is_pii_v1(p));
        assert!(!supported_profile(ClassicalDraft,p));
        assert_eq!(supported_profile(XWingV2,p),cfg!(feature="qualification-pii-v1"));
        for changed in [Profile{detector:"pii-v0",..p},Profile{normalization:"pii-v0",..p},Profile{hash:"blake3",..p}]{
            assert!(!supported_profile(XWingV2,changed));
        }
    }

    #[test]
    fn hybrid_pii_registry_reaches_index_and_matching(){
        let f:Value=serde_json::from_str(include_str!("../fixtures/synthetic-envelope-v1.json")).unwrap();
        let decoded=URL_SAFE_NO_PAD.decode(f["manifest_jws"].as_str().unwrap().split('.').nth(1).unwrap()).unwrap();
        let mut m:Value=serde_json::from_slice(&decoded).unwrap();
        let mut p=f["payload"].clone();
        m["profile"]=json!("egressio-evidence-v2");
        p["binding"]["profile"]=json!("egressio-evidence-v2");
        m["chunks"][0]["binding"]=p["binding"].clone();
        m["chunks"][0]["bytes"]=json!("1200");
        let m=manifest::parse_hybrid_untrusted(&canonical_json::test_encode(&m)).unwrap();
        p["keys"][0]["hash_version"]=json!(PII_V1_HASH);
        p["records"][0]["hash_version"]=json!(PII_V1_HASH);
        p["records"][0]["detector_version"]=json!(PII_V1);
        p["records"][0]["normalization_version"]=json!(PII_V1);
        let key:[u8;32]=URL_SAFE_NO_PAD.decode(p["keys"][0]["value_key"].as_str().unwrap()).unwrap().try_into().unwrap();
        p["records"][0]["fingerprint"]=json!(URL_SAFE_NO_PAD.encode(&blake3::keyed_hash(&key,b"demo-alice").as_bytes()[..16]));
        let p=canonical_json::test_encode(&p);
        let result=prepare_structural_candidate(&[payload::Candidate{manifest:&m,sequence:1,plaintext:&p}]);
        if !cfg!(feature="qualification-pii-v1"){
            assert!(matches!(result,Err(Error::Profile)));
            return;
        }
        // Deliberately fictional adapter, not an implementation of pii-v1.
        struct WiringOnly;
        impl Normalizer for WiringOnly{
            fn supports(&self,p:Profile<'_>)->bool{is_pii_v1(p)}
            fn normalize(&self,p:Profile<'_>,cell:&str,out:&mut[u8;MAX_CANONICAL])->Result<usize,InvalidCell>{
                if !self.supports(p){return Err(InvalidCell);}
                FixtureNormalizer.normalize(p,cell,out)
            }
        }
        let index=result.unwrap();
        let mapping=[Mapping{column:0,kind:Kind::Email}];
        let report=index.reconcile(b"email\ndemo-alice\ndemo-bob\n".as_slice(),Delimiter::Comma,&mapping,&WiringOnly,||false,|_|{}).unwrap();
        assert_eq!(report.rows(),2);
        assert_eq!(report.matches().len(),1);
        assert_eq!(report.matches()[0].row,1);
        assert!(matches!(index.reconcile(b"email\ndemo-alice\n".as_slice(),Delimiter::Comma,&mapping,&FixtureNormalizer,||false,|_|{}),Err(Error::Profile)));
    }

}
