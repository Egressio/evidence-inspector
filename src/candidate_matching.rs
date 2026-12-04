//! Bounded candidate reconciliation against records-v2 derived value keys.
//! The normalizer/registry is an explicit dependency of the caller; no
//! private producer source or implicit profile fallback is embedded here.
//! Structural construction alone does not establish authentication. The
//! isolated crypto bridge verifies the entire selection before using this
//! API. Do not expose it as a production import until qualification passes.
use crate::{
    csv_input::{self, Delimiter, ScanError},
    demo_reconciliation::{Kind, Mapping, Outcomes},
    manifest::ArtifactIdentity,
    payload::{self, KeyIdentity, SyntheticSummary},
};
use std::{collections::{BTreeMap, BTreeSet}, io::BufRead};
use zeroize::Zeroizing;

const MAX_DOMAINS: usize = 64;
const MAX_RECORDS: usize = 100_000;
const MAX_ROWS: u64 = 1_000_000;
const MAX_FIELDS: usize = 32;
const MAX_HITS: usize = 250_000;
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
/// and emit the producer's exact canonical bytes for a whole typed cell.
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
impl Domain {
    fn profile(&self)->Profile<'_>{
        Profile{detector:&self.detector,normalization:&self.normalization,hash:&self.key.hash_version,kind:kind(&self.key.kind)}
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hit {
    pub record_id: String,
    pub observed_ms: u64,
    pub outcomes: Outcomes,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MatchedField {
    pub column: usize,
    pub kind: Kind,
    pub outcomes: Outcomes,
    pub hits: Vec<Hit>,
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
type Fingerprints = BTreeMap<[u8;16],Vec<Hit>>;

/// Owns bounded in-memory key buffers. No Debug, Clone, key export,
/// serialization, or public constructor accepting a bare fingerprint.
pub struct CandidateIndex {
    identity: ArtifactIdentity,
    coverage: SyntheticSummary,
    keys: BTreeMap<KeyIdentity,Zeroizing<[u8;32]>>,
    profiles: BTreeSet<Domain>,
    domains: BTreeMap<Domain,Fingerprints>,
}

/// This entry point intentionally says "structural"; the candidate crypto
/// crate calls it only with authenticated/decrypted selected frames.
pub fn prepare_structural_candidate(candidates:&[payload::Candidate<'_>])->Result<CandidateIndex,Error>{
    let p=payload::validate_for_index(candidates).map_err(Error::Payload)?;
    if p.records.len()>MAX_RECORDS {return Err(Error::Limit);}
    let mut profiles=BTreeSet::new();
    let mut domains:BTreeMap<Domain,Fingerprints>=BTreeMap::new();
    for (record_id,r,matchable) in p.records {
        let domain=Domain{key:r.identity,detector:r.detector,normalization:r.normalization};
        profiles.insert(domain.clone());
        if profiles.len()>MAX_DOMAINS{return Err(Error::Limit);}
        if matchable {
            if !p.keys.contains_key(&domain.key){return Err(Error::Adapter);}
            let h=Hit{record_id,observed_ms:r.observed_ms,outcomes:outcome(&r.outcome)};
            domains.entry(domain).or_default().entry(r.fingerprint).or_default().push(h);
        }
    }
    Ok(CandidateIndex{identity:p.identity,coverage:p.summary,keys:p.keys,profiles,domains})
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
impl CandidateIndex {
    pub fn identity(&self)->&ArtifactIdentity{&self.identity}
    pub fn coverage(&self)->&SyntheticSummary{&self.coverage}

    /// Match only using exact supplied derived keys; no epoch KDF, no raw
    /// PII result, no cross-domain probing and no partial successful output.
    /// The caller must pass the reviewed registry/normalizer implementation.
    /// Empty matchable evidence is distinct from a legitimate zero-match run.
    pub fn reconcile<R:BufRead>(&self,input:R,delimiter:Delimiter,mapping:&[Mapping],
        adapter:&impl Normalizer,mut cancelled:impl FnMut()->bool,mut progress:impl FnMut(u64))
        ->Result<CandidateReport,Error>{
        if self.profiles.iter().any(|d|!adapter.supports(d.profile())) {return Err(Error::Profile);}
        if self.domains.is_empty(){return Err(Error::NoMatchableEvidence);}
        if mapping.is_empty() || mapping.len()>MAX_FIELDS
            || mapping.iter().map(|m|m.column).collect::<BTreeSet<_>>().len()!=mapping.len(){
            return Err(Error::Mapping);
        }
        let mut report=CandidateReport{rows:0,mapped_fields:0,empty_fields:0,invalid_fields:0,no_key_fields:0,matches:Vec::new()};
        let mut hashes=0usize;
        let mut total_hits=0usize;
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
                let mut hits=Vec::new();
                let mut flags=Outcomes::default();
                for (domain,index) in &self.domains {
                    if cancelled(){return Err(Error::Cancelled);}
                    let profile=domain.profile();
                    if profile.kind!=map.kind{continue;}
                    compatible=true;
                    let mut canonical=Zeroizing::new([0u8;MAX_CANONICAL]);
                    let n=match adapter.normalize(profile,cell,&mut canonical){
                        Ok(n) if (1..=MAX_CANONICAL).contains(&n)=>n,
                        Ok(_)=>return Err(Error::Adapter),
                        Err(InvalidCell)=>continue,
                    };
                    accepted=true;
                    hashes=hashes.checked_add(1).ok_or(Error::Limit)?;
                    if hashes>MAX_HASHES{return Err(Error::Limit);}
                    let key=self.keys.get(&domain.key).ok_or(Error::Adapter)?;
                    let digest=blake3::keyed_hash(key,&canonical[..n]);
                    let fp:[u8;16]=digest.as_bytes()[..16].try_into().map_err(|_|Error::Adapter)?;
                    if let Some(found)=index.get(&fp){
                        total_hits=total_hits.checked_add(found.len()).ok_or(Error::Limit)?;
                        if total_hits>MAX_HITS{return Err(Error::Limit);}
                        for h in found {merge_outcomes(&mut flags,h.outcomes);hits.push(h.clone());}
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
}
