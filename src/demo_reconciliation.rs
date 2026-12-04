//! Bounded exact matching foundation, exercised only with embedded synthetic
//! fixtures. No public constructor of an evidence index, no customer file
//! command, no independent reimplementation of the proxy's PII grammar.
use crate::csv_input::{self, Delimiter, ScanError};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeMap, BTreeSet}, fmt, io::BufRead};

const MAX_DOMAINS: usize = 64;
const MAX_ENTRIES: usize = 100_000;
const MAX_ROWS: u64 = 1_000_000;
const MAX_MATCHED_ROWS: usize = 100_000;
const MAX_HITS: usize = 250_000;
const MAX_COLUMNS: usize = 32;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Kind { Email, Phone, Iban, Card }
impl Kind {
    pub fn label(self) -> &'static str {
        match self { Self::Email=>"email",Self::Phone=>"phone",Self::Iban=>"iban",Self::Card=>"card" }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub struct Outcomes {
    pub forwarded: bool,
    pub observed_only: bool,
    pub uncertain: bool,
}
impl Outcomes {
    fn union(&mut self, other: Self) {
        self.forwarded |= other.forwarded;
        self.observed_only |= other.observed_only;
        self.uncertain |= other.uncertain;
    }
    pub fn primary(self) -> &'static str {
        if self.forwarded {"forwarded"} else if self.uncertain {"uncertain"} else {"observed_only"}
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Domain {
    kind: Kind,
    site: u16,
    authority: u16,
    generation: u16,
    epoch: u32,
    // Synthetic profile ID only. Real index construction will require the
    // exact approved version, tenant and full recorded key identity.
    profile: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Observation {
    domain: Domain,
    fingerprint: [u8;16],
    scope: u16,
    outcomes: Outcomes,
}
struct Index {
    by_domain: BTreeMap<Domain, BTreeMap<[u8;16], Vec<Observation>>>,
}
impl Index {
    fn new(observations: &[Observation]) -> Result<Self, Error> {
        if observations.len()>MAX_ENTRIES { return Err(Error::Limit); }
        let mut by_domain:BTreeMap<Domain,BTreeMap<[u8;16],Vec<Observation>>>=BTreeMap::new();
        for &o in observations {
            let entries=by_domain.entry(o.domain).or_default().entry(o.fingerprint).or_default();
            if let Some(old)=entries.iter_mut().find(|old|old.scope==o.scope) {
                old.outcomes.union(o.outcomes);
            } else { entries.push(o); }
        }
        if by_domain.len()>MAX_DOMAINS { return Err(Error::Limit); }
        Ok(Self{by_domain})
    }
}

// Not a real PII adapter. Exact literal fixture values, with SHA-256 over
// public synthetic domain labels. Never use as proxy-compatible fingerprints.
fn fixture_fingerprint(domain: Domain, value: &str) -> [u8;16] {
    let mut h=Sha256::new();
    h.update(b"egressio-synthetic-match-only-v1");
    h.update(domain.kind.label().as_bytes());
    h.update(domain.site.to_be_bytes());
    h.update(domain.authority.to_be_bytes());
    h.update(domain.generation.to_be_bytes());
    h.update(domain.epoch.to_be_bytes());
    h.update(domain.profile.to_be_bytes());
    h.update(value.as_bytes());
    let bytes=h.finalize();
    bytes[..16].try_into().expect("fixed digest length")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping { pub column: usize, pub kind: Kind }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldMatch {
    pub column: usize,
    pub kind: Kind,
    pub outcomes: Outcomes,
    // Synthetic numeric scope labels only. Real provenance must use the
    // authenticated artifact/site/scope identity, not operational selectors.
    pub scopes: Vec<u16>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordMatch {
    /// 1-based data-row ordinal, excluding header and skipped blank lines.
    pub row: u64,
    pub fields: Vec<FieldMatch>,
    pub outcomes: Outcomes,
    pub distinct_values: usize,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DemoResult {
    // Constructor kept private; only embedded synthetic data can create one.
    rows: u64,
    scanned_fields: u64,
    empty_fields: u64,
    unsupported_fields: u64,
    records: Vec<RecordMatch>,
}
impl DemoResult {
    pub fn rows(&self)->u64{self.rows}
    pub fn scanned_fields(&self)->u64{self.scanned_fields}
    pub fn empty_fields(&self)->u64{self.empty_fields}
    pub fn unsupported_fields(&self)->u64{self.unsupported_fields}
    pub fn records(&self)->&[RecordMatch]{&self.records}
    pub fn matched_rows(&self)->usize{self.records.len()}
    pub fn forwarded_rows(&self)->usize{self.records.iter().filter(|r|r.outcomes.forwarded).count()}
    pub fn uncertain_rows(&self)->usize{self.records.iter().filter(|r|!r.outcomes.forwarded&&r.outcomes.uncertain).count()}
    pub fn observed_only_rows(&self)->usize{self.records.iter().filter(|r|!r.outcomes.forwarded&&!r.outcomes.uncertain).count()}
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error { Mapping, Limit, Cancelled, Csv(csv_input::CsvError) }
impl fmt::Display for Error {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{write!(f,"Synthetic reconciliation: {self:?}")}
}
impl std::error::Error for Error {}

// Private algorithmic boundary. The fixture normalizer accepts only known
// synthetic identifiers. No implicit normalization or extraction is done.
fn scan_fixture<R: BufRead>(
    input:R, index:&Index, mapping:&[Mapping],
    mut cancelled:impl FnMut()->bool, mut progress:impl FnMut(u64)
)->Result<DemoResult,Error>{
    if mapping.is_empty()||mapping.len()>MAX_COLUMNS{return Err(Error::Mapping);}
    let unique:BTreeSet<_>=mapping.iter().map(|m|m.column).collect();
    if unique.len()!=mapping.len(){return Err(Error::Mapping);}
    let mut result=DemoResult{rows:0,scanned_fields:0,empty_fields:0,unsupported_fields:0,records:Vec::new()};
    let mut total_hits=0usize;
    let summary=csv_input::scan_checked(input,Delimiter::Semicolon,|number,fields|{
        if cancelled(){return Err(Error::Cancelled);}
        if number==1 {
            if mapping.iter().any(|m|m.column>=fields.len()){return Err(Error::Mapping);}
            return Ok(());
        }
        let row=number-1;
        if row>MAX_ROWS{return Err(Error::Limit);}
        let mut matches=Vec::new();
        let mut distinct=BTreeSet::new();
        let mut outcomes=Outcomes::default();
        for m in mapping {
            if cancelled(){return Err(Error::Cancelled);}
            result.scanned_fields+=1;
            let value=&fields[m.column];
            if value.is_empty(){result.empty_fields+=1;continue;}
            if !value.starts_with("demo-")||value.len()>128||!value.is_ascii(){
                result.unsupported_fields+=1;continue;
            }
            let mut field=Outcomes::default();
            let mut scopes=BTreeSet::new();
            for (domain,entries) in &index.by_domain {
                if domain.kind!=m.kind {continue;}
                let fp=fixture_fingerprint(*domain,value);
                if let Some(hits)=entries.get(&fp) {
                    for hit in hits {
                        total_hits=total_hits.checked_add(1).ok_or(Error::Limit)?;
                        if total_hits>MAX_HITS{return Err(Error::Limit);}
                        field.union(hit.outcomes);
                        scopes.insert(hit.scope);
                    }
                }
            }
            if !scopes.is_empty() {
                distinct.insert((m.kind,value.as_str()));
                outcomes.union(field);
                matches.push(FieldMatch{column:m.column+1,kind:m.kind,outcomes:field,scopes:scopes.into_iter().collect()});
            }
        }
        if !matches.is_empty() {
            if result.records.len()>=MAX_MATCHED_ROWS{return Err(Error::Limit);}
            result.records.push(RecordMatch{row,fields:matches,outcomes,distinct_values:distinct.len()});
        }
        result.rows=row;
        progress(row);
        Ok(())
    });
    match summary {
        Ok(s) if s.rows==result.rows=>Ok(result),
        Ok(_)=>Err(Error::Limit),
        Err(ScanError::Csv(e))=>Err(Error::Csv(e)),
        Err(ScanError::Consumer(e))=>Err(e),
    }
}

pub const DEMO_ROWS:u64=6;
const DEMO_CSV:&[u8]=b"id;email;email2;phone;iban;card\n001;demo-alice;demo-alice;demo-phone-a;;\n001;demo-alice;;;;\n003;demo-bob;;;;\n004;;;;demo-iban-a;demo-card-a\n005;demo-none;;;;\n006;invalid;;;;\n";

/// Real execution of the bounded matching algorithm on bundled fictional
/// input only. No caller-supplied CSV, key, fingerprint or evidence data.
/// Cancellation is checked between logical records and mapped fields; no
/// guarantee for arbitrary blocking I/O (this entry point uses memory only).
pub fn run_demo(cancelled:impl FnMut()->bool,progress:impl FnMut(u64))->Result<DemoResult,Error>{
    let d=|kind,site,epoch|Domain{kind,site,authority:1,generation:1,epoch,profile:1};
    let o=|domain,value,scope,outcomes|Observation{domain,fingerprint:fixture_fingerprint(domain,value),scope,outcomes};
    let f=Outcomes{forwarded:true,..Outcomes::default()};
    let u=Outcomes{uncertain:true,..Outcomes::default()};
    let s=Outcomes{observed_only:true,..Outcomes::default()};
    let index=Index::new(&[
        o(d(Kind::Email,1,1),"demo-alice",1,s),
        o(d(Kind::Email,1,2),"demo-alice",2,f),
        o(d(Kind::Phone,1,1),"demo-phone-a",1,u),
        o(d(Kind::Email,1,1),"demo-bob",1,u),
        o(d(Kind::Iban,2,1),"demo-iban-a",3,s),
        o(d(Kind::Card,2,2),"demo-card-a",3,s),
    ])?;
    scan_fixture(DEMO_CSV,&index,&[
        Mapping{column:1,kind:Kind::Email},Mapping{column:2,kind:Kind::Email},
        Mapping{column:3,kind:Kind::Phone},Mapping{column:4,kind:Kind::Iban},
        Mapping{column:5,kind:Kind::Card},
    ],cancelled,progress)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_matches_keep_rows_fields_and_scope_without_double_counting(){
        let r=run_demo(||false,|_|{}).unwrap();
        assert_eq!(r.rows(),DEMO_ROWS);assert_eq!(r.matched_rows(),4);
        assert_eq!(r.forwarded_rows(),2);assert_eq!(r.uncertain_rows(),1);
        assert_eq!(r.observed_only_rows(),1);assert_eq!(r.unsupported_fields(),1);
        assert_eq!(r.records()[0].distinct_values,2);
        assert_eq!(r.records()[0].fields.len(),3);
        assert_eq!(r.records()[0].fields[0].scopes,[1,2]);
        assert!(r.records()[0].outcomes.observed_only&&r.records()[0].outcomes.uncertain);
        assert_eq!(r.records()[1].row,2); // same customer ID, separate row
    }
    #[test]
    fn cancellation_and_bad_input_never_return_results(){
        use std::cell::Cell;
        let progress=Cell::new(0);
        assert_eq!(run_demo(||progress.get()>=2,|n|progress.set(n)),Err(Error::Cancelled));
        let index=Index::new(&[]).unwrap();
        let map=[Mapping{column:1,kind:Kind::Email}];
        assert_eq!(scan_fixture(b"id\n".as_slice(),&index,&map,||false,|_|{}),Err(Error::Mapping));
        assert!(matches!(scan_fixture(b"id;email\n1;demo-a\nbroken\n".as_slice(),&index,&map,||false,|_|{}),Err(Error::Csv(_))));
    }
    #[test]
    fn distinct_domain_identities_never_alias(){
        let mut d=Domain{kind:Kind::Email,site:1,authority:1,generation:1,epoch:1,profile:1};
        let first=fixture_fingerprint(d,"demo-alice");
        d.generation=2;
        assert_ne!(first,fixture_fingerprint(d,"demo-alice"));
        d.generation=1;d.epoch=2;
        assert_ne!(first,fixture_fingerprint(d,"demo-alice"));
    }
}
