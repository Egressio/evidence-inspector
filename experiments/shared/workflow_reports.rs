//! Shared bounded candidate report formats for fixed backends.
//! Never export raw CSV values, fingerprints or keys. No exposure clearance.
//! Preserve signed capture gaps separately from local matchability and
//! disclose the limits of the selected detector/normalization profile.
use crate::workflow::RunResult;
use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
use egressio_evidence::demo_reports::{self,Durability,Format};
use serde_json::{json,Value};
use std::{io::{self,Write},path::Path};

const CAP:usize=16*1024*1024;
const EXACT_MATCH_LIMITS:[&str;6]=[
    "Exact canonical values only; equivalent representations may not match.",
    "Phone: no conversion between national, +international and 00 forms.",
    "Email: local-part case is preserved; only domain case is normalized.",
    "No whitespace trimming or guessed repair; non-matches do not exclude exposure.",
    "Proxy pii-v1 detector: fixed, non-exhaustive card and IBAN formats; others may be missed.",
    "Invalid fields means unnormalizable cells, not failed bank, phone or card validation.",
];
const LIMITATION:&str="Candidate build, not a production incident report. No online trust or independent signing timestamp. Non-matches do not establish absence of exposure. Rows are not people.";
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error{Limit,Encode,NoMatchableEvidence,Target,Publish(demo_reports::Error)}
struct Bounded(Vec<u8>);
impl Write for Bounded{
    fn write(&mut self,bytes:&[u8])->io::Result<usize>{
        if bytes.len()>CAP-self.0.len(){return Err(io::ErrorKind::FileTooLarge.into());}
        self.0.extend_from_slice(bytes);Ok(bytes.len())
    }
    fn flush(&mut self)->io::Result<()>{Ok(())}
}

fn json_artifact(a:&crate::workflow::ArtifactResult)->Value{
    let m=a.metadata();let id=&m.identity;let l=a.local();
    let revisions:Vec<_>=m.revisions.iter().map(|r|{
        let coverage:Vec<_>=r.coverage.iter().map(|c|json!({
            "start_ms":c.interval().0.to_string(),"end_ms":c.interval().1.to_string(),
            "scope_id":c.scope_id(),"kind":c.kind(),"outcome":c.outcome(),"state":c.state(),
            "reason":c.reason(),"known_count":c.known_count().map(|n|n.to_string()),"key_ref":c.key_ref()
        })).collect();
        json!({"revision":r.revision.to_string(),"claimed_issued_ms":r.issued_ms.to_string(),
            "state":format!("{:?}",r.state).to_lowercase(),"observation_start_ms":r.observation_bounds.0.to_string(),
            "observation_end_ms":r.observation_bounds.1.map(|n|n.to_string()),
            "signer_kids":r.signer_kids.iter().map(|k|URL_SAFE_NO_PAD.encode(k)).collect::<Vec<_>>(),
            "signed_coverage":coverage})
    }).collect();
    let chunks:Vec<_>=m.chunks.iter().map(|c|json!({"sequence":c.sequence.to_string(),
        "start_ms":c.interval.0.to_string(),"end_ms":c.interval.1.to_string(),
        "published_ms":c.published_ms.to_string(),"service_availability":format!("{:?}",c.availability).to_lowercase(),
        "local_availability":match c.local {
            egressio_evidence::revision_plan::LocalAvailability::Present=>"present",
            egressio_evidence::revision_plan::LocalAvailability::PresentHistorical=>"present_historical",
            egressio_evidence::revision_plan::LocalAvailability::ClaimedUnavailable=>"claimed_unavailable",
        }})).collect();
    json!({"tenant":id.tenant(),"site":id.site(),"incident":id.incident(),"chain":id.chain(),
        "artifact":id.artifact(),"capture":id.capture(),"scope_id":id.scope_id(),
        "wire_profile":id.wire_profile().name(),
        "recipient_revision":id.recipient_revision().to_string(),"recipient_kid":URL_SAFE_NO_PAD.encode(id.recipient_kid()),
        "trust":{"root_kid":URL_SAFE_NO_PAD.encode(m.root_kid),"status_sequence":m.status_sequence.to_string(),
            "status_issued_ms":m.status_issued_ms.to_string(),"online_check":false},
        "selected_revisions":revisions,"chunks":chunks,
        "local":{"unique_evidence_records":l.unique_records,"records_with_keys":l.records_with_keys,
            "records_declared_missing_key":l.records_declared_missing_key,"locally_recovered_key_records":l.locally_recovered_key_records}})
}
fn json_report(run:&RunResult)->Result<Vec<u8>,Error>{
    let artifacts:Vec<_>=run.artifacts().iter().map(json_artifact).collect();
    let matches=run.report().map(|r|json!({
        "rows_scanned":r.rows(),"mapped_fields":r.mapped_fields(),"empty_fields":r.empty_fields(),
        "invalid_fields":r.invalid_fields(),"fields_without_matchable_domain":r.no_key_fields(),
        "matched_rows":r.matches().len(),
        "forwarded_rows":r.matches().iter().filter(|r|r.outcomes.forwarded).count(),
        "uncertain_rows":r.matches().iter().filter(|r|!r.outcomes.forwarded&&r.outcomes.uncertain).count(),
        "observed_only_rows":r.matches().iter().filter(|r|!r.outcomes.forwarded&&!r.outcomes.uncertain).count()
    }));
    let v=json!({"schema":"egressio-candidate-summary-v1","mode":"candidate",
        "status":if matches.is_none(){"no_matchable_evidence"}else if run.partial_coverage(){"partial_coverage"}else{"matched_selection"},
        "partial_coverage":run.partial_coverage(),
        "wire_profile":run.artifacts()[0].metadata().identity.wire_profile().name(),
        "artifacts":artifacts,"matching":matches,"limitations":LIMITATION,
        "exact_match_limitations":EXACT_MATCH_LIMITS,
        "latest_server_revision_verified":false});
    let mut out=Bounded(Vec::new());
    serde_json::to_writer_pretty(&mut out,&v).map_err(|e|if e.is_io(){Error::Limit}else{Error::Encode})?;
    Ok(out.0)
}
fn csv(run:&RunResult)->Result<Vec<u8>,Error>{
    let r=run.report().ok_or(Error::NoMatchableEvidence)?;
    let mut out=Bounded(Vec::new());
    writeln!(out,"mode,row,column,kind,group_id,artifact_ordinal,record_id,observed_ms,forwarded,observed_only,uncertain,coverage").map_err(|_|Error::Limit)?;
    let coverage=if run.partial_coverage(){"partial"}else{"selected_only"};
    // Normalized CSV: match rows refer to observation groups, whose records
    // are emitted exactly once. No repeated expansion of the join.
    writeln!(out,"summary,,,,,,,,,,,{coverage}").map_err(|_|Error::Limit)?;
    for line in EXACT_MATCH_LIMITS {
        // Static explanatory text in the record_id column; distinct row type.
        writeln!(out,"limitation,,,,,,\"{line}\",,,,,{coverage}").map_err(|_|Error::Limit)?;
    }
    let wire=run.artifacts()[0].metadata().identity.wire_profile().name();
    writeln!(out,"profile,,,,,,\"{wire}\",,,,,{coverage}").map_err(|_|Error::Limit)?;
    let mut emitted=std::collections::BTreeSet::new();
    for row in r.matches(){
        for field in &row.fields{
            for group in field.hits.groups(){
                writeln!(out,"match,{},{},{},{},,,,{},{},{},{coverage}",row.row,field.column,field.kind.label(),group.id,
                    group.outcomes.forwarded,group.outcomes.observed_only,group.outcomes.uncertain).map_err(|_|Error::Limit)?;
                if emitted.insert(group.id){
                    for hit in &group.hits{
                        let prefix=if hit.record_id.starts_with('-'){"'"}else{""};
                        writeln!(out,"observation,,,,{},{},\"{}{}\",{},{},{},{},{coverage}",group.id,hit.artifact,prefix,hit.record_id,hit.observed_ms,
                            hit.outcomes.forwarded,hit.outcomes.observed_only,hit.outcomes.uncertain).map_err(|_|Error::Limit)?;
                    }
                }
            }
        }
    }
    Ok(out.0)
}
fn pdf_line_supported(line:&str)->bool{
    line.len()<=100 && line.is_ascii() && !line.contains(['(',')','\\'])
}

fn pdf(run:&RunResult)->Result<Vec<u8>,Error>{
    // One summary page plus one fixed-text page for each selected artifact.
    // No arbitrary identifiers or PII in PDF strings; JSON holds the
    // detailed provenance. All content is ASCII and bounded.
    let mut first=vec!["CANDIDATE REPORT - NOT FOR PRODUCTION".to_owned(),format!("Artifacts: {}",run.artifacts().len()),format!("Coverage: {}",if run.partial_coverage(){"partial"}else{"selected evidence only"})];
    if let Some(r)=run.report(){
        first.extend([format!("Rows scanned: {}",r.rows()),format!("Rows matched: {}",r.matches().len()),
            format!("Forwarded rows: {}",r.matches().iter().filter(|r|r.outcomes.forwarded).count()),
            format!("Uncertain rows: {}",r.matches().iter().filter(|r|!r.outcomes.forwarded&&r.outcomes.uncertain).count()),
            format!("Observed-only rows: {}",r.matches().iter().filter(|r|!r.outcomes.forwarded&&!r.outcomes.uncertain).count()),
            format!("Unnormalizable mapped fields: {}",r.invalid_fields()),format!("Fields without a matchable domain: {}",r.no_key_fields())]);
    }else{first.push("No matchable evidence; CSV was not scanned.".to_owned());}
    first.extend(["No online trust or independent signing timestamp.".to_owned(),
        "Non-matches do not establish absence of exposure.".to_owned(),
        "Counts are rows, not natural persons.".to_owned(),
        "Consult JSON for signed coverage and exact artifact metadata.".to_owned()]);
    first.push(format!("Wire profile: {}",run.artifacts()[0].metadata().identity.wire_profile().name()));
    first.extend(EXACT_MATCH_LIMITS.into_iter().map(str::to_owned));
    let mut pages=vec![first];
    for (i,a) in run.artifacts().iter().enumerate(){
        let m=a.metadata();let c=a.local();
        let latest=m.revisions.last().ok_or(Error::Encode)?;
        pages.push(vec![format!("Artifact {} - highest selected revision {}",i+1,latest.revision),
            format!("Claimed signing time UTC ms: {}",latest.issued_ms),
            format!("Offline status sequence: {}",m.status_sequence),
            format!("Offline status issued UTC ms: {}",m.status_issued_ms),
            format!("Root key ID: {}",URL_SAFE_NO_PAD.encode(m.root_kid)),
            format!("Present chunks: {}",m.chunks.iter().filter(|x|x.local==egressio_evidence::revision_plan::LocalAvailability::Present).count()),
            format!("Recovered historical chunks: {}",m.chunks.iter().filter(|x|x.local==egressio_evidence::revision_plan::LocalAvailability::PresentHistorical).count()),
            format!("Unavailable chunks: {}",m.chunks.iter().filter(|x|x.local==egressio_evidence::revision_plan::LocalAvailability::ClaimedUnavailable).count()),
            format!("Evidence records with keys: {}",c.records_with_keys),
            format!("Records with declared missing keys: {}",c.records_declared_missing_key),
            format!("Locally recovered key records: {}",c.locally_recovered_key_records),
            "Highest selected revision is not necessarily latest.".to_owned(),
            "Unknown signer compromise and backdating remain possible.".to_owned(),
            "Detailed signed coverage is preserved in JSON.".to_owned()]);
    }
    let count=pages.len();
    let kids=(0..count).map(|i|format!("{} 0 R",4+2*i)).collect::<Vec<_>>().join(" ");
    let mut objects=vec!["<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        format!("<< /Type /Pages /Kids [{}] /Count {} >>",kids,count),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_owned()];
    for (i,page) in pages.into_iter().enumerate(){
        let mut stream="BT /F1 20 Tf 48 780 Td (Egressio Evidence Inspector) Tj /F1 11 Tf".to_owned();
        for line in page{
            if !pdf_line_supported(&line){return Err(Error::Encode);}
            stream.push_str(&format!("\n0 -25 Td ({line}) Tj"));
        }
        stream.push_str("\nET\n");
        objects.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {} 0 R >>",5+2*i));
        objects.push(format!("<< /Length {} >>\nstream\n{}endstream",stream.len(),stream));
    }
    let mut out=Bounded(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec());
    let mut offsets=Vec::new();
    for (i,obj) in objects.iter().enumerate(){offsets.push(out.0.len());writeln!(out,"{} 0 obj\n{}\nendobj",i+1,obj).map_err(|_|Error::Limit)?;}
    let xref=out.0.len();
    writeln!(out,"xref\n0 {}\n0000000000 65535 f ",offsets.len()+1).map_err(|_|Error::Limit)?;
    for offset in offsets{writeln!(out,"{offset:010} 00000 n ").map_err(|_|Error::Limit)?;}
    write!(out,"trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",objects.len()+1).map_err(|_|Error::Limit)?;
    Ok(out.0)
}
pub fn render(run:&RunResult,format:Format)->Result<Vec<u8>,Error>{
    match format{Format::Csv=>csv(run),Format::Json=>json_report(run),Format::Pdf=>pdf(run)}
}
pub fn write_new(run:&RunResult,format:Format,target:&Path)->Result<Durability,Error>{
    if target.extension().and_then(|s|s.to_str())!=Some(format.extension()){return Err(Error::Target);}
    let bytes=render(run,format)?;
    demo_reports::write_new_bytes(&bytes,target).map_err(Error::Publish)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn exact_match_limitations_fit_pdf_line_constraints(){
        for line in EXACT_MATCH_LIMITS {
            assert!(pdf_line_supported(line),"PDF-incompatible limitation: {line}");
        }
        assert!(pdf_line_supported(&"a".repeat(100)));
        assert!(!pdf_line_supported(&"a".repeat(101)));
        for line in ["é","(",")","\\"]{
            assert!(!pdf_line_supported(line));
        }
    }
}
