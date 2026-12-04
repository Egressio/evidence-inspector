//! Explicit, local synthetic report exports. No production report is
//! asserted by these outputs. Only a completed embedded demo result is
//! accepted. No raw fields, customer IDs, fingerprints or keys are exported.
use crate::demo_reconciliation::DemoResult;
use serde_json::json;
use std::{fmt, fs::{self, OpenOptions}, io::{self, Write}, path::Path,
    sync::atomic::{AtomicU64, Ordering}};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format { Csv, Json, Pdf }
impl Format {
    pub fn extension(self)->&'static str {
        match self {Self::Csv=>"csv",Self::Json=>"json",Self::Pdf=>"pdf"}
    }
}
const LIMITATION:&str="Synthetic demonstration only. No real evidence verified. Non-matches do not establish absence of exposure. Counts are input rows, not persons.";
const MAX_REPORT_BYTES:usize=32*1024*1024;

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error {
    Limit, Encode, InvalidTarget, Exists,
    Io(io::ErrorKind,Option<i32>),
    CleanupFailed, PublishedCleanupFailed,
    PublishedDirectorySyncFailed(io::ErrorKind,Option<i32>),
    PublishedCleanupAndSyncFailed(io::ErrorKind,Option<i32>),
}
impl fmt::Display for Error {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{write!(f,"Synthetic report: {self:?}")}
}
impl std::error::Error for Error {}
fn io_error(e:io::Error)->Error{
    if e.kind()==io::ErrorKind::AlreadyExists{Error::Exists}else{Error::Io(e.kind(),e.raw_os_error())}
}

/// Field references and flags only. All string fields are closed, static
/// identifiers; scopes and row/column references are numeric. This format
/// deliberately contains no arbitrary CSV value or customer identifier.
fn csv(r:&DemoResult)->Result<Vec<u8>,Error>{
    let mut out=Vec::new();
    writeln!(out,"mode,source,row,column,kind,forwarded,observed_only,uncertain,scope_labels").map_err(io_error)?;
    for record in r.records(){
        for field in &record.fields{
            let scopes=field.scopes.iter().map(u16::to_string).collect::<Vec<_>>().join("|");
            writeln!(out,"synthetic,demo,{},{},{},{},{},{},{}",record.row,field.column,
                field.kind.label(),field.outcomes.forwarded,field.outcomes.observed_only,
                field.outcomes.uncertain,scopes).map_err(io_error)?;
            if out.len()>MAX_REPORT_BYTES{return Err(Error::Limit);}
        }
    }
    Ok(out)
}

fn json_report(r:&DemoResult)->Result<Vec<u8>,Error>{
    serde_json::to_vec_pretty(&json!({
        "schema":"egressio-synthetic-summary-v1","mode":"synthetic",
        "source":"embedded-demo","evidence_verification":"not_performed",
        "input":{"rows":r.rows(),"mapped_fields":r.scanned_fields(),
            "empty_fields":r.empty_fields(),"unsupported_fields":r.unsupported_fields()},
        "matches":{"rows":r.matched_rows(),"forwarded_rows":r.forwarded_rows(),
            "observed_only_rows":r.observed_only_rows(),"uncertain_rows":r.uncertain_rows()},
        "service_coverage":"not_available_in_demo",
        "local_evidence_coverage":"not_available_in_demo",
        "limitations":LIMITATION
    })).map_err(|_|Error::Encode)
}

// Minimal bounded single-page PDF 1.4 renderer for the synthetic summary.
// Only fixed ASCII strings and numeric counts enter PDF syntax. Standard
// Helvetica, no external resources, scripts, links, metadata or attachments.
// This is not a general PDF renderer or a qualified commercial export.
fn pdf(r:&DemoResult)->Result<Vec<u8>,Error>{
    let lines=[
        "SYNTHETIC DEMONSTRATION - NOT AN INCIDENT REPORT".to_owned(),
        format!("Input rows: {}",r.rows()),
        format!("Matched rows: {}",r.matched_rows()),
        format!("Forwarded: {}",r.forwarded_rows()),
        format!("Observed only: {}",r.observed_only_rows()),
        format!("Uncertain: {}",r.uncertain_rows()),
        format!("Mapped fields: {}",r.scanned_fields()),
        format!("Empty fields: {}",r.empty_fields()),
        format!("Unsupported fields: {}",r.unsupported_fields()),
        "No real evidence verified; no exposure assessment.".to_owned(),
        "Non-matches do not establish absence of exposure.".to_owned(),
        "Counts are input rows, not natural persons.".to_owned(),
        "Service and local evidence coverage: not available in demo.".to_owned()
    ];
    let mut stream=String::from("BT /F1 22 Tf 48 780 Td (Egressio Evidence Inspector) Tj /F1 12 Tf");
    for line in lines{
        // Fail if future changes introduce non-literal PDF syntax or text
        // requiring a different encoding. The current fixed lines are safe.
        if !line.bytes().all(|b| b.is_ascii_graphic()||b==b' ')||line.contains(['(',')','\\']){
            return Err(Error::Encode);
        }
        stream.push_str(&format!("\n0 -25 Td ({line}) Tj"));
    }
    stream.push_str("\nET\n");
    let objects=[
        "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>".to_owned(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_owned(),
        format!("<< /Length {} >>\nstream\n{}endstream",stream.len(),stream)
    ];
    let mut out=b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets=Vec::new();
    for (i,obj) in objects.iter().enumerate(){
        offsets.push(out.len());
        writeln!(out,"{} 0 obj\n{}\nendobj",i+1,obj).map_err(io_error)?;
    }
    let xref=out.len();
    writeln!(out,"xref\n0 6\n0000000000 65535 f ").map_err(io_error)?;
    for offset in offsets{writeln!(out,"{offset:010} 00000 n ").map_err(io_error)?;}
    write!(out,"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").map_err(io_error)?;
    Ok(out)
}

pub fn render(result:&DemoResult,format:Format)->Result<Vec<u8>,Error>{
    let bytes=match format{Format::Csv=>csv(result)?,Format::Json=>json_report(result)?,Format::Pdf=>pdf(result)?};
    if bytes.len()>MAX_REPORT_BYTES{return Err(Error::Limit);}
    Ok(bytes)
}

static NEXT:AtomicU64=AtomicU64::new(0);

/// What was synchronized for a successfully published report. FileOnly is
/// intentionally not a promise of directory-entry crash durability.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Durability { FileAndDirectory, FileOnly }

/// Publish one explicitly requested report, without replacing an existing
/// target. Same-directory create_new + file sync + hard-link publication;
/// sync the parent directory after publication and cleanup on Unix. A sync
/// failure after publication is reported separately; the target may exist.
/// On other platforms only file sync is promised. Never fall back to
/// overwriting or non-atomic copying. Only synthetic output.
/// The chosen parent and ancestors must be controlled by the local user;
/// Windows ACL/privacy and hostile-filesystem behavior remain unqualified.
pub fn write_new(result:&DemoResult,format:Format,target:&Path)->Result<Durability,Error>{
    if target.extension().and_then(|s|s.to_str())!=Some(format.extension()){
        return Err(Error::InvalidTarget);
    }
    let bytes=render(result,format)?;
    write_new_bytes(&bytes,target)
}

/// Shared no-overwrite publication for bounded, explicitly requested local
/// artifacts. Callers must validate the contents and target path. The parent
/// and ancestors must be controlled by the local user.
/// Windows ACL/privacy and hostile-filesystem behavior remain unqualified.
pub fn write_new_bytes(bytes:&[u8],target:&Path)->Result<Durability,Error>{
    if bytes.is_empty() || bytes.len()>MAX_REPORT_BYTES {return Err(Error::InvalidTarget);}
    let parent=target.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if !fs::symlink_metadata(parent).map_err(io_error)?.is_dir(){return Err(Error::InvalidTarget);}
    match fs::symlink_metadata(target){
        Ok(_)=>return Err(Error::Exists),
        Err(e) if e.kind()==io::ErrorKind::NotFound=>(),
        Err(e)=>return Err(io_error(e)),
    }
    // Acquire the directory handle before creating the temporary file.
    // The chosen destination and its ancestors must remain user-controlled.
    #[cfg(unix)]
    let directory=fs::File::open(parent).map_err(io_error)?;
    let (temp,mut file)=loop{
        let n=NEXT.fetch_add(1,Ordering::Relaxed);
        let path=parent.join(format!(".egressio-demo-{}-{n}.tmp",std::process::id()));
        let mut options=OpenOptions::new();options.write(true).create_new(true);
        #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
        match options.open(&path){
            Ok(f)=>break(path,f),
            Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>continue,
            Err(e)=>return Err(io_error(e)),
        }
    };
    let written=file.write_all(bytes).and_then(|()|file.sync_all());
    drop(file);
    let publication=written.and_then(|()|fs::hard_link(&temp,target));
    let cleaned=fs::remove_file(&temp);
    finish_publication(publication,cleaned,||{
        #[cfg(unix)]
        { directory.sync_all().map(|()|Durability::FileAndDirectory) }
        #[cfg(not(unix))]
        { Ok(Durability::FileOnly) }
    })
}

// If the link succeeded, always attempt directory sync, including when
// unlinking the temporary name failed. Never delete the published target
// to hide a post-publication error.
fn finish_publication(
    publication:io::Result<()>,cleaned:io::Result<()>,
    sync_directory:impl FnOnce()->io::Result<Durability>
)->Result<Durability,Error>{
    match publication {
        Err(e)=>if cleaned.is_err(){Err(Error::CleanupFailed)}else{Err(io_error(e))},
        Ok(())=>match (cleaned,sync_directory()){
            (Ok(()),Ok(durability))=>Ok(durability),
            (Err(_),Ok(_))=>Err(Error::PublishedCleanupFailed),
            (Ok(()),Err(e))=>Err(Error::PublishedDirectorySyncFailed(e.kind(),e.raw_os_error())),
            (Err(_),Err(e))=>Err(Error::PublishedCleanupAndSyncFailed(e.kind(),e.raw_os_error())),
        }
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::demo_reconciliation::run_demo;
    #[test]
    fn reports_are_counts_and_references_not_raw_values(){
        let r=run_demo(||false,|_|{}).unwrap();
        for f in [Format::Csv,Format::Json,Format::Pdf]{
            let bytes=render(&r,f).unwrap();
            let text=String::from_utf8_lossy(&bytes);
            assert!(!text.contains("demo-alice")&&!text.contains("demo-phone-a"));
            assert!(text.to_ascii_lowercase().contains("synthetic"));
        }
        let v:serde_json::Value=serde_json::from_slice(&render(&r,Format::Json).unwrap()).unwrap();
        assert_eq!(v["matches"]["rows"],4);
        assert_eq!(v["evidence_verification"],"not_performed");
        let text=String::from_utf8_lossy(&render(&r,Format::Csv).unwrap()).into_owned();
        assert_eq!(text.lines().count(),8);
    }
    #[test]
    fn pdf_offsets_are_consistent(){
        let r=run_demo(||false,|_|{}).unwrap();
        let bytes=render(&r,Format::Pdf).unwrap();
        let start=bytes.windows(10).rposition(|w|w==b"startxref\n").unwrap()+10;
        let xref:usize=std::str::from_utf8(&bytes[start..]).unwrap().lines().next().unwrap().parse().unwrap();
        assert!(bytes[xref..].starts_with(b"xref\n"));
        let lines=std::str::from_utf8(&bytes[xref..]).unwrap().lines().skip(3).take(5);
        for (i,line) in lines.enumerate(){
            let offset:usize=line[..10].parse().unwrap();
            assert!(bytes[offset..].starts_with(format!("{} 0 obj\n",i+1).as_bytes()));
        }
    }
    #[test]
    fn export_never_overwrites_and_leaves_no_temporary_copy(){
        let dir=std::env::temp_dir().join(format!("egressio-report-test-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
        fs::create_dir(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
        let _cleanup=Cleanup(dir.clone());
        let target=dir.join("report.json");
        let r=run_demo(||false,|_|{}).unwrap();
        let durability=write_new(&r,Format::Json,&target).unwrap();
        #[cfg(unix)]
        assert_eq!(durability,Durability::FileAndDirectory);
        #[cfg(not(unix))]
        assert_eq!(durability,Durability::FileOnly);
        let original=fs::read(&target).unwrap();
        assert_eq!(write_new(&r,Format::Json,&target),Err(Error::Exists));
        assert_eq!(fs::read(&target).unwrap(),original);
        assert_eq!(fs::read_dir(&dir).unwrap().count(),1);
        #[cfg(unix)]{
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(target).unwrap().permissions().mode()&0o077,0);
        }
    }
    #[test]
    fn post_publication_sync_failure_is_not_reported_as_success(){
        let fail=||Err(io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(finish_publication(Ok(()),Ok(()),fail),
            Err(Error::PublishedDirectorySyncFailed(io::ErrorKind::PermissionDenied,None)));
        assert_eq!(finish_publication(Ok(()),Err(io::Error::from(io::ErrorKind::Other)),fail),
            Err(Error::PublishedCleanupAndSyncFailed(io::ErrorKind::PermissionDenied,None)));
        assert_eq!(finish_publication(Ok(()),Err(io::Error::from(io::ErrorKind::Other)),||Ok(Durability::FileAndDirectory)),
            Err(Error::PublishedCleanupFailed));
        assert_eq!(finish_publication(Err(io::Error::from(io::ErrorKind::AlreadyExists)),Ok(()),
            ||panic!("must not sync as published")),Err(Error::Exists));
    }

}
