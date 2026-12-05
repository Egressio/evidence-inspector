//! Development-only synthetic qualification executable. No external inputs.
use egressio_xwing_qualification::{qualification_demo,workflow_reports};
use egressio_evidence::demo_reports::Format;
use std::{path::Path,process::ExitCode};
fn main()->ExitCode{
    let args:Vec<_>=std::env::args_os().skip(1).collect();
    if args.len()!=3||args[0]!="demo-report"{
        eprintln!("Usage: evidence-hybrid-qualification demo-report <csv|json|pdf> <new-absolute-path>");
        return ExitCode::from(2);
    }
    let format=match args[1].to_str(){Some("csv")=>Format::Csv,Some("json")=>Format::Json,Some("pdf")=>Format::Pdf,_=>{eprintln!("Unknown report format; choose csv, json or pdf.");return ExitCode::from(2)}};
    let target=Path::new(&args[2]);if !target.is_absolute(){eprintln!("Select an absolute output path.");return ExitCode::from(2);}
    let run=match qualification_demo::run(||false,|_|{}){Ok(r)=>r,Err(e)=>{eprintln!("Synthetic qualification failed: {e:?}");return ExitCode::FAILURE;}};
    match workflow_reports::write_new(&run,format,target){
        Ok(egressio_evidence::demo_reports::Durability::FileAndDirectory)=>{println!("Hybrid v2 synthetic qualification report written and synchronized.");ExitCode::SUCCESS}
        Ok(egressio_evidence::demo_reports::Durability::FileOnly)=>{eprintln!("Report exists, but directory-entry crash durability is unconfirmed.");ExitCode::from(3)}
        Err(e @ workflow_reports::Error::Publish(egressio_evidence::demo_reports::Error::PublishedCleanupFailed
            |egressio_evidence::demo_reports::Error::PublishedDirectorySyncFailed(..)
            |egressio_evidence::demo_reports::Error::PublishedCleanupAndSyncFailed(..)))=>{
            eprintln!("Report was published but finalization failed: {e:?}. Inspect the target before retrying.");ExitCode::from(3)
        }
        Err(e)=>{eprintln!("Report publication failed: {e:?}.");ExitCode::FAILURE}
    }
}
