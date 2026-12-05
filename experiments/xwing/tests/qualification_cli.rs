#![cfg(feature="qualification-demo")]
use std::{fs,process::Command};

#[test]
fn binary_reports_distinguish_usage_and_no_overwrite(){
    let exe=env!("CARGO_BIN_EXE_evidence-hybrid-qualification");
    let dir=std::env::temp_dir().join(format!("ei-cli-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    fs::create_dir(&dir).unwrap();
    let target=dir.join("report.json");
    let bad=Command::new(exe).args(["demo-report","invalid"]).arg(&target).output().unwrap();
    assert_eq!(bad.status.code(),Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("Unknown report format"));
    assert!(!target.exists());
    let good=Command::new(exe).args(["demo-report","json"]).arg(&target).output().unwrap();
    #[cfg(unix)] assert_eq!(good.status.code(),Some(0));
    #[cfg(windows)] assert_eq!(good.status.code(),Some(3));
    let bytes=fs::read(&target).unwrap();
    let report:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["matching"]["matched_rows"],4);
    assert_eq!(report["wire_profile"],"egressio-evidence-v2");
    assert!(report["exact_match_limitations"].as_array().unwrap().iter().any(|s|s.as_str().unwrap().contains("non-exhaustive card and IBAN formats")));
    assert_eq!(report["latest_server_revision_verified"],false);
    assert!(report["exact_match_limitations"].as_array().unwrap().iter().any(|s|s.as_str().unwrap().contains("national")));
    for (format,ext) in [("csv","csv"),("pdf","pdf")]{
        let output=dir.join(format!("report.{ext}"));
        let good=Command::new(exe).args(["demo-report",format]).arg(&output).output().unwrap();
        assert!(matches!(good.status.code(),Some(0|3)));
        let content=fs::read(output).unwrap();
        let content=String::from_utf8_lossy(&content);
        assert!(content.contains("egressio-evidence-v2"));
        assert!(content.contains("no conversion between national"));
        assert!(content.contains("local-part case is preserved"));
        assert!(content.contains("non-exhaustive card and IBAN formats"));
    }
    let existing=Command::new(exe).args(["demo-report","json"]).arg(&target).output().unwrap();
    assert_eq!(existing.status.code(),Some(1));
    let message=String::from_utf8_lossy(&existing.stderr);
    assert!(!message.contains("finalization failed"));
    assert!(!message.contains("A target may exist"));
    assert_eq!(fs::read(&target).unwrap(),bytes);
    fs::remove_dir_all(dir).unwrap();
}
