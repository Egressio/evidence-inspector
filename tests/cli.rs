use std::process::Command;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_egressio-evidence"))
}

#[test]
fn help_is_complete_on_stdout() {
    let output = cli().arg("--help").output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Development-only CSV validator."));
    assert!(text.contains("Usage: egressio-evidence inspect-csv <file> <comma|semicolon>"));
}

#[test]
fn incorrect_usage_goes_to_stderr() {
    let output = cli().output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr).unwrap().contains("Usage:"));
}

#[test]
fn directory_has_clear_error() {
    let output = cli()
        .args(["inspect-csv", ".", "comma"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap().trim_end(),
        "Select a regular file."
    );
}

#[test]
fn missing_file_has_safe_os_error() {
    let path = std::env::temp_dir().join(format!(
        "egressio-missing-{}-{}.csv",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    assert!(!path.exists());
    let output = cli()
        .arg("inspect-csv")
        .arg(&path)
        .arg("comma")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap().trim_end(),
        "Cannot open selected regular file: NotFound (OS error 2)."
    );
}
