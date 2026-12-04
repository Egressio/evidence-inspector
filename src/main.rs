use egressio_evidence::csv_input::{Delimiter, DelimiterWarning, scan};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufReader},
    path::Path,
    process::ExitCode,
};

// Unix FIFO replacement between metadata and open must not block. Use
// platform constants via libc; no unsafe calls or architecture-specific magic
// numbers. The opened handle, not the precheck, is the authoritative type.
fn open_checked(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Ok(file)
}

fn open_regular(path: &Path) -> io::Result<File> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    open_checked(path)
}

fn usage() {
    eprintln!("Usage: egressio-evidence inspect-csv <file> <comma|semicolon>");
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("Development-only CSV validator.");
        usage();
        return ExitCode::SUCCESS;
    }
    if args.len() != 3 || args[0] != "inspect-csv" {
        usage();
        return ExitCode::from(2);
    }
    let delimiter = if args[2] == "comma" {
        Delimiter::Comma
    } else if args[2] == "semicolon" {
        Delimiter::Semicolon
    } else {
        eprintln!("Invalid delimiter.");
        return ExitCode::from(2);
    };
    let file = match open_regular(Path::new(&args[1])) {
        Ok(file) => file,
        Err(e) => {
            eprintln!("Cannot open selected regular file: {:?} (OS code {:?}).", e.kind(), e.raw_os_error());
            return ExitCode::from(1);
        }
    };
    match scan(BufReader::new(file), delimiter, |_, _| {}) {
        Ok(s) => {
            match s.delimiter_warning {
                Some(DelimiterWarning::PossibleWrongDelimiter) => {
                    eprintln!("Warning: single column and unquoted alternative delimiter detected; verify the selected separator.");
                }
                Some(DelimiterWarning::SingleColumn) => {
                    eprintln!("Warning: single-column CSV; the selected separator could not be confirmed.");
                }
                None => {}
            }
            println!("CSV structure valid: {} data rows, {} columns.", s.rows, s.columns);
            println!("No evidence verified; no exposure assessment performed.");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{process::Command, time::{SystemTime, UNIX_EPOCH}};

    #[test]
    fn replacement_fifo_is_rejected_without_waiting_for_a_writer() {
        let path = env::temp_dir().join(format!(
            "egressio-csv-test-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        let target = path.join("input");
        fs::write(&target, b"a\n").unwrap();
        assert!(open_regular(&target).is_ok());
        // Model the exact race: a successful precheck followed by replacement
        // before opening. Exercise the same post-precheck function.
        assert!(fs::metadata(&target).unwrap().is_file());
        fs::remove_file(&target).unwrap();
        assert!(Command::new("mkfifo").arg(&target).status().unwrap().success());
        assert_eq!(open_checked(&target).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(open_regular(&target).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}
