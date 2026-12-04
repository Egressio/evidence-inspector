use egressio_evidence::csv_input::{Delimiter, DelimiterWarning, scan};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufReader},
    path::Path,
    process::ExitCode,
};

#[derive(Debug)]
enum OpenError {
    NotRegular,
    Io(io::Error),
}

impl From<io::Error> for OpenError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[cfg(unix)]
fn blocking_mode(file: &File) -> io::Result<()> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    use std::os::fd::AsRawFd;
    // Keep every existing status flag except NONBLOCK. Retry interrupted
    // fcntl calls, and fail closed if the mode cannot be restored.
    let mut flags = loop {
        match fcntl(file.as_raw_fd(), FcntlArg::F_GETFL) {
            Err(nix::errno::Errno::EINTR) => continue,
            result => break OFlag::from_bits_retain(result.map_err(io::Error::from)?),
        }
    };
    flags.remove(OFlag::O_NONBLOCK);
    loop {
        match fcntl(file.as_raw_fd(), FcntlArg::F_SETFL(flags)) {
            Err(nix::errno::Errno::EINTR) => continue,
            result => {
                result.map_err(io::Error::from)?;
                break;
            }
        }
    }
    Ok(())
}

// Unix FIFO replacement between metadata and open must not block. The
// opened handle is authoritative; only a verified regular file may have
// NONBLOCK cleared. Use safe nix wrappers and platform constants.
fn open_checked(path: &Path) -> Result<File, OpenError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use nix::fcntl::OFlag;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlag::O_NONBLOCK | OFlag::O_NOCTTY).bits());
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(OpenError::NotRegular);
    }
    #[cfg(unix)]
    blocking_mode(&file)?;
    Ok(file)
}

fn open_regular(path: &Path) -> Result<File, OpenError> {
    if !fs::metadata(path)?.is_file() {
        return Err(OpenError::NotRegular);
    }
    open_checked(path)
}

const USAGE: &str = "Usage: egressio-evidence inspect-csv <file> <comma|semicolon>";

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("Development-only CSV validator.");
        println!("{USAGE}");
        println!("       egressio-evidence demo-report <csv|json|pdf> <new-file>");
        return ExitCode::SUCCESS;
    }
    if args.len() == 3 && args[0] == "demo-report" {
        use egressio_evidence::{demo_reconciliation::run_demo, demo_reports::{Durability, Format, write_new}};
        let format = match args[1].to_str() {
            Some("csv") => Format::Csv, Some("json") => Format::Json, Some("pdf") => Format::Pdf,
            _ => { eprintln!("Invalid report format."); return ExitCode::from(2); }
        };
        let result=match run_demo(||false, |_|{}) {
            Ok(r)=>r,Err(e)=>{eprintln!("{e}");return ExitCode::from(1);}
        };
        return match write_new(&result,format,Path::new(&args[2])) {
            Ok(durability)=>{
                println!("Synthetic demonstration report written. No real evidence verified.");
                if durability == Durability::FileOnly {
                    eprintln!("Warning: file synchronized, directory-entry crash durability not confirmed on this platform.");
                }
                ExitCode::SUCCESS
            }
            Err(e)=>{eprintln!("{e}");ExitCode::from(1)}
        };
    }
    if args.len() != 3 || args[0] != "inspect-csv" {
        eprintln!("{USAGE}");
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
        Err(OpenError::NotRegular) => {
            eprintln!("Select a regular file.");
            return ExitCode::from(1);
        }
        Err(OpenError::Io(e)) => {
            match e.raw_os_error() {
                Some(code) => eprintln!("Cannot open selected regular file: {:?} (OS error {code}).", e.kind()),
                None => eprintln!("Cannot open selected regular file: {:?}.", e.kind()),
            }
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
        {
            use nix::fcntl::{FcntlArg, OFlag, fcntl};
            use std::os::fd::AsRawFd;
            let file = open_regular(&target).unwrap();
            let flags = OFlag::from_bits_retain(fcntl(file.as_raw_fd(), FcntlArg::F_GETFL).unwrap());
            assert!(!flags.contains(OFlag::O_NONBLOCK));
        }
        // Model the exact race: a successful precheck followed by replacement
        // before opening. Exercise the same post-precheck function.
        assert!(fs::metadata(&target).unwrap().is_file());
        fs::remove_file(&target).unwrap();
        assert!(Command::new("mkfifo").arg(&target).status().unwrap().success());
        assert!(matches!(open_checked(&target), Err(OpenError::NotRegular)));
        assert!(matches!(open_regular(&target), Err(OpenError::NotRegular)));
    }
}
