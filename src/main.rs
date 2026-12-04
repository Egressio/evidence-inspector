use egressio_evidence::csv_input::{Delimiter, scan};
use std::{env, fs::File, io::BufReader, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("Development-only CSV validator.\nUsage: egressio-evidence inspect-csv <file> <comma|semicolon>");
        return ExitCode::SUCCESS;
    }
    if args.len() != 3 || args[0] != "inspect-csv" {
        eprintln!("Usage: egressio-evidence inspect-csv <file> <comma|semicolon>"); return ExitCode::from(2);
    }
    let delimiter = if args[2] == "comma" { Delimiter::Comma } else if args[2] == "semicolon" { Delimiter::Semicolon }
        else { eprintln!("Invalid delimiter."); return ExitCode::from(2); };
    if !std::fs::metadata(&args[1]).is_ok_and(|m| m.is_file()) {
        eprintln!("Select a regular file."); return ExitCode::from(1);
    }
    let Ok(file) = File::open(&args[1]) else { eprintln!("Cannot open selected input."); return ExitCode::from(1); };
    if !file.metadata().is_ok_and(|m| m.is_file()) { eprintln!("Select a regular file."); return ExitCode::from(1); }
    match scan(BufReader::new(file), delimiter, |_, _| {}) {
        Ok(s) => { println!("CSV structure valid: {} data rows, {} columns.", s.rows, s.columns);
            println!("No evidence verified; no exposure assessment performed."); ExitCode::SUCCESS },
        Err(e) => { eprintln!("{e}"); ExitCode::from(1) }
    }
}
