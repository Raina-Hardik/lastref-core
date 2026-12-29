use std::io;
use std::process::ExitCode;

use clap::Parser;
use lastref_core::cli::{Cli, SystemFileWriter, SystemScanner, run_with};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut stdout = io::stdout().lock();

    match run_with(&cli, &SystemScanner, &SystemFileWriter, &mut stdout) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
