#![deny(clippy::disallowed_types)]

use std::process::ExitCode;

fn main() -> ExitCode {
    detwasm_cli::run_cli()
}
