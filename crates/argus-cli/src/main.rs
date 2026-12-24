use clap::{Parser, Subcommand};
use std::process::ExitCode;

/// Version inherited from the workspace SemVer version.
const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Parser)]
#[command(
    name = "argusctl",
    version,
    about = "ARGUS operator CLI",
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the CLI and workspace version.
    Version,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Command::Version => {
            println!("argusctl {VERSION}");
            ExitCode::SUCCESS
        }
    }
}
