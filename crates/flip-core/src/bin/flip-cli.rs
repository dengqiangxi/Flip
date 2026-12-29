//! Console entry point for machines without Tauri or an interactive desktop.
use flip_core::cli::{CliOutcome, try_dispatch_early};

fn main() {
    std::process::exit(match try_dispatch_early() {
        CliOutcome::Exit(code) => code,
        CliOutcome::LaunchGui => {
            eprintln!(
                "Use flip-cli --help for commands. Opening a terminal requires Flip Desktop."
            );
            2
        }
    });
}
