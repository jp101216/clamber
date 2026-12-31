//! clamber — Linux privilege-escalation enumeration engine.
//!
//! clamber detects and reports local privilege-escalation exposure and how to
//! remediate it. It is a read-only auditing tool: it never modifies the system
//! and never exploits the conditions it finds. Use it only on systems you own or
//! are authorized to assess.

mod checks;
mod cli;
mod engine;
mod finding;
mod fsindex;
mod report;
mod scoring;
mod sysinfo;

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

use cli::Cli;
use engine::Config;
use report::Format;

fn main() -> ExitCode {
    let args = Cli::parse();

    let roots = if args.roots.is_empty() {
        vec![PathBuf::from("/")]
    } else {
        args.roots.clone()
    };

    let config = Config {
        roots,
        max_depth: args.max_depth,
        no_walk: args.no_walk,
        use_sudo: args.use_sudo,
        min_severity: args.min_severity.into(),
    };

    let result = engine::scan(config);

    let format: Format = args.format.into();
    let use_color = matches!(format, Format::Terminal)
        && !args.no_color
        && args.output.is_none()
        && stdout_is_tty();

    let rendered = match format {
        Format::Terminal => report::terminal::render(&result, use_color),
        Format::Json => report::json::render(&result),
        Format::Markdown => report::markdown::render(&result),
    };

    if let Some(path) = &args.output {
        if let Err(e) = std::fs::write(path, rendered) {
            eprintln!("clamber: failed to write {}: {e}", path.display());
            return ExitCode::from(3);
        }
        eprintln!("clamber: report written to {}", path.display());
    } else {
        // Ignore a closed pipe (`clamber | head`) instead of panicking.
        let _ = std::io::stdout().write_all(rendered.as_bytes());
    }

    // Exit code communicates the worst finding for CI/pipeline use.
    if result.summary.critical > 0 {
        ExitCode::from(2)
    } else if result.summary.high > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn stdout_is_tty() -> bool {
    unsafe { libc::isatty(libc::STDOUT_FILENO) == 1 }
}
