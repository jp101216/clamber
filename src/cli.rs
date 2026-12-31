//! Command-line interface.

use std::path::PathBuf;

use clap::{Parser, ValueEnum};

use crate::finding::Severity;
use crate::report::Format;

#[derive(Parser, Debug)]
#[command(
    name = "clamber",
    version,
    about = "Linux privilege-escalation enumeration engine",
    long_about = "clamber enumerates local privilege-escalation exposure (SUID/SGID, \
capabilities, sudo, PATH, cron, systemd, world-writable paths, credentials, \
containers, group membership, NFS, kernel). It reports misconfigurations and \
how to fix them; it never exploits them. Intended for authorized assessments \
and system hardening only."
)]
pub struct Cli {
    /// Output format
    #[arg(short, long, value_enum, default_value_t = FormatArg::Terminal)]
    pub format: FormatArg,

    /// Write the report to a file instead of stdout
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Root directory to scan (repeatable). Defaults to /
    #[arg(short, long = "root")]
    pub roots: Vec<PathBuf>,

    /// Maximum walk depth (default: unlimited)
    #[arg(long)]
    pub max_depth: Option<usize>,

    /// Skip the filesystem walk; run only targeted checks (fast)
    #[arg(long)]
    pub no_walk: bool,

    /// Also run `sudo -n -l` (non-interactive) to enumerate sudo rights
    #[arg(long)]
    pub use_sudo: bool,

    /// Only report findings at or above this severity
    #[arg(long, value_enum, default_value_t = SeverityArg::Info)]
    pub min_severity: SeverityArg,

    /// Disable ANSI colors in terminal output
    #[arg(long)]
    pub no_color: bool,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum FormatArg {
    Terminal,
    Json,
    Markdown,
}

impl From<FormatArg> for Format {
    fn from(f: FormatArg) -> Self {
        match f {
            FormatArg::Terminal => Format::Terminal,
            FormatArg::Json => Format::Json,
            FormatArg::Markdown => Format::Markdown,
        }
    }
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum SeverityArg {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(s: SeverityArg) -> Self {
        match s {
            SeverityArg::Info => Severity::Info,
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
            SeverityArg::Critical => Severity::Critical,
        }
    }
}
