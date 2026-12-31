//! The scan engine: configuration, shared context, the `Check` trait, and the
//! runner that drives every registered check and assembles a `ScanResult`.

use std::path::PathBuf;
use std::time::Instant;

use serde::Serialize;

use crate::checks;
use crate::finding::{Finding, Severity};
use crate::fsindex::FsIndex;
use crate::scoring;
use crate::sysinfo::SystemInfo;

/// Runtime configuration for a scan.
#[derive(Debug, Clone)]
pub struct Config {
    /// Roots to walk for the filesystem index.
    pub roots: Vec<PathBuf>,
    /// Optional depth cap for the walk.
    pub max_depth: Option<usize>,
    /// Skip the filesystem walk entirely (fast, targeted checks only).
    pub no_walk: bool,
    /// Permit invoking `sudo -n -l` (non-interactive). Off by default: clamber
    /// prefers parsing readable sudoers files to avoid any auth prompt or log.
    pub use_sudo: bool,
    /// Only report findings at or above this severity.
    pub min_severity: Severity,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            roots: vec![PathBuf::from("/")],
            max_depth: None,
            no_walk: false,
            use_sudo: false,
            min_severity: Severity::Info,
        }
    }
}

/// Everything a check is handed: host facts, config, and the shared FS index.
pub struct ScanContext {
    pub sys: SystemInfo,
    pub config: Config,
    pub fs: Option<FsIndex>,
}

/// A detection module. Implementations must be side-effect free: read and
/// report only.
pub trait Check {
    /// Stable identifier, e.g. `linux.suid`.
    fn id(&self) -> &'static str;
    /// Human-readable name for progress output.
    fn name(&self) -> &'static str;
    /// Inspect the context and emit zero or more findings.
    fn run(&self, ctx: &ScanContext) -> Vec<Finding>;
}

/// Condensed host identity for the report header.
#[derive(Debug, Clone, Serialize)]
pub struct HostSummary {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub user: String,
    pub uid: u32,
    pub is_root: bool,
}

/// Count of findings by severity.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl SeverityCounts {
    fn tally(findings: &[Finding]) -> Self {
        let mut c = SeverityCounts::default();
        for f in findings {
            match f.severity {
                Severity::Critical => c.critical += 1,
                Severity::High => c.high += 1,
                Severity::Medium => c.medium += 1,
                Severity::Low => c.low += 1,
                Severity::Info => c.info += 1,
            }
        }
        c
    }
}

/// The full result of a scan, ready to hand to any renderer.
#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub tool: &'static str,
    pub version: &'static str,
    pub host: HostSummary,
    pub findings: Vec<Finding>,
    pub summary: SeverityCounts,
    pub checks_run: usize,
    pub files_scanned: u64,
    pub dirs_scanned: u64,
    pub walk_errors: u64,
    pub duration_ms: u128,
}

/// Convenience entry point: build the context and run all checks, timing the
/// whole operation (the filesystem walk dominates, so it must be included).
pub fn scan(config: Config) -> ScanResult {
    let start = Instant::now();
    let ctx = build_context(config);
    let mut result = run(&ctx);
    result.duration_ms = start.elapsed().as_millis();
    result
}

/// Build the context (gathering host facts and, unless disabled, the FS index).
pub fn build_context(config: Config) -> ScanContext {
    let sys = SystemInfo::gather();
    let fs = if config.no_walk {
        None
    } else {
        Some(FsIndex::build(&config.roots, config.max_depth))
    };
    ScanContext { sys, config, fs }
}

/// Run every registered check against the context and assemble the result.
pub fn run(ctx: &ScanContext) -> ScanResult {
    let start = Instant::now();
    let checks = checks::all_checks();
    let checks_run = checks.len();

    let trace = std::env::var_os("CLAMBER_TRACE").is_some();
    let mut findings: Vec<Finding> = Vec::new();
    for check in &checks {
        let t0 = Instant::now();
        let mut emitted = check.run(ctx);
        if trace {
            eprintln!(
                "[trace] {:<26} {:>4} findings  {} ms",
                check.name(),
                emitted.len(),
                t0.elapsed().as_millis()
            );
        }
        findings.append(&mut emitted);
    }

    scoring::apply(&mut findings);

    // filter by min severity
    findings.retain(|f| f.severity >= ctx.config.min_severity);

    // sort: score desc, then severity desc, then category label for stability
    findings.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(b.severity.cmp(&a.severity))
            .then(a.category.label().cmp(b.category.label()))
    });

    let summary = SeverityCounts::tally(&findings);
    let (files, dirs, errors) = ctx
        .fs
        .as_ref()
        .map(|f| (f.stats.files, f.stats.dirs, f.stats.errors))
        .unwrap_or((0, 0, 0));

    ScanResult {
        tool: "clamber",
        version: env!("CARGO_PKG_VERSION"),
        host: HostSummary {
            hostname: ctx.sys.hostname.clone(),
            os: ctx.sys.os_pretty.clone(),
            kernel: ctx.sys.kernel.clone(),
            user: ctx.sys.username.clone(),
            uid: ctx.sys.euid,
            is_root: ctx.sys.is_root(),
        },
        findings,
        summary,
        checks_run,
        files_scanned: files,
        dirs_scanned: dirs,
        walk_errors: errors,
        duration_ms: start.elapsed().as_millis(),
    }
}
