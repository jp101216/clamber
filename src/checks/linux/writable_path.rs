//! `$PATH` hijacking exposure.
//!
//! If a directory in `$PATH` is writable by the current user — or if `$PATH`
//! contains `.` or an empty element (implicit cwd) — then any privileged process
//! that invokes a command by bare name can be made to run attacker-controlled
//! code. The risk is highest when the writable directory precedes the standard
//! system directories.

use crate::engine::{Check, ScanContext};
use crate::finding::{attack, Category, Confidence, Finding, Severity};

const STANDARD_DIRS: &[&str] = &["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];

pub struct WritablePathCheck;

impl Check for WritablePathCheck {
    fn id(&self) -> &'static str {
        "linux.writable_path"
    }

    fn name(&self) -> &'static str {
        "Writable PATH entries"
    }

    fn run(&self, ctx: &ScanContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        let dirs = &ctx.sys.path_dirs;

        // Position of the first standard system dir — anything writable before
        // it shadows system binaries.
        let first_std = dirs.iter().position(|d| {
            STANDARD_DIRS.contains(&d.to_string_lossy().as_ref())
        });

        for (i, dir) in dirs.iter().enumerate() {
            let s = dir.to_string_lossy();

            if s == "." {
                findings.push(
                    Finding::new(
                        self.id(),
                        "Current directory (.) present in $PATH",
                        Severity::Medium,
                        Confidence::High,
                        Category::PathHijack,
                    )
                    .attack(attack::PATH_INTERCEPT)
                    .desc("`.` in $PATH causes commands to be resolved from the current working directory, so a planted binary runs whenever a command is typed from an attacker-writable directory.")
                    .evidence(format!("PATH[{i}] = ."))
                    .remediation("Remove '.' from PATH."),
                );
                continue;
            }

            if ctx.sys.can_write_dir(dir) && !ctx.sys.is_root() {
                let precedes = first_std.map(|p| i < p).unwrap_or(false);
                let sev = if precedes { Severity::High } else { Severity::Medium };
                findings.push(
                    Finding::new(
                        self.id(),
                        format!("Writable $PATH directory: {s}"),
                        sev,
                        Confidence::Confirmed,
                        Category::PathHijack,
                    )
                    .attack(attack::PATH_INTERCEPT)
                    .desc(if precedes {
                        "This writable directory precedes the system directories in $PATH, so a planted binary will shadow the real command for any process that uses this PATH."
                    } else {
                        "This $PATH directory is writable by the current user; commands not found earlier in PATH can be hijacked by planting a binary here."
                    })
                    .evidence(format!("PATH[{i}] = {s} (writable)"))
                    .remediation("Remove the directory from PATH or restrict its write permissions (chmod go-w, correct ownership)."),
                );
            }
        }

        findings
    }
}
