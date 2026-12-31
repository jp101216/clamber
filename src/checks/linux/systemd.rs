//! Systemd unit analysis.
//!
//! A writable `.service` unit, or a service whose `ExecStart=` points at a
//! binary the current user can modify, lets that user control code that runs as
//! the unit's user (usually root) at the next start or reload. Writable `.timer`
//! units are the scheduled-job equivalent.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use crate::engine::{Check, ScanContext};
use crate::finding::{attack, Category, Confidence, Finding, Severity};

const UNIT_DIRS: &[&str] = &[
    "/etc/systemd/system",
    "/run/systemd/system",
    "/lib/systemd/system",
    "/usr/lib/systemd/system",
];

pub struct SystemdCheck;

impl Check for SystemdCheck {
    fn id(&self) -> &'static str {
        "linux.systemd"
    }

    fn name(&self) -> &'static str {
        "Systemd units"
    }

    fn run(&self, ctx: &ScanContext) -> Vec<Finding> {
        if ctx.sys.is_root() {
            return Vec::new();
        }
        let mut findings = Vec::new();
        // /lib is usually a link to /usr/lib and many units are aliases, so work
        // on resolved paths and visit each real unit once.
        let mut seen = HashSet::new();

        for dir in UNIT_DIRS {
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(path) = fs::canonicalize(entry.path()) else {
                    continue;
                };
                // Masked units resolve to /dev/null.
                if !path.is_file() || !seen.insert(path.clone()) {
                    continue;
                }
                let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                    continue;
                };
                let is_timer = ext == "timer";
                if ext != "service" && !is_timer {
                    continue;
                }

                // Writable unit file.
                if ctx.sys.is_writable(&path) {
                    let (sev, att) = if is_timer {
                        (Severity::High, attack::SYSTEMD_TIMER)
                    } else {
                        (Severity::High, attack::SYSTEMD_SERVICE)
                    };
                    findings.push(
                        Finding::new(
                            self.id(),
                            format!("Writable systemd unit: {}", path.display()),
                            sev,
                            Confidence::Confirmed,
                            Category::SystemdUnits,
                        )
                        .attack(att)
                        .desc("This systemd unit file is writable by the current user. Its ExecStart/OnCalendar directives can be rewritten to execute arbitrary code as the unit's user on the next start or reload.")
                        .evidence(path.display().to_string())
                        .remediation("Restore root ownership and remove group/other write (chmod 644, root:root)."),
                    );
                }

                // ExecStart target writable (services only).
                if !is_timer {
                    if let Ok(content) = fs::read_to_string(&path) {
                        for exec in exec_targets(&content) {
                            if ctx.sys.is_writable(&exec) {
                                findings.push(
                                    Finding::new(
                                        self.id(),
                                        format!("Systemd service runs writable binary: {}", exec.display()),
                                        Severity::High,
                                        Confidence::Confirmed,
                                        Category::SystemdUnits,
                                    )
                                    .attack(attack::SYSTEMD_SERVICE)
                                    .desc("A service's ExecStart points at a binary/script the current user can modify; its contents run with the service's privileges.")
                                    .evidence(format!("{} → {}", path.display(), exec.display()))
                                    .remediation("Remove write access to the referenced executable."),
                                );
                            } else if let Some(parent) = exec.parent() {
                                if ctx.sys.can_replace(&exec) {
                                    findings.push(
                                        Finding::new(
                                            self.id(),
                                            format!("Systemd ExecStart in writable directory: {}", exec.display()),
                                            Severity::Medium,
                                            Confidence::High,
                                            Category::SystemdUnits,
                                        )
                                        .attack(attack::SYSTEMD_SERVICE)
                                        .desc("The directory holding a service's ExecStart target is writable, allowing the executable to be replaced.")
                                        .evidence(format!("{} → dir {}", path.display(), parent.display()))
                                        .remediation("Restrict write access to the directory."),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        findings
    }
}

/// Extract executable paths from `ExecStart=`/`ExecStartPre=` lines, stripping
/// the systemd special prefixes (`-`, `@`, `+`, `!`, `!!`).
fn exec_targets(content: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("ExecStart") else {
            continue;
        };
        let Some(eq) = rest.find('=') else {
            continue;
        };
        let mut value = rest[eq + 1..].trim();
        while let Some(first) = value.chars().next() {
            if matches!(first, '-' | '@' | '+' | '!') {
                value = &value[1..];
            } else {
                break;
            }
        }
        if let Some(tok) = value.split_whitespace().next() {
            if tok.starts_with('/') {
                out.push(PathBuf::from(tok));
            }
        }
    }
    out
}
