//! Cron job analysis.
//!
//! Root's cron jobs run as root on a schedule, so a job whose script the current
//! user can modify or replace is a root-execution primitive.
//!
//! The job *definitions* are different. Debian's cron ignores `/etc/crontab` and
//! `/etc/cron.d` files that are group- or other-writable, so a writable
//! definition is usually a broken job, not a working path to root. Scripts under
//! `/etc/cron.{hourly,daily,...}` are started by `run-parts` and are not covered
//! by that rule.

use std::fs;
use std::path::{Path, PathBuf};

use crate::engine::{Check, ScanContext};
use crate::finding::{attack, Category, Confidence, Finding, Severity};

const RUN_PARTS_DIRS: &[&str] = &[
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
];

pub struct CronCheck;

impl Check for CronCheck {
    fn id(&self) -> &'static str {
        "linux.cron"
    }

    fn name(&self) -> &'static str {
        "Cron jobs"
    }

    fn run(&self, ctx: &ScanContext) -> Vec<Finding> {
        if ctx.sys.is_root() {
            return Vec::new();
        }
        let mut findings = Vec::new();

        let mut definitions = vec![PathBuf::from("/etc/crontab")];
        definitions.extend(files_in("/etc/cron.d"));
        for file in &definitions {
            self.definition(ctx, file, &mut findings);
        }

        for script in RUN_PARTS_DIRS.iter().flat_map(|d| files_in(d)) {
            if ctx.sys.is_writable(&script) || ctx.sys.can_replace(&script) {
                findings.push(
                    self.job_finding(
                        format!("Writable periodic cron script: {}", script.display()),
                        Severity::High,
                    )
                    .desc("run-parts executes this script as root on a schedule, and the current user can modify or replace it.")
                    .evidence(script.display().to_string())
                    .remediation("Restore root ownership and remove group/other write (chmod 755, root:root)."),
                );
            }
        }

        findings
    }
}

impl CronCheck {
    fn job_finding(&self, title: String, severity: Severity) -> Finding {
        Finding::new(self.id(), title, severity, Confidence::Confirmed, Category::ScheduledJobs)
            .attack(attack::CRON)
    }

    fn definition(&self, ctx: &ScanContext, file: &Path, out: &mut Vec<Finding>) {
        if ctx.sys.is_writable(file) {
            out.push(
                Finding::new(
                    self.id(),
                    format!("Writable cron definition: {}", file.display()),
                    Severity::Medium,
                    Confidence::Low,
                    Category::ScheduledJobs,
                )
                .attack(attack::CRON)
                .desc("The current user can edit this cron definition. Debian's cron ignores crontab and cron.d files that are group- or other-writable, so an injected job may never run; check how this host's cron implementation behaves.")
                .evidence(file.display().to_string())
                .remediation("Restore root ownership and remove group/other write (chmod 644, root:root)."),
            );
        }

        let Ok(content) = fs::read_to_string(file) else {
            return;
        };
        for line in content.lines().map(str::trim) {
            for target in command_paths(line) {
                if ctx.sys.is_writable(&target) {
                    out.push(
                        self.job_finding(
                            format!("Cron job uses writable file: {}", target.display()),
                            Severity::High,
                        )
                        .desc("A scheduled command references a file that the current user can modify. If the job executes it, its contents run with the job's privileges.")
                        .evidence(format!("{}: {}", file.display(), line))
                        .evidence(format!("writable target: {}", target.display()))
                        .remediation("Remove write access to the referenced file, or move the job to a protected path."),
                    );
                } else if ctx.sys.can_replace(&target) {
                    out.push(
                        self.job_finding(
                            format!("Cron job uses file in writable directory: {}", target.display()),
                            Severity::High,
                        )
                        .desc("A scheduled command references a file in a directory where the current user can replace it before the next run.")
                        .evidence(format!("{}: {}", file.display(), line))
                        .remediation("Restrict write access to the directory."),
                    );
                }
            }
        }
    }
}

fn files_in(dir: &str) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .map(|entries| entries.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect())
        .unwrap_or_default()
}

/// Existing files named by absolute path in a cron line. Comments, variable
/// assignments and anything from the first redirection onward are ignored:
/// a log file the job writes to is not code it runs.
fn command_paths(line: &str) -> Vec<PathBuf> {
    let starts_like_job = line.starts_with(|c: char| c.is_ascii_digit() || c == '*' || c == '@');
    if !starts_like_job {
        return Vec::new();
    }
    let command = line.split('>').next().unwrap_or("");
    let mut paths: Vec<PathBuf> = command
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '"' | '\''))
        .filter(|t| t.starts_with('/'))
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_paths_skips_logs_comments_and_vars() {
        let p = |s: &str| command_paths(s);
        assert_eq!(p("* * * * * root /etc/passwd"), [PathBuf::from("/etc/passwd")]);
        assert_eq!(p("@daily root sh /etc/passwd > /etc/group"), [PathBuf::from("/etc/passwd")]);
        assert!(p("# * * * * * root /etc/passwd").is_empty());
        assert!(p("PATH=/etc/passwd").is_empty());
    }
}
