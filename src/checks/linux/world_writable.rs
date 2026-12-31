//! World-writable files and directories in sensitive locations.
//!
//! World-writable objects under system roots let any local user tamper with
//! configuration, replace executables, or stage files for other escalation
//! vectors. clamber ignores the usual sticky scratch dirs (/tmp, /var/tmp,
//! /dev/shm) and user home directories, and focuses on system-owned paths.

use crate::engine::{Check, ScanContext};
use crate::finding::{attack, Category, Confidence, Finding, Severity};
use crate::fsindex::FileRec;

const SENSITIVE_ROOTS: &[&str] = &[
    "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/boot", "/srv", "/var",
];

const IGNORE_PREFIXES: &[&str] = &["/var/tmp", "/var/crash", "/var/lib/docker"];

const MAX_REPORTED: usize = 30;

pub struct WorldWritableCheck;

impl Check for WorldWritableCheck {
    fn id(&self) -> &'static str {
        "linux.world_writable"
    }

    fn name(&self) -> &'static str {
        "World-writable files/dirs"
    }

    fn run(&self, ctx: &ScanContext) -> Vec<Finding> {
        let Some(fs) = &ctx.fs else {
            return Vec::new();
        };
        if ctx.sys.is_root() {
            return Vec::new();
        }
        let mut findings = Vec::new();

        // --- Files ------------------------------------------------------------
        let mut file_overflow = 0usize;
        let mut reported = 0usize;
        for rec in fs
            .world_writable_files
            .iter()
            // SUID-root files are reported by the SUID check
            .filter(|r| sensitive(r) && !(r.uid == 0 && r.mode & 0o4000 != 0))
            .filter(|r| ctx.sys.is_writable(&r.path))
        {
            if reported >= MAX_REPORTED {
                file_overflow += 1;
                continue;
            }
            reported += 1;
            let executable = rec.mode & 0o111 != 0;
            let sev = if executable { Severity::High } else { Severity::Medium };
            findings.push(
                Finding::new(
                    self.id(),
                    format!("World-writable {}: {}", if executable { "executable" } else { "file" }, rec.path.display()),
                    sev,
                    // Writability is certain; who runs or reads the file is not.
                    if executable { Confidence::Medium } else { Confidence::High },
                    Category::WorldWritable,
                )
                .attack(attack::HIJACK_EXECUTION)
                .desc(if executable {
                    "A world-writable executable under a system path can be replaced by any local user; it then runs with whatever privileges invoke it."
                } else {
                    "A world-writable file under a system path can be modified by any local user, enabling config tampering or credential injection."
                })
                .evidence(format!("{} (uid {})", rec.path.display(), rec.uid))
                .remediation("Remove the world-writable bit (chmod o-w) and verify ownership."),
            );
        }
        if file_overflow > 0 {
            findings.push(
                Finding::new(
                    self.id(),
                    format!("{file_overflow} additional world-writable files under system paths"),
                    Severity::Low,
                    Confidence::Confirmed,
                    Category::WorldWritable,
                )
                .attack(attack::HIJACK_EXECUTION)
                .desc("Further world-writable files were found beyond those listed above. Review and correct their permissions.")
                .remediation("Audit with: find / -xdev -type f -perm -0002 -not -path '/tmp/*'."),
            );
        }

        // --- Directories ------------------------------------------------------
        let mut dir_overflow = 0usize;
        let mut dreported = 0usize;
        for rec in fs.world_writable_dirs.iter().filter(|r| sensitive(r)) {
            if dreported >= MAX_REPORTED {
                dir_overflow += 1;
                continue;
            }
            dreported += 1;
            findings.push(
                Finding::new(
                    self.id(),
                    format!("World-writable directory (no sticky bit): {}", rec.path.display()),
                    Severity::Medium,
                    Confidence::Confirmed,
                    Category::WorldWritable,
                )
                .attack(attack::HIJACK_EXECUTION)
                .desc("Any local user can create, rename, or delete entries in this system directory. Without the sticky bit, they can also replace files owned by others.")
                .evidence(format!("{} (uid {})", rec.path.display(), rec.uid))
                .remediation("Add the sticky bit (chmod +t) if shared, or remove world-write (chmod o-w)."),
            );
        }
        if dir_overflow > 0 {
            findings.push(
                Finding::new(
                    self.id(),
                    format!("{dir_overflow} additional world-writable directories under system paths"),
                    Severity::Low,
                    Confidence::Confirmed,
                    Category::WorldWritable,
                )
                .attack(attack::HIJACK_EXECUTION)
                .desc("Further world-writable directories were found beyond those listed above.")
                .remediation("Audit with: find / -xdev -type d -perm -0002 -not -perm -1000."),
            );
        }

        findings
    }
}

fn sensitive(rec: &FileRec) -> bool {
    let s = rec.path.to_string_lossy();
    if IGNORE_PREFIXES.iter().any(|p| s.starts_with(p)) {
        return false;
    }
    SENSITIVE_ROOTS.iter().any(|r| s.starts_with(r))
}
