//! SUID / SGID binary analysis.
//!
//! A set-user-ID-root binary runs as root no matter who launches it. If that
//! binary is a known GTFOBins primitive, it is usually a direct path to root. Expected system SUID binaries (passwd, sudo, ...) are
//! collapsed into a single informational line to keep the report readable.

use super::{is_gtfobin, octal, symbolic_mode};
use crate::engine::{Check, ScanContext};
use crate::finding::{attack, Category, Confidence, Finding, Severity};

/// SUID binaries that ship set-user-ID-root on a normal system and are not,
/// by themselves, notable.
const EXPECTED_SUID: &[&str] = &[
    "passwd", "sudo", "su", "mount", "umount", "ping", "ping6", "chsh", "chfn",
    "newgrp", "gpasswd", "pkexec", "fusermount", "fusermount3", "chrome-sandbox",
    "ssh-keysign", "dbus-daemon-launch-helper", "polkit-agent-helper-1",
    "unix_chkpwd", "pam_timestamp_check", "mount.nfs", "sg", "expiry",
];

pub struct SuidSgidCheck;

impl Check for SuidSgidCheck {
    fn id(&self) -> &'static str {
        "linux.suid_sgid"
    }

    fn name(&self) -> &'static str {
        "SUID/SGID binaries"
    }

    fn run(&self, ctx: &ScanContext) -> Vec<Finding> {
        let Some(fs) = &ctx.fs else {
            return Vec::new();
        };
        let mut findings = Vec::new();
        let mut expected_hits: Vec<String> = Vec::new();

        for rec in &fs.suid {
            let name = rec
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            let perms = format!("{} {}", octal(rec.mode), symbolic_mode(rec.mode));
            let owned_by_root = rec.uid == 0;

            // Writing to a SUID file as an unprivileged user makes the kernel
            // clear the SUID bit, so this is not instant root. It is still a
            // root-owned program whose contents we control.
            let writable = owned_by_root && !ctx.sys.is_root() && ctx.sys.is_writable(&rec.path);
            if writable {
                findings.push(
                    Finding::new(
                        self.id(),
                        format!("Writable SUID-root binary: {}", rec.path.display()),
                        Severity::High,
                        Confidence::Medium,
                        Category::SuidSgid,
                    )
                    .attack(attack::SETUID_SETGID)
                    .desc("The current user can modify this SUID-root binary. Linux clears the SUID bit on an unprivileged write, so modified code does not inherit root by itself; it runs with the privileges of whoever launches it next. The path to root depends on root or a privileged service running this file.")
                    .evidence(format!("{} [{}]", rec.path.display(), perms))
                    .remediation("Remove write access (chmod go-w, correct ownership) and strip the SUID bit (chmod u-s) if elevation is not required.")
                    .reference("https://attack.mitre.org/techniques/T1548/001/"),
                );
            }

            if is_gtfobin(&rec.path) && owned_by_root {
                findings.push(
                    Finding::new(
                        self.id(),
                        format!("SUID-root GTFOBins primitive: {name}"),
                        Severity::High,
                        Confidence::High,
                        Category::SuidSgid,
                    )
                    .attack(attack::SETUID_SETGID)
                    .desc("This binary is set-user-ID-root and is a documented GTFOBins primitive, meaning it exposes a built-in way to spawn a shell or read/write files as root.")
                    .evidence(format!("{} [{}]", rec.path.display(), perms))
                    .remediation("Remove the SUID bit if elevation is unnecessary (chmod u-s), or restrict execution. Verify against the GTFOBins entry for this binary.")
                    .reference(format!("https://gtfobins.github.io/gtfobins/{name}/")),
                );
                continue;
            }

            if owned_by_root && !writable && !EXPECTED_SUID.contains(&name) {
                findings.push(
                    Finding::new(
                        self.id(),
                        format!("Non-standard SUID-root binary: {}", rec.path.display()),
                        Severity::Low,
                        Confidence::Medium,
                        Category::SuidSgid,
                    )
                    .attack(attack::SETUID_SETGID)
                    .desc("A set-user-ID-root binary that is not part of the expected system set. Custom or third-party SUID binaries are a common source of privilege escalation and warrant manual review.")
                    .evidence(format!("{} [{}]", rec.path.display(), perms))
                    .remediation("Confirm the binary needs SUID. Audit it for argument injection, library loading, and command execution flaws."),
                );
            } else if owned_by_root && !writable {
                expected_hits.push(rec.path.display().to_string());
            }
        }

        // SGID binaries: lower impact (group privileges), surface GTFOBins ones.
        for rec in &fs.sgid {
            let name = rec
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if is_gtfobin(&rec.path) {
                let perms = format!("{} {}", octal(rec.mode), symbolic_mode(rec.mode));
                findings.push(
                    Finding::new(
                        self.id(),
                        format!("SGID GTFOBins primitive: {name}"),
                        Severity::Medium,
                        Confidence::Medium,
                        Category::SuidSgid,
                    )
                    .attack(attack::SETUID_SETGID)
                    .desc("This binary is set-group-ID and is a GTFOBins primitive; it can grant the file's group, which may unlock access to group-readable secrets or further escalation.")
                    .evidence(format!("{} [{}] gid={}", rec.path.display(), perms, rec.gid))
                    .remediation("Remove the SGID bit if unnecessary (chmod g-s)."),
                );
            }
        }

        if !expected_hits.is_empty() {
            let mut f = Finding::new(
                self.id(),
                format!("{} expected SUID-root system binaries present", expected_hits.len()),
                Severity::Info,
                Confidence::Low,
                Category::SuidSgid,
            )
            .desc("Standard set-user-ID-root binaries detected. Listed for completeness; review if any version is known-vulnerable.");
            for p in expected_hits.iter().take(40) {
                f = f.evidence(p.clone());
            }
            findings.push(f);
        }

        findings
    }
}
