//! NFS export analysis.
//!
//! An export with `no_root_squash` trusts remote root as local root. A user who
//! can mount such a share (from a machine they control) can create setuid-root
//! binaries on it that execute as root on the server.

use std::fs;

use crate::engine::{Check, ScanContext};
use crate::finding::{attack, Category, Confidence, Finding, Severity};

pub struct NfsCheck;

impl Check for NfsCheck {
    fn id(&self) -> &'static str {
        "linux.nfs"
    }

    fn name(&self) -> &'static str {
        "NFS exports"
    }

    fn run(&self, _ctx: &ScanContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        let Ok(content) = fs::read_to_string("/etc/exports") else {
            return findings;
        };

        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.contains("no_root_squash") {
                findings.push(
                    Finding::new(
                        self.id(),
                        "NFS export with no_root_squash",
                        Severity::High,
                        Confidence::High,
                        Category::NetworkShares,
                    )
                    .attack(attack::SETUID_SETGID)
                    .desc("An NFS export is configured with no_root_squash, so remote root is treated as local root. A user who can mount this share can plant a setuid-root binary that executes with root privileges on the server.")
                    .evidence(format!("/etc/exports: {line}"))
                    .remediation("Replace no_root_squash with root_squash and restrict exports to trusted hosts.")
                    .reference("https://man7.org/linux/man-pages/man5/exports.5.html"),
                );
            }
            if line.split(['(', ')', ',', ' ', '\t']).any(|o| o == "insecure") {
                findings.push(
                    Finding::new(
                        self.id(),
                        "NFS export allows insecure (non-privileged) ports",
                        Severity::Low,
                        Confidence::Medium,
                        Category::NetworkShares,
                    )
                    .attack(attack::ELEVATION)
                    .desc("The 'insecure' option lets clients connect from non-privileged source ports, weakening an access-control assumption.")
                    .evidence(format!("/etc/exports: {line}"))
                    .remediation("Remove the 'insecure' option unless specifically required."),
                );
            }
        }

        findings
    }
}
