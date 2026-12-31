//! Dangerous group membership.
//!
//! Membership in certain groups confers powers that translate into privilege
//! escalation: `disk` grants raw block-device access (read any file, including
//! /etc/shadow), `docker`/`lxd` enable container-based host takeover, `shadow`
//! exposes password hashes, and so on.

use std::path::Path;

use crate::engine::{Check, ScanContext};
use crate::finding::{attack, Category, Confidence, Finding, Severity};

/// (group, severity, attack, explanation)
const DANGEROUS_GROUPS: &[(&str, Severity, &str)] = &[
    ("docker", Severity::Critical, "The docker group is root-equivalent: members can launch a privileged container that mounts the host filesystem."),
    ("lxd", Severity::Critical, "The lxd group allows launching privileged containers that mount the host root filesystem, yielding root."),
    ("lxc", Severity::High, "The lxc group can manage containers, a common path to host root."),
    ("disk", Severity::High, "The disk group grants raw read/write access to block devices — any file on disk, including /etc/shadow, can be read or modified."),
    ("shadow", Severity::High, "The shadow group can read /etc/shadow, exposing password hashes for offline cracking."),
    ("adm", Severity::Medium, "The adm group can read system logs, which often leak sensitive information and credentials."),
    ("sudo", Severity::Low, "The sudo group typically grants administrative access via sudo (password permitting)."),
    ("wheel", Severity::Low, "The wheel group typically grants administrative access via sudo/su (password permitting)."),
    ("kvm", Severity::Low, "The kvm group grants access to virtualization devices."),
    ("video", Severity::Low, "The video group grants direct access to GPU/framebuffer devices."),
    ("systemd-journal", Severity::Low, "The systemd-journal group can read the full system journal, which may leak secrets."),
];

pub struct GroupsCheck;

impl Check for GroupsCheck {
    fn id(&self) -> &'static str {
        "linux.groups"
    }

    fn name(&self) -> &'static str {
        "Group membership"
    }

    fn run(&self, ctx: &ScanContext) -> Vec<Finding> {
        if ctx.sys.is_root() {
            return Vec::new();
        }
        let mut findings = Vec::new();

        for (group, severity, note) in DANGEROUS_GROUPS {
            if ctx.sys.group_names.iter().any(|g| g == group) {
                let att = match *group {
                    "docker" | "lxd" | "lxc" => attack::ESCAPE_TO_HOST,
                    "sudo" | "wheel" => attack::SUDO,
                    _ => attack::ELEVATION,
                };
                // Container groups only matter while the daemon is reachable.
                let sockets: &[&str] = match *group {
                    "docker" => &["/run/docker.sock"],
                    "lxd" => &["/var/snap/lxd/common/lxd/unix.socket", "/var/lib/lxd/unix.socket"],
                    _ => &[],
                };
                let live = sockets.is_empty() || sockets.iter().any(|s| Path::new(s).exists());
                let confidence = if live { Confidence::High } else { Confidence::Low };
                findings.push(
                    Finding::new(
                        self.id(),
                        format!("Member of privileged group: {group}"),
                        *severity,
                        confidence,
                        Category::GroupMembership,
                    )
                    .attack(att)
                    .desc(*note)
                    .evidence(format!(
                        "user {} is in group '{}'{}",
                        ctx.sys.username,
                        group,
                        if live { "" } else { " (no daemon socket found)" }
                    ))
                    .remediation(format!("Remove the user from the {group} group unless strictly required.")),
                );
            }
        }

        findings
    }
}
