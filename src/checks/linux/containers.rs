//! Container escape surface.
//!
//! Write access to the Docker or LXD control socket is equivalent to root on the
//! host: an attacker can start a privileged container that bind-mounts the host
//! filesystem. clamber also notes when it appears to be running *inside* a
//! container, which changes how other findings should be interpreted.

use std::fs;
use std::path::Path;

use crate::engine::{Check, ScanContext};
use crate::finding::{attack, Category, Confidence, Finding, Severity};

const DOCKER_SOCKETS: &[&str] = &["/run/docker.sock"];
const LXD_SOCKETS: &[&str] = &[
    "/var/snap/lxd/common/lxd/unix.socket",
    "/var/lib/lxd/unix.socket",
];

pub struct ContainersCheck;

impl Check for ContainersCheck {
    fn id(&self) -> &'static str {
        "linux.containers"
    }

    fn name(&self) -> &'static str {
        "Container escape surface"
    }

    fn run(&self, ctx: &ScanContext) -> Vec<Finding> {
        let mut findings = Vec::new();

        for sock in DOCKER_SOCKETS {
            let p = Path::new(sock);
            if !ctx.sys.is_root() && ctx.sys.can_use_socket(p) {
                findings.push(
                    Finding::new(
                        self.id(),
                        format!("Writable Docker socket: {sock}"),
                        Severity::Critical,
                        Confidence::Confirmed,
                        Category::Containers,
                    )
                    .attack(attack::ESCAPE_TO_HOST)
                    .desc("The Docker daemon socket is writable by the current user. This grants full control of the Docker daemon, which runs as root — an attacker can launch a privileged container that mounts the host filesystem and obtain root.")
                    .evidence(format!("{sock} (writable)"))
                    .remediation("Remove the user from unrestricted Docker socket access; use rootless Docker or socket-activation with authorization.")
                    .reference("https://attack.mitre.org/techniques/T1611/"),
                );
            }
        }

        for sock in LXD_SOCKETS {
            let p = Path::new(sock);
            if !ctx.sys.is_root() && ctx.sys.can_use_socket(p) {
                findings.push(
                    Finding::new(
                        self.id(),
                        format!("Writable LXD socket: {sock}"),
                        Severity::Critical,
                        Confidence::Confirmed,
                        Category::Containers,
                    )
                    .attack(attack::ESCAPE_TO_HOST)
                    .desc("The LXD control socket is writable by the current user. LXD can launch a privileged container mounting the host root filesystem, yielding host root access.")
                    .evidence(format!("{sock} (writable)"))
                    .remediation("Restrict access to the LXD socket / lxd group membership."),
                );
            }
        }

        // Are we inside a container? Informational context for other findings.
        if let Some(kind) = detect_container() {
            findings.push(
                Finding::new(
                    self.id(),
                    format!("Running inside a {kind} container"),
                    Severity::Info,
                    Confidence::High,
                    Category::Containers,
                )
                .desc("clamber appears to be executing inside a container. Privilege escalation here may be a step toward host escape rather than host root directly; evaluate findings in that light.")
                .evidence(kind.to_string()),
            );
        }

        findings
    }
}

fn detect_container() -> Option<&'static str> {
    if Path::new("/.dockerenv").exists() {
        return Some("docker");
    }
    if let Ok(cgroup) = fs::read_to_string("/proc/1/cgroup") {
        if cgroup.contains("docker") {
            return Some("docker");
        }
        if cgroup.contains("lxc") {
            return Some("lxc");
        }
        if cgroup.contains("kubepods") {
            return Some("kubernetes");
        }
    }
    None
}
