//! Credential exposure: the password databases, SSH keys, and backups.
//!
//! Covers the highest-value targets directly: a readable `/etc/shadow` or a
//! writable `/etc/passwd` is game over, as is a readable private key belonging
//! to another user. clamber checks *accessibility* (can this user read/write
//! it?) — it never reads or exfiltrates the secret material itself.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::engine::{Check, ScanContext};
use crate::finding::{attack, Category, Confidence, Finding, Severity};

pub struct CredentialsCheck;

impl Check for CredentialsCheck {
    fn id(&self) -> &'static str {
        "linux.credentials"
    }

    fn name(&self) -> &'static str {
        "Credential exposure"
    }

    fn run(&self, ctx: &ScanContext) -> Vec<Finding> {
        if ctx.sys.is_root() {
            return Vec::new();
        }
        let mut findings = Vec::new();
        self.passwd_shadow(ctx, &mut findings);
        self.ssh_material(ctx, &mut findings);
        findings
    }
}

impl CredentialsCheck {
    fn passwd_shadow(&self, ctx: &ScanContext, out: &mut Vec<Finding>) {
        // /etc/passwd writable → add a UID 0 account.
        if ctx.sys.is_writable(Path::new("/etc/passwd")) {
            out.push(
                Finding::new(
                    self.id(),
                    "/etc/passwd is writable",
                    Severity::Critical,
                    Confidence::Confirmed,
                    Category::Credentials,
                )
                .attack(attack::PASSWD_SHADOW)
                .desc("The account database is writable by the current user. A new UID 0 entry (or a modified password hash) grants immediate root access.")
                .evidence("/etc/passwd (writable)")
                .remediation("Restore chmod 644 root:root on /etc/passwd."),
            );
        }

        // Shadow files readable → crack hashes offline.
        for shadow in ["/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"] {
            let p = Path::new(shadow);
            if p.exists() && ctx.sys.is_readable(p) {
                out.push(
                    Finding::new(
                        self.id(),
                        format!("Readable shadow file: {shadow}"),
                        Severity::Critical,
                        Confidence::Confirmed,
                        Category::Credentials,
                    )
                    .attack(attack::PASSWD_SHADOW)
                    .desc("A shadow password file is readable by the current unprivileged user, exposing password hashes for offline cracking.")
                    .evidence(format!("{shadow} (readable)"))
                    .remediation("Restore chmod 640 root:shadow (or 000) on the shadow files."),
                );
            }
            if p.exists() && ctx.sys.is_writable(p) {
                out.push(
                    Finding::new(
                        self.id(),
                        format!("Writable shadow file: {shadow}"),
                        Severity::Critical,
                        Confidence::Confirmed,
                        Category::Credentials,
                    )
                    .attack(attack::PASSWD_SHADOW)
                    .desc("A shadow password file is writable, allowing the root password hash to be replaced with a known value.")
                    .evidence(format!("{shadow} (writable)"))
                    .remediation("Restore correct ownership and permissions on the shadow files."),
                );
            }
        }

        // Common backup locations.
        for backup in ["/var/backups/shadow.bak", "/var/backups/passwd.bak"] {
            let p = Path::new(backup);
            if p.exists() && ctx.sys.is_readable(p) {
                out.push(
                    Finding::new(
                        self.id(),
                        format!("Readable credential backup: {backup}"),
                        Severity::High,
                        Confidence::Confirmed,
                        Category::Credentials,
                    )
                    .attack(attack::CREDS_IN_FILES)
                    .desc("A backup of a credential database is readable by the current user.")
                    .evidence(format!("{backup} (readable)"))
                    .remediation("Restrict permissions on files under /var/backups."),
                );
            }
        }
    }

    fn ssh_material(&self, ctx: &ScanContext, out: &mut Vec<Finding>) {
        // Private host keys readable by non-root.
        if let Ok(entries) = fs::read_dir("/etc/ssh") {
            for e in entries.flatten() {
                let name = e.file_name();
                let name = name.to_string_lossy();
                if name.ends_with("_key") && ctx.sys.is_readable(&e.path()) {
                    out.push(
                        Finding::new(
                            self.id(),
                            format!("Readable SSH host private key: {}", e.path().display()),
                            Severity::High,
                            Confidence::Confirmed,
                            Category::Credentials,
                        )
                        .attack(attack::PRIVATE_KEYS)
                        .desc("An SSH host private key is readable by the current user, enabling host impersonation and man-in-the-middle attacks.")
                        .evidence(e.path().display().to_string())
                        .remediation("Restore chmod 600 root:root on host private keys."),
                    );
                }
            }
        }

        // User SSH material: readable private keys owned by others, writable
        // authorized_keys in other users' homes.
        for home in home_dirs() {
            let ssh = home.join(".ssh");
            if !ssh.is_dir() {
                continue;
            }
            if let Ok(entries) = fs::read_dir(&ssh) {
                for e in entries.flatten() {
                    let path = e.path();
                    let fname = e.file_name();
                    let fname = fname.to_string_lossy();

                    // authorized_keys writable by us (in someone else's home) →
                    // append our key, log in as them.
                    if fname == "authorized_keys" && ctx.sys.is_writable(&path) {
                        if let Ok(md) = fs::symlink_metadata(&path) {
                            if md.uid() != ctx.sys.euid {
                                out.push(
                                    Finding::new(
                                        self.id(),
                                        format!("Writable authorized_keys: {}", path.display()),
                                        Severity::High,
                                        Confidence::Medium,
                                        Category::Credentials,
                                    )
                                    .attack(attack::PRIVATE_KEYS)
                                    .desc("Another user's SSH authorized_keys is writable, so a key could be added to log in as them. OpenSSH refuses group- or world-writable files while StrictModes is on (the default), so check sshd_config.")
                                    .evidence(path.display().to_string())
                                    .remediation("Restore chmod 600 and correct ownership."),
                                );
                            }
                        }
                    }

                    // Private keys readable and owned by a different user.
                    let looks_private = matches!(
                        fname.as_ref(),
                        "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519"
                    ) || (fname.starts_with("id_") && !fname.ends_with(".pub"));
                    if looks_private && path.is_file() && ctx.sys.is_readable(&path) {
                        if let Ok(md) = fs::symlink_metadata(&path) {
                            if md.uid() != ctx.sys.euid {
                                out.push(
                                    Finding::new(
                                        self.id(),
                                        format!("Readable private key of another user: {}", path.display()),
                                        Severity::High,
                                        Confidence::Confirmed,
                                        Category::Credentials,
                                    )
                                    .attack(attack::PRIVATE_KEYS)
                                    .desc("An SSH private key owned by another user is readable, enabling authentication as that user wherever the key is trusted.")
                                    .evidence(format!("{} (owner uid {})", path.display(), md.uid()))
                                    .remediation("Restrict the key to chmod 600 and its owner."),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Candidate home directories from /etc/passwd (root + regular users).
fn home_dirs() -> Vec<PathBuf> {
    let mut homes = Vec::new();
    if let Ok(content) = fs::read_to_string("/etc/passwd") {
        for line in content.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 6 {
                let home = parts[5];
                if home.starts_with("/home") || home == "/root" {
                    homes.push(PathBuf::from(home));
                }
            }
        }
    }
    homes.sort();
    homes.dedup();
    homes
}
