//! Sudo configuration analysis.
//!
//! By default clamber parses any *readable* sudoers files — it does not invoke
//! `sudo`, which could prompt for a password or leave an auth-log entry. Pass
//! `--use-sudo` to additionally run `sudo -n -l` (non-interactive) and parse the
//! current user's allowed commands, which is the most accurate signal.

use std::fs;
use std::path::Path;
use std::process::Command;

use super::gtfobin_name;
use crate::engine::{Check, ScanContext};
use crate::finding::{attack, Category, Confidence, Finding, Severity};

pub struct SudoCheck;

impl Check for SudoCheck {
    fn id(&self) -> &'static str {
        "linux.sudo"
    }

    fn name(&self) -> &'static str {
        "Sudo configuration"
    }

    fn run(&self, ctx: &ScanContext) -> Vec<Finding> {
        let mut findings = Vec::new();

        // --- Parse readable sudoers files -------------------------------------
        let mut files: Vec<String> = vec!["/etc/sudoers".to_string()];
        if let Ok(entries) = fs::read_dir("/etc/sudoers.d") {
            for e in entries.flatten() {
                // sudo itself skips names containing '.' or ending in '~'
                let name = e.file_name().to_string_lossy().into_owned();
                if name.contains('.') || name.ends_with('~') {
                    continue;
                }
                files.push(e.path().display().to_string());
            }
        }

        for file in &files {
            let path = Path::new(file);
            let Ok(content) = fs::read_to_string(path) else {
                continue;
            };

            // Non-root able to read a sudoers file is itself notable.
            if !ctx.sys.is_root() {
                findings.push(
                    Finding::new(
                        self.id(),
                        format!("Readable sudoers file: {file}"),
                        Severity::Medium,
                        Confidence::Confirmed,
                        Category::Sudo,
                    )
                    .attack(attack::SUDO)
                    .desc("A sudoers file is readable by the current unprivileged user, disclosing the sudo policy (who may run what, and where NOPASSWD applies).")
                    .evidence(file.clone())
                    .remediation("Restore correct permissions: chmod 0440 and root:root ownership."),
                );
            }

            for raw in content.lines() {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }

                if line.contains("env_keep") && (line.contains("LD_PRELOAD") || line.contains("LD_LIBRARY_PATH")) {
                    findings.push(
                        Finding::new(
                            self.id(),
                            "sudo env_keep preserves LD_PRELOAD/LD_LIBRARY_PATH",
                            Severity::High,
                            Confidence::High,
                            Category::Sudo,
                        )
                        .attack(attack::SUDO)
                        .desc("The sudo policy preserves dynamic-linker environment variables across elevation. A user permitted to run any binary via sudo can preload an attacker-controlled library and execute code as root.")
                        .evidence(format!("{file}: {line}"))
                        .remediation("Remove LD_PRELOAD / LD_LIBRARY_PATH from Defaults env_keep.")
                        .reference("https://attack.mitre.org/techniques/T1548/003/"),
                    );
                }

                if grants_nopasswd_all(line) {
                    let applies = applies_to(line, &ctx.sys.username, &ctx.sys.group_names);
                    findings.push(
                        Finding::new(
                            self.id(),
                            "Passwordless sudo to ALL commands in policy",
                            Severity::High,
                            if applies { Confidence::Confirmed } else { Confidence::Low },
                            Category::Sudo,
                        )
                        .attack(attack::SUDO)
                        .desc("A sudoers rule grants NOPASSWD access to ALL commands. For the users it covers, this is a direct, passwordless path to root. Confidence is 'confirmed' only when the rule names the current user or one of their groups.")
                        .evidence(format!("{file}: {line}"))
                        .remediation("Scope sudo rules to the minimum command set; avoid NOPASSWD:ALL."),
                    );
                }
            }
        }

        // --- Optionally interrogate sudo directly -----------------------------
        if ctx.config.use_sudo {
            findings.extend(self.probe_sudo_l());
        }

        findings
    }
}

impl SudoCheck {
    fn probe_sudo_l(&self) -> Vec<Finding> {
        let mut findings = Vec::new();
        let output = Command::new("sudo").arg("-n").arg("-l").output();
        let Ok(out) = output else {
            return findings;
        };
        if !out.status.success() {
            // sudo requires a password or user has no entry — nothing to report.
            return findings;
        }
        let text = String::from_utf8_lossy(&out.stdout);

        if text.contains("(ALL : ALL) ALL") || text.contains("(ALL) ALL") || text.contains("(ALL : ALL) NOPASSWD: ALL") || text.contains("(ALL) NOPASSWD: ALL") {
            findings.push(
                Finding::new(
                    self.id(),
                    "Current user can run ALL commands via sudo",
                    Severity::Critical,
                    Confidence::Confirmed,
                    Category::Sudo,
                )
                .attack(attack::SUDO)
                .desc("`sudo -l` confirms the current user may run any command as root. This is a confirmed privilege-escalation path.")
                .evidence(text.lines().take(20).collect::<Vec<_>>().join("\n"))
                .remediation("Restrict the user's sudo rights to only the commands required."),
            );
            return findings;
        }

        // Flag NOPASSWD GTFOBins commands the user can run.
        for line in text.lines() {
            if !line.contains("NOPASSWD") {
                continue;
            }
            for word in line.split([' ', ',', '\t']).filter(|w| w.starts_with('/')) {
                if let Some(bin) = gtfobin_name(Path::new(word)) {
                    findings.push(
                        Finding::new(
                            self.id(),
                            format!("Passwordless sudo for GTFOBins binary: {bin}"),
                            Severity::High,
                            Confidence::Confirmed,
                            Category::Sudo,
                        )
                        .attack(attack::SUDO)
                        .desc("`sudo -l` shows the current user may run a GTFOBins primitive as root without a password; it exposes a built-in shell/file primitive.")
                        .evidence(line.trim().to_string())
                        .remediation("Remove or tightly constrain this sudo rule.")
                        .reference(format!("https://gtfobins.github.io/gtfobins/{bin}/")),
                    );
                    break;
                }
            }
        }

        findings
    }
}

/// Does this rule allow every command without a password? The host and runas
/// fields are usually `ALL` too, so only the command list after the tag counts.
fn grants_nopasswd_all(line: &str) -> bool {
    !line.starts_with("Defaults")
        && line
            .split("NOPASSWD:")
            .skip(1)
            .any(|cmds| cmds.split([',', ' ', '\t']).any(|c| c == "ALL"))
}

/// Does the rule's subject (user, `%group` or `ALL`) match the current user?
fn applies_to(line: &str, user: &str, groups: &[String]) -> bool {
    match line.split_whitespace().next() {
        Some("ALL") => true,
        Some(s) => match s.strip_prefix('%') {
            Some(g) => groups.iter().any(|x| x == g),
            None => s == user,
        },
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nopasswd_all_looks_at_commands_only() {
        assert!(grants_nopasswd_all("bob ALL=(ALL) NOPASSWD: ALL"));
        assert!(grants_nopasswd_all("bob ALL=(ALL) NOPASSWD:ALL"));
        assert!(!grants_nopasswd_all("bob ALL=(ALL) NOPASSWD: /usr/bin/id"));
        assert!(!grants_nopasswd_all("bob ALL=(ALL:ALL) ALL"));
    }

    #[test]
    fn rule_subject_matching() {
        let groups = vec!["ops".to_string()];
        assert!(applies_to("%ops ALL=(ALL) ALL", "bob", &groups));
        assert!(applies_to("bob ALL=(ALL) ALL", "bob", &groups));
        assert!(!applies_to("alice ALL=(ALL) ALL", "bob", &groups));
    }
}
