//! File capability analysis.
//!
//! File capabilities grant a subset of root's powers to a specific binary
//! without the SUID bit. Several are effectively root-equivalent: `cap_setuid`
//! lets a process set its UID to 0, `cap_dac_read_search` bypasses all read
//! permission checks (read `/etc/shadow`), `cap_sys_admin` is a catch-all, and
//! so on. clamber decodes the `security.capability` xattr collected during the
//! single-pass walk and flags the dangerous bits.

use super::is_gtfobin;
use crate::engine::{Check, ScanContext};
use crate::finding::{attack, Category, Confidence, Finding, Severity};
use crate::fsindex::CapRec;

const VFS_CAP_FLAGS_EFFECTIVE: u32 = 0x1;

/// (bit index, name, dangerous?, note)
const CAP_TABLE: &[(u32, &str, bool, &str)] = &[
    (0, "cap_chown", true, "change file ownership arbitrarily"),
    (1, "cap_dac_override", true, "bypass file read/write/execute permission checks"),
    (2, "cap_dac_read_search", true, "bypass file read and directory search checks (read any file)"),
    (3, "cap_fowner", true, "bypass ownership checks on many operations"),
    (6, "cap_setgid", true, "set arbitrary group IDs"),
    (7, "cap_setuid", true, "set arbitrary user IDs — direct path to UID 0"),
    (8, "cap_setpcap", true, "grant capabilities to other processes"),
    (12, "cap_net_admin", false, "configure networking"),
    (13, "cap_net_raw", false, "craft raw packets / spoof"),
    (16, "cap_sys_module", true, "load/unload kernel modules — full kernel control"),
    (17, "cap_sys_rawio", true, "raw I/O port and memory access"),
    (19, "cap_sys_ptrace", true, "attach to and inject into other processes"),
    (21, "cap_sys_admin", true, "broad administrative powers — mount, etc."),
    (22, "cap_sys_boot", false, "reboot the system"),
    (25, "cap_sys_time", false, "set the system clock"),
    (27, "cap_mknod", true, "create device nodes (raw disk access)"),
    (31, "cap_setfcap", true, "set file capabilities on other binaries"),
    (34, "cap_syslog", false, "read kernel ring buffer (KASLR leak)"),
    (38, "cap_perfmon", false, "performance monitoring access"),
    (39, "cap_bpf", true, "load BPF programs"),
];

pub struct CapabilitiesCheck;

impl Check for CapabilitiesCheck {
    fn id(&self) -> &'static str {
        "linux.capabilities"
    }

    fn name(&self) -> &'static str {
        "File capabilities"
    }

    fn run(&self, ctx: &ScanContext) -> Vec<Finding> {
        let Some(fs) = &ctx.fs else {
            return Vec::new();
        };

        let mut findings = Vec::new();
        for cap in &fs.capabilities {
            let Some(decoded) = decode(cap) else {
                continue;
            };
            let names: Vec<&str> = decoded
                .caps
                .iter()
                .map(|&(_, name, _, _)| name)
                .collect();
            let dangerous: Vec<&(u32, &str, bool, &str)> =
                decoded.caps.iter().filter(|c| c.2).collect();

            let effective_note = if decoded.effective {
                " (effective)"
            } else {
                ""
            };

            if !dangerous.is_empty() {
                let detail: Vec<String> = dangerous
                    .iter()
                    .map(|c| format!("{} — {}", c.1, c.3))
                    .collect();
                let sev = if dangerous.iter().any(|c| matches!(c.0, 7 | 16 | 2 | 21 | 1)) {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let mut f = Finding::new(
                    self.id(),
                    format!(
                        "Dangerous file capability on {}",
                        cap.path.display()
                    ),
                    sev,
                    // Abusable only if the program can be steered, e.g. an interpreter.
                    if decoded.effective && is_gtfobin(&cap.path) {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    },
                    Category::Capabilities,
                )
                .attack(attack::ELEVATION)
                .desc(format!(
                    "Binary carries capabilities [{}]{}. One or more are root-equivalent or enable privilege escalation.",
                    names.join(", "),
                    effective_note
                ))
                .evidence(format!(
                    "{} = {}{}",
                    cap.path.display(),
                    names.join(","),
                    if decoded.effective { "+ep" } else { "+p" }
                ))
                .remediation("Remove unnecessary capabilities (setcap -r <file>). Grant the narrowest capability the program truly needs.")
                .reference("https://man7.org/linux/man-pages/man7/capabilities.7.html");
                for d in detail {
                    f = f.evidence(d);
                }
                findings.push(f);
            } else if !names.is_empty() {
                findings.push(
                    Finding::new(
                        self.id(),
                        format!("File capability present on {}", cap.path.display()),
                        Severity::Info,
                        Confidence::Low,
                        Category::Capabilities,
                    )
                    .attack(attack::ELEVATION)
                    .desc(format!("Binary carries capabilities [{}]{}.", names.join(", "), effective_note))
                    .evidence(cap.path.display().to_string()),
                );
            }
        }

        findings
    }
}

struct Decoded {
    caps: Vec<(u32, &'static str, bool, &'static str)>,
    effective: bool,
}

/// Parse a `vfs_cap_data` structure (revision 2 or 3) into the permitted caps.
fn decode(cap: &CapRec) -> Option<Decoded> {
    let raw = &cap.raw;
    if raw.len() < 20 {
        return None;
    }
    let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let effective = magic & VFS_CAP_FLAGS_EFFECTIVE != 0;

    let permitted_low = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let permitted_high = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let permitted: u64 = ((permitted_high as u64) << 32) | permitted_low as u64;

    let mut caps = Vec::new();
    for entry in CAP_TABLE {
        if permitted & (1u64 << entry.0) != 0 {
            caps.push(*entry);
        }
    }
    Some(Decoded { caps, effective })
}

#[cfg(test)]
mod tests {
    use super::decode;
    use crate::fsindex::CapRec;
    use std::path::PathBuf;

    #[test]
    fn decodes_cap_setuid_rev2_effective() {
        // magic_etc = rev2 (0x02000000) | effective (0x1); permitted bit 7 (setuid)
        let raw = vec![
            0x01, 0x00, 0x00, 0x02, // magic_etc LE
            0x80, 0x00, 0x00, 0x00, // permitted low (bit 7)
            0x00, 0x00, 0x00, 0x00, // inheritable low
            0x00, 0x00, 0x00, 0x00, // permitted high
            0x00, 0x00, 0x00, 0x00, // inheritable high
        ];
        let rec = CapRec { path: PathBuf::from("/bin/x"), raw };
        let d = decode(&rec).expect("decodes");
        assert!(d.effective);
        assert!(d.caps.iter().any(|c| c.1 == "cap_setuid"));
    }

    #[test]
    fn rejects_truncated_buffer() {
        let rec = CapRec { path: PathBuf::from("/bin/x"), raw: vec![0u8; 4] };
        assert!(decode(&rec).is_none());
    }
}
