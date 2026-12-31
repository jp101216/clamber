//! Kernel / OS reporting.
//!
//! clamber records the kernel and distribution for the report and flags a
//! conspicuously old kernel so the operator knows to check it against vendor
//! advisories. By design this is informational only: clamber does not match
//! against an exploit database, name CVEs, or suggest any exploit — version
//! triage against authoritative advisories is left to the human.

use crate::engine::{Check, ScanContext};
use crate::finding::{attack, Category, Confidence, Finding, Severity};

/// Kernels older than this (major, minor) are flagged as worth verifying.
const AGING_BELOW: (u32, u32) = (5, 10);

pub struct KernelCheck;

impl Check for KernelCheck {
    fn id(&self) -> &'static str {
        "linux.kernel"
    }

    fn name(&self) -> &'static str {
        "Kernel / OS"
    }

    fn run(&self, ctx: &ScanContext) -> Vec<Finding> {
        let mut findings = Vec::new();

        findings.push(
            Finding::new(
                self.id(),
                format!("Kernel {} on {}", ctx.sys.kernel, ctx.sys.os_pretty),
                Severity::Info,
                Confidence::High,
                Category::Kernel,
            )
            .attack(attack::EXPLOIT_FOR_PRIVESC)
            .desc("Running kernel and distribution. Verify the exact build against your distribution's security advisories to determine whether local privilege-escalation fixes are outstanding.")
            .evidence(format!("kernel {}", ctx.sys.kernel))
            .evidence(format!("os {}", ctx.sys.os_pretty)),
        );

        if let Some((maj, min)) = parse_version(&ctx.sys.kernel) {
            if (maj, min) < AGING_BELOW {
                findings.push(
                    Finding::new(
                        self.id(),
                        format!("Kernel {}.{} predates {}.{} — verify patch level", maj, min, AGING_BELOW.0, AGING_BELOW.1),
                        Severity::Low,
                        Confidence::Low,
                        Category::Kernel,
                    )
                    .attack(attack::EXPLOIT_FOR_PRIVESC)
                    .desc("The kernel major.minor line is relatively old. Older kernels more often have unpatched local privilege-escalation issues. Confirm the precise package version against vendor advisories and patch if a fix is outstanding.")
                    .evidence(format!("kernel {}", ctx.sys.kernel))
                    .remediation("Apply the latest kernel updates from your distribution and reboot."),
                );
            }
        }

        findings
    }
}

/// Parse the leading `major.minor` from a release string like `5.15.0-91-generic`.
fn parse_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split('.');
    let maj = parts.next()?.parse::<u32>().ok()?;
    let min_raw = parts.next()?;
    let min: String = min_raw.chars().take_while(|c| c.is_ascii_digit()).collect();
    let min = min.parse::<u32>().ok()?;
    Some((maj, min))
}

#[cfg(test)]
mod tests {
    use super::parse_version;

    #[test]
    fn parses_major_minor() {
        assert_eq!(parse_version("5.15.0-91-generic"), Some((5, 15)));
        assert_eq!(parse_version("6.18.44-fc-v5796"), Some((6, 18)));
        assert_eq!(parse_version("4.4.0"), Some((4, 4)));
        assert_eq!(parse_version("garbage"), None);
    }
}
