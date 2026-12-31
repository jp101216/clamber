//! macOS check suite — scaffolded.
//!
//! Placeholder: clamber does not compile for macOS yet, because the filesystem
//! index uses the Linux form of `getxattr`. The items below are the
//! macOS-specific checks still to implement.

use crate::engine::{Check, ScanContext};
use crate::finding::{Category, Confidence, Finding, Severity};

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(Roadmap)]
}

struct Roadmap;

impl Check for Roadmap {
    fn id(&self) -> &'static str {
        "macos.roadmap"
    }
    fn name(&self) -> &'static str {
        "macOS roadmap"
    }
    fn run(&self, _ctx: &ScanContext) -> Vec<Finding> {
        vec![Finding::new(
            self.id(),
            "macOS-specific checks not yet implemented",
            Severity::Info,
            Confidence::High,
            Category::Kernel,
        )
        .desc("Planned: writable LaunchDaemons/LaunchAgents plists, TCC/privacy exposure, admin group membership, writable /etc/sudoers.d, SUID review tuned to macOS, Homebrew prefix writability.")]
    }
}
