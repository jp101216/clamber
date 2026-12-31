//! Windows check suite — scaffolded.
//!
//! The engine, finding model, scoring, and renderers are all platform-neutral.
//! Porting to Windows means (1) a Windows backend for host facts and the
//! filesystem/registry index, and (2) the checks below. clamber does not compile
//! for Windows until (1) exists; this module is a placeholder.

use crate::engine::{Check, ScanContext};
use crate::finding::{Category, Confidence, Finding, Severity};

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(Roadmap)]
}

struct Roadmap;

impl Check for Roadmap {
    fn id(&self) -> &'static str {
        "windows.roadmap"
    }
    fn name(&self) -> &'static str {
        "Windows roadmap"
    }
    fn run(&self, _ctx: &ScanContext) -> Vec<Finding> {
        vec![Finding::new(
            self.id(),
            "Windows checks not yet implemented",
            Severity::Info,
            Confidence::High,
            Category::Kernel,
        )
        .desc("Planned: unquoted service paths, writable service binaries/registry keys, AlwaysInstallElevated, token privileges (SeImpersonate/SeBackup), scheduled tasks, DLL hijacking, stored credentials (Credential Manager, unattend.xml).")]
    }
}
