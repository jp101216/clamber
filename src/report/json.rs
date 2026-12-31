//! Structured JSON output — the machine-readable surface for pipelines,
//! diffing across scans, or ingestion by other tooling.

use crate::engine::ScanResult;

pub fn render(result: &ScanResult) -> String {
    serde_json::to_string_pretty(result)
        .unwrap_or_else(|e| format!("{{\"error\":\"serialization failed: {e}\"}}"))
}
