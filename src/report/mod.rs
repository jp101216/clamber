//! Output renderers. Each takes a `ScanResult` and produces a string.

pub mod json;
pub mod markdown;
pub mod terminal;

use serde::Serialize;

/// Output format selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Terminal,
    Json,
    Markdown,
}
