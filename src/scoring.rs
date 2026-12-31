//! Deterministic exploitability scoring.
//!
//! The score is intentionally simple and reproducible so results can be diffed
//! across scans and sorted meaningfully. It combines the severity base with a
//! confidence multiplier:
//!
//! ```text
//! score = clamp(0..=100, severity.base_score * confidence.multiplier)
//! ```
//!
//! This keeps high-severity-but-unconfirmed items below confirmed-and-abusable
//! ones, which is the ordering an operator wants when triaging a long report.

use crate::finding::Finding;

pub fn score(finding: &Finding) -> f32 {
    let raw = finding.severity.base_score() * finding.confidence.multiplier();
    let clamped = raw.clamp(0.0, 100.0);
    // round to one decimal place for stable display/serialization
    (clamped * 10.0).round() / 10.0
}

/// Apply scores in place to a batch of findings.
pub fn apply(findings: &mut [Finding]) {
    for f in findings.iter_mut() {
        f.score = score(f);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Category, Confidence, Finding, Severity};

    fn f(sev: Severity, conf: Confidence) -> Finding {
        Finding::new("test", "t", sev, conf, Category::SuidSgid)
    }

    #[test]
    fn critical_confirmed_is_max_band() {
        assert_eq!(score(&f(Severity::Critical, Confidence::Confirmed)), 92.0);
    }

    #[test]
    fn high_high_rounds_to_one_decimal() {
        // 75 * 0.92 = 69.0
        assert_eq!(score(&f(Severity::High, Confidence::High)), 69.0);
    }

    #[test]
    fn confirmed_outranks_higher_severity_unconfirmed() {
        let confirmed_high = score(&f(Severity::High, Confidence::Confirmed)); // 75.0
        let low_conf_crit = score(&f(Severity::Critical, Confidence::Low)); // 92*0.55=50.6
        assert!(confirmed_high > low_conf_crit);
    }

    #[test]
    fn score_never_exceeds_100() {
        for s in [Severity::Info, Severity::Low, Severity::Medium, Severity::High, Severity::Critical] {
            for c in [Confidence::Low, Confidence::Medium, Confidence::High, Confidence::Confirmed] {
                let v = score(&f(s, c));
                assert!((0.0..=100.0).contains(&v), "{s:?}/{c:?} => {v}");
            }
        }
    }
}
