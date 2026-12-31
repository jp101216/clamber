//! Markdown report — drops straight into an engagement writeup or a
//! red-team-notes case study.

use std::fmt::Write as _;

use crate::engine::ScanResult;

pub fn render(r: &ScanResult) -> String {
    let mut out = String::new();

    let _ = writeln!(out, "# clamber report — {}", r.host.hostname);
    let _ = writeln!(out);
    let _ = writeln!(out, "| | |");
    let _ = writeln!(out, "|---|---|");
    let _ = writeln!(out, "| Host | `{}` |", r.host.hostname);
    let _ = writeln!(out, "| OS | {} |", r.host.os);
    let _ = writeln!(out, "| Kernel | `{}` |", r.host.kernel);
    let _ = writeln!(
        out,
        "| User | `{}` (uid {}){} |",
        r.host.user,
        r.host.uid,
        if r.host.is_root { " **root**" } else { "" }
    );
    let _ = writeln!(out, "| clamber | v{} |", r.version);
    let _ = writeln!(out);

    let s = &r.summary;
    let _ = writeln!(
        out,
        "**Summary:** {} critical · {} high · {} medium · {} low · {} info",
        s.critical, s.high, s.medium, s.low, s.info
    );
    let _ = writeln!(out);

    if r.findings.is_empty() {
        let _ = writeln!(out, "_No findings at or above the configured severity._");
        return out;
    }

    let _ = writeln!(out, "## Findings");
    let _ = writeln!(out);

    for (i, f) in r.findings.iter().enumerate() {
        let _ = writeln!(
            out,
            "### {}. [{}] {} (score {:.1})",
            i + 1,
            f.severity.label(),
            f.title,
            f.score
        );
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "- **Category:** {} · **Check:** `{}` · **Confidence:** {}",
            f.category.label(),
            f.check_id,
            f.confidence.label()
        );
        if !f.description.is_empty() {
            let _ = writeln!(out, "- **Detail:** {}", f.description);
        }
        if !f.attack.is_empty() {
            let techniques: Vec<String> = f
                .attack
                .iter()
                .map(|a| format!("[{}] {}", a.id, a.name))
                .collect();
            let _ = writeln!(out, "- **ATT&CK:** {}", techniques.join("; "));
        }
        if let Some(rem) = &f.remediation {
            let _ = writeln!(out, "- **Remediation:** {}", rem);
        }
        if !f.evidence.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "```");
            for ev in &f.evidence {
                let _ = writeln!(out, "{ev}");
            }
            let _ = writeln!(out, "```");
        }
        if !f.references.is_empty() {
            let _ = writeln!(out);
            for rf in &f.references {
                let _ = writeln!(out, "- ref: {rf}");
            }
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(
        out,
        "---\n_{} checks · {} files · {} dirs · {} ms. clamber reports misconfigurations; it does not exploit them._",
        r.checks_run, r.files_scanned, r.dirs_scanned, r.duration_ms
    );
    out
}
