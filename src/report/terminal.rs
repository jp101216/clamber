//! Colorized, human-first terminal report.

use std::fmt::Write as _;

use crate::engine::ScanResult;
use crate::finding::Finding;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const CYAN: &str = "\x1b[36m";

pub fn render(result: &ScanResult, color: bool) -> String {
    let c = Palette::new(color);
    let mut out = String::new();

    banner(&mut out, &c);
    header(&mut out, result, &c);
    summary(&mut out, result, &c);

    if result.findings.is_empty() {
        let _ = writeln!(
            out,
            "\n{}No findings at or above the configured severity.{}\n",
            c.dim, c.reset
        );
        return out;
    }

    let _ = writeln!(out, "\n{}{}FINDINGS{}", c.bold, c.cyan, c.reset);
    let _ = writeln!(out, "{}{}{}", c.dim, "─".repeat(72), c.reset);

    for (i, f) in result.findings.iter().enumerate() {
        finding(&mut out, i + 1, f, &c);
    }

    footer(&mut out, result, &c);
    out
}

struct Palette {
    reset: &'static str,
    bold: &'static str,
    dim: &'static str,
    cyan: &'static str,
    on: bool,
}

impl Palette {
    fn new(on: bool) -> Self {
        if on {
            Palette { reset: RESET, bold: BOLD, dim: DIM, cyan: CYAN, on }
        } else {
            Palette { reset: "", bold: "", dim: "", cyan: "", on }
        }
    }

    fn sev(&self, f: &Finding) -> String {
        if self.on {
            format!("{}{}{}", f.severity.ansi(), f.severity.label(), self.reset)
        } else {
            f.severity.label().to_string()
        }
    }
}

fn banner(out: &mut String, c: &Palette) {
    let _ = writeln!(
        out,
        "\n{}{} clamber {}{}— privilege-escalation enumeration{}",
        c.bold, c.cyan, c.reset, c.dim, c.reset
    );
}

fn header(out: &mut String, r: &ScanResult, c: &Palette) {
    let root = if r.host.is_root { " (root)" } else { "" };
    let _ = writeln!(
        out,
        "{}host{}  {}   {}user{}  {} (uid {}){}",
        c.dim, c.reset, r.host.hostname, c.dim, c.reset, r.host.user, r.host.uid, root
    );
    let _ = writeln!(
        out,
        "{}os{}    {}   {}kernel{} {}",
        c.dim, c.reset, r.host.os, c.dim, c.reset, r.host.kernel
    );
}

fn summary(out: &mut String, r: &ScanResult, c: &Palette) {
    let s = &r.summary;
    let _ = writeln!(
        out,
        "\n{}{} critical   {} high   {} medium   {} low   {} info{}",
        c.bold, s.critical, s.high, s.medium, s.low, s.info, c.reset
    );
}

fn finding(out: &mut String, n: usize, f: &Finding, c: &Palette) {
    let _ = writeln!(
        out,
        "\n{}[{:>2}] {} {}{}  {}score {:.1}{}",
        c.bold,
        n,
        c.sev(f),
        f.title,
        c.reset,
        c.dim,
        f.score,
        c.reset
    );
    let _ = writeln!(
        out,
        "     {}{} · {} · confidence {}{}",
        c.dim,
        f.category.label(),
        f.check_id,
        f.confidence.label(),
        c.reset
    );

    if !f.description.is_empty() {
        let _ = writeln!(out, "     {}", f.description);
    }

    for ev in &f.evidence {
        let _ = writeln!(out, "       {}→{} {}", c.cyan, c.reset, ev);
    }

    if !f.attack.is_empty() {
        let techniques: Vec<String> =
            f.attack.iter().map(|a| format!("{} {}", a.id, a.name)).collect();
        let _ = writeln!(out, "     {}ATT&CK:{} {}", c.dim, c.reset, techniques.join("; "));
    }

    if let Some(rem) = &f.remediation {
        let _ = writeln!(out, "     {}fix:{} {}", c.dim, c.reset, rem);
    }
}

fn footer(out: &mut String, r: &ScanResult, c: &Palette) {
    let _ = writeln!(out, "\n{}{}{}", c.dim, "─".repeat(72), c.reset);
    let _ = writeln!(
        out,
        "{}{} checks · {} files · {} dirs · {} unreadable · {} ms{}",
        c.dim,
        r.checks_run,
        r.files_scanned,
        r.dirs_scanned,
        r.walk_errors,
        r.duration_ms,
        c.reset
    );
    let _ = writeln!(
        out,
        "{}clamber reports misconfigurations; it does not exploit them.{}\n",
        c.dim, c.reset
    );
}
