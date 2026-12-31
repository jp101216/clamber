//! Core finding model: the normalized unit of output every check emits.
//!
//! A `Finding` describes one privilege-escalation-relevant observation on the
//! host. Findings are *detections* — they report a misconfiguration or exposure
//! and how to remediate it. clamber never acts on a finding.

use serde::Serialize;

/// Severity ranks the impact if the condition were abused by an attacker who
/// already has code execution as the current (unprivileged) user.
///
/// Ordering is meaningful: `Critical > High > Medium > Low > Info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    /// ANSI color for terminal rendering.
    pub fn ansi(self) -> &'static str {
        match self {
            Severity::Info => "\x1b[38;5;244m",     // grey
            Severity::Low => "\x1b[38;5;39m",       // blue
            Severity::Medium => "\x1b[38;5;214m",   // orange
            Severity::High => "\x1b[38;5;203m",     // red-orange
            Severity::Critical => "\x1b[1;38;5;199m", // bold magenta
        }
    }

    /// Numeric base used by the scoring model.
    pub fn base_score(self) -> f32 {
        match self {
            Severity::Info => 5.0,
            Severity::Low => 25.0,
            Severity::Medium => 50.0,
            Severity::High => 75.0,
            Severity::Critical => 92.0,
        }
    }
}

/// How certain clamber is that the condition is real and abusable *right now*
/// by the current user, as opposed to a generic hardening observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Confidence {
    /// Reported for awareness; abuse path not established for this user.
    Low,
    /// Likely abusable but depends on conditions clamber did not fully verify.
    Medium,
    /// Strong signal (e.g. known-dangerous primitive present).
    High,
    /// Directly verified the precondition (e.g. the file is writable by us).
    Confirmed,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
            Confidence::Confirmed => "confirmed",
        }
    }

    /// Multiplier applied to the severity base score.
    pub fn multiplier(self) -> f32 {
        match self {
            Confidence::Low => 0.55,
            Confidence::Medium => 0.78,
            Confidence::High => 0.92,
            Confidence::Confirmed => 1.0,
        }
    }
}

/// Broad class of privilege-escalation vector, used for grouping and filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    SuidSgid,
    Capabilities,
    Sudo,
    PathHijack,
    ScheduledJobs,
    SystemdUnits,
    WorldWritable,
    Credentials,
    Containers,
    GroupMembership,
    NetworkShares,
    Kernel,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::SuidSgid => "SUID/SGID",
            Category::Capabilities => "File Capabilities",
            Category::Sudo => "Sudo",
            Category::PathHijack => "PATH Hijacking",
            Category::ScheduledJobs => "Scheduled Jobs",
            Category::SystemdUnits => "Systemd Units",
            Category::WorldWritable => "World-Writable",
            Category::Credentials => "Credentials",
            Category::Containers => "Containers",
            Category::GroupMembership => "Group Membership",
            Category::NetworkShares => "Network Shares",
            Category::Kernel => "Kernel / OS",
        }
    }
}

/// A MITRE ATT&CK technique reference attached to a finding.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Attack {
    pub id: &'static str,
    pub name: &'static str,
}

/// Canonical ATT&CK techniques referenced by clamber checks.
pub mod attack {
    use super::Attack;
    pub const SETUID_SETGID: Attack =
        Attack { id: "T1548.001", name: "Abuse Elevation Control Mechanism: Setuid and Setgid" };
    pub const SUDO: Attack =
        Attack { id: "T1548.003", name: "Abuse Elevation Control Mechanism: Sudo and Sudo Caching" };
    pub const ELEVATION: Attack =
        Attack { id: "T1548", name: "Abuse Elevation Control Mechanism" };
    pub const PATH_INTERCEPT: Attack =
        Attack { id: "T1574.007", name: "Hijack Execution Flow: Path Interception by PATH Env Var" };
    pub const SYSTEMD_SERVICE: Attack =
        Attack { id: "T1543.002", name: "Create or Modify System Process: Systemd Service" };
    pub const CRON: Attack =
        Attack { id: "T1053.003", name: "Scheduled Task/Job: Cron" };
    pub const SYSTEMD_TIMER: Attack =
        Attack { id: "T1053.006", name: "Scheduled Task/Job: Systemd Timers" };
    pub const CREDS_IN_FILES: Attack =
        Attack { id: "T1552.001", name: "Unsecured Credentials: Credentials In Files" };
    pub const PRIVATE_KEYS: Attack =
        Attack { id: "T1552.004", name: "Unsecured Credentials: Private Keys" };
    pub const PASSWD_SHADOW: Attack =
        Attack { id: "T1003.008", name: "OS Credential Dumping: /etc/passwd and /etc/shadow" };
    pub const ESCAPE_TO_HOST: Attack =
        Attack { id: "T1611", name: "Escape to Host" };
    pub const HIJACK_EXECUTION: Attack =
        Attack { id: "T1574", name: "Hijack Execution Flow" };
    pub const EXPLOIT_FOR_PRIVESC: Attack =
        Attack { id: "T1068", name: "Exploitation for Privilege Escalation" };
}

/// One normalized detection.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Stable identifier of the emitting check, e.g. `linux.suid`.
    pub check_id: &'static str,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub category: Category,
    pub attack: Vec<Attack>,
    pub description: String,
    pub evidence: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    pub references: Vec<String>,
    /// Exploitability score 0–100, filled by the scoring pass.
    pub score: f32,
}

impl Finding {
    pub fn new(
        check_id: &'static str,
        title: impl Into<String>,
        severity: Severity,
        confidence: Confidence,
        category: Category,
    ) -> Self {
        Finding {
            check_id,
            title: title.into(),
            severity,
            confidence,
            category,
            attack: Vec::new(),
            description: String::new(),
            evidence: Vec::new(),
            remediation: None,
            references: Vec::new(),
            score: 0.0,
        }
    }

    pub fn attack(mut self, a: Attack) -> Self {
        self.attack.push(a);
        self
    }

    pub fn desc(mut self, s: impl Into<String>) -> Self {
        self.description = s.into();
        self
    }

    pub fn evidence(mut self, s: impl Into<String>) -> Self {
        self.evidence.push(s.into());
        self
    }

    pub fn remediation(mut self, s: impl Into<String>) -> Self {
        self.remediation = Some(s.into());
        self
    }

    pub fn reference(mut self, s: impl Into<String>) -> Self {
        self.references.push(s.into());
        self
    }
}
