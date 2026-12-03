//! What the scanner reports.

use std::fmt;

/// How much a finding matters. Ordered, so `--fail-on` is a comparison and the
/// report can be sorted by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Note,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Note => "note",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// SARIF has three levels and no severity scale, so anything we would act
    /// on maps to `error` and the rest to `warning`.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium | Self::Low => "warning",
            Self::Note => "note",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.to_lowercase().as_str() {
            "note" => Some(Self::Note),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The class of problem. Each variant is one SARIF rule, so the id is stable
/// and a suppression in GitHub survives a version bump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Two or more permissions that together grant more than either does.
    EscalationPath,
    /// A wildcard wide enough to matter on its own.
    RiskyWildcard,
    /// A trust policy a third party can satisfy without naming itself.
    ConfusedDeputy,
    /// A resource policy open to every AWS account.
    UnboundedTrust,
}

impl Kind {
    pub fn id(self) -> &'static str {
        match self {
            Self::EscalationPath => "IAM001",
            Self::RiskyWildcard => "IAM002",
            Self::ConfusedDeputy => "IAM003",
            Self::UnboundedTrust => "IAM004",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::EscalationPath => "Privilege escalation path",
            Self::RiskyWildcard => "Risky wildcard",
            Self::ConfusedDeputy => "Confused deputy",
            Self::UnboundedTrust => "Unbounded trust",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::EscalationPath => {
                "A combination of permissions that lets the principal grant \
                 itself more access than the policy appears to give it."
            }
            Self::RiskyWildcard => {
                "A wildcard that covers administrative actions, or an \
                 unrestricted resource on a sensitive service."
            }
            Self::ConfusedDeputy => {
                "A trust policy that a third party can satisfy because it \
                 names neither the expected external id nor the source."
            }
            Self::UnboundedTrust => {
                "A policy whose principal is every AWS account, with no \
                 condition narrowing who may use it."
            }
        }
    }
}

/// One reported problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: Kind,
    pub severity: Severity,
    /// File the policy was read from, relative to the scan root.
    pub file: String,
    /// Policy or resource name, so a file holding several is unambiguous.
    pub policy: String,
    /// 1-based line the policy starts on, when the loader knows it.
    pub line: Option<usize>,
    /// What was found, in one sentence.
    pub detail: String,
    /// The actions that produced it, for the report body.
    pub actions: Vec<String>,
    /// What to do about it.
    pub remediation: String,
}

impl Finding {
    pub fn location(&self) -> String {
        match self.line {
            Some(line) => format!("{}:{}", self.file, line),
            None => self.file.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_is_ordered_so_fail_on_is_a_comparison() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Note);
    }

    #[test]
    fn parses_a_severity_from_the_command_line() {
        assert_eq!(Severity::parse("HIGH"), Some(Severity::High));
        assert_eq!(Severity::parse("critical"), Some(Severity::Critical));
        assert_eq!(Severity::parse("urgent"), None);
    }

    #[test]
    fn every_kind_has_a_distinct_stable_id() {
        let ids = [
            Kind::EscalationPath.id(),
            Kind::RiskyWildcard.id(),
            Kind::ConfusedDeputy.id(),
            Kind::UnboundedTrust.id(),
        ];

        let mut unique = ids.to_vec();
        unique.sort_unstable();
        unique.dedup();

        assert_eq!(unique.len(), ids.len());
    }

    #[test]
    fn a_location_includes_the_line_when_there_is_one() {
        let mut finding = Finding {
            kind: Kind::RiskyWildcard,
            severity: Severity::High,
            file: "infra/iam.tf".into(),
            policy: "admin".into(),
            line: Some(12),
            detail: String::new(),
            actions: Vec::new(),
            remediation: String::new(),
        };

        assert_eq!(finding.location(), "infra/iam.tf:12");

        finding.line = None;
        assert_eq!(finding.location(), "infra/iam.tf");
    }
}
