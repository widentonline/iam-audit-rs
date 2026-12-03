//! The human report.
//!
//! Grouped by file, severity first, with the remediation under each finding.
//! Colour is only emitted when the stream is a terminal, so a redirected run
//! in CI produces a clean log rather than escape sequences.

use std::fmt::Write as _;

use crate::finding::{Finding, Severity};

/// Renders the findings. `colour` is decided by the caller, which knows whether
/// the destination is a terminal.
pub fn render(findings: &[Finding], scanned: usize, colour: bool) -> String {
    let mut out = String::new();

    if findings.is_empty() {
        let _ = writeln!(
            out,
            "No findings in {scanned} {}.",
            plural(scanned, "policy", "policies")
        );

        return out;
    }

    let mut current_file: Option<&str> = None;

    for finding in findings {
        if current_file != Some(finding.file.as_str()) {
            if current_file.is_some() {
                out.push('\n');
            }

            let _ = writeln!(out, "{}", paint(&finding.file, BOLD, colour));
            current_file = Some(finding.file.as_str());
        }

        let _ = writeln!(
            out,
            "  {} {} {}",
            paint(
                &format!("{:>8}", finding.severity.as_str()),
                severity_colour(finding.severity),
                colour,
            ),
            paint(finding.kind.id(), DIM, colour),
            finding.policy,
        );

        let _ = writeln!(out, "           {}", finding.detail);
        let _ = writeln!(
            out,
            "           {} {}",
            paint("fix:", DIM, colour),
            finding.remediation,
        );

        if let Some(line) = finding.line {
            let _ = writeln!(
                out,
                "           {}",
                paint(&format!("{}:{line}", finding.file), DIM, colour),
            );
        }
    }

    out.push('\n');
    let _ = writeln!(out, "{}", summary(findings, scanned));

    out
}

/// One line of counts, which is what a CI log is read for.
pub fn summary(findings: &[Finding], scanned: usize) -> String {
    let mut counts = Vec::new();

    for severity in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Note,
    ] {
        let count = findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count();

        if count > 0 {
            counts.push(format!("{count} {severity}"));
        }
    }

    format!(
        "{} {} in {scanned} {}: {}",
        findings.len(),
        plural(findings.len(), "finding", "findings"),
        plural(scanned, "policy", "policies"),
        counts.join(", "),
    )
}

const BOLD: &str = "\u{1b}[1m";
const DIM: &str = "\u{1b}[2m";
const RED: &str = "\u{1b}[31m";
const YELLOW: &str = "\u{1b}[33m";
const BLUE: &str = "\u{1b}[34m";
const RESET: &str = "\u{1b}[0m";

fn severity_colour(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => RED,
        Severity::Medium | Severity::Low => YELLOW,
        Severity::Note => BLUE,
    }
}

fn paint(text: &str, colour: &str, enabled: bool) -> String {
    if enabled {
        format!("{colour}{text}{RESET}")
    } else {
        text.to_string()
    }
}

fn plural<'a>(count: usize, one: &'a str, many: &'a str) -> &'a str {
    if count == 1 {
        one
    } else {
        many
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Kind;

    fn finding(severity: Severity, file: &str) -> Finding {
        Finding {
            kind: Kind::RiskyWildcard,
            severity,
            file: file.into(),
            policy: "admin".into(),
            line: Some(4),
            detail: "a detail".into(),
            actions: vec!["*".into()],
            remediation: "do the thing".into(),
        }
    }

    #[test]
    fn says_so_when_there_is_nothing_to_report() {
        assert_eq!(render(&[], 3, false), "No findings in 3 policies.\n");
        assert_eq!(render(&[], 1, false), "No findings in 1 policy.\n");
    }

    #[test]
    fn groups_findings_under_their_file() {
        let findings = vec![
            finding(Severity::Critical, "a.tf"),
            finding(Severity::High, "a.tf"),
            finding(Severity::Low, "b.json"),
        ];

        let report = render(&findings, 2, false);

        assert!(report.contains("a.tf\n"));
        assert!(report.contains("b.json\n"));
        // The file heading appears once per file, not once per finding.
        assert_eq!(report.matches("a.tf\n").count(), 1);
    }

    #[test]
    fn emits_no_escape_sequences_when_colour_is_off() {
        let report = render(&[finding(Severity::Critical, "a.tf")], 1, false);

        assert!(!report.contains('\u{1b}'), "{report}");
    }

    #[test]
    fn colours_the_severity_when_asked() {
        let report = render(&[finding(Severity::Critical, "a.tf")], 1, true);

        assert!(report.contains(RED));
        assert!(report.contains(RESET));
    }

    #[test]
    fn counts_by_severity_in_the_summary() {
        let findings = vec![
            finding(Severity::Critical, "a.tf"),
            finding(Severity::Critical, "a.tf"),
            finding(Severity::Medium, "b.json"),
        ];

        assert_eq!(
            summary(&findings, 4),
            "3 findings in 4 policies: 2 critical, 1 medium"
        );
    }

    #[test]
    fn includes_the_remediation_and_the_location() {
        let report = render(&[finding(Severity::High, "infra/iam.tf")], 1, false);

        assert!(report.contains("fix: do the thing"));
        assert!(report.contains("infra/iam.tf:4"));
    }
}
