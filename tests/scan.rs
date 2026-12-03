//! End-to-end: the fixtures as a scan target, and the binary as a CI gate.

use std::path::{Path, PathBuf};
use std::process::Command;

use iam_audit::finding::{Kind, Severity};

fn fixtures(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn binary() -> PathBuf {
    // The integration test binary sits next to the one under test.
    let mut path = std::env::current_exe().expect("test binary path");
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    path.join("iam-audit-rs")
}

#[test]
fn reports_the_escalation_path_in_the_terraform_fixture() {
    let findings = iam_audit::scan(&[fixtures("terraform")]).expect("scans");

    let path = findings
        .iter()
        .find(|finding| {
            finding.kind == Kind::EscalationPath
                && finding.actions.contains(&"ecs:RunTask".to_string())
        })
        .expect("the PassRole + RunTask path");

    assert_eq!(path.severity, Severity::Critical);
    assert_eq!(path.file, "iam.tf");
    assert_eq!(path.policy, "aws_iam_policy.deployer.policy");
    assert!(path.line.is_some(), "the finding should carry a line");
}

#[test]
fn leaves_the_least_privilege_policy_out_of_the_report() {
    let findings = iam_audit::scan(&[fixtures("terraform")]).expect("scans");

    assert!(
        findings
            .iter()
            .all(|finding| !finding.policy.contains("reader")),
        "reader was reported: {:#?}",
        findings
            .iter()
            .map(|finding| &finding.policy)
            .collect::<Vec<_>>()
    );
}

#[test]
fn reports_the_unpinned_cloudtrail_trust_but_not_the_pinned_one() {
    let findings = iam_audit::scan(&[fixtures("terraform")]).expect("scans");

    let deputies: Vec<_> = findings
        .iter()
        .filter(|finding| finding.kind == Kind::ConfusedDeputy)
        .collect();

    assert_eq!(deputies.len(), 1, "{deputies:#?}");
    assert!(deputies[0].policy.contains("TrailWrite"));
    assert!(!deputies[0].policy.contains("Pinned"));
}

#[test]
fn reports_the_administrator_json_policy() {
    let findings = iam_audit::scan(&[fixtures("json")]).expect("scans");

    assert!(findings
        .iter()
        .any(|finding| finding.kind == Kind::RiskyWildcard
            && finding.severity == Severity::Critical
            && finding.file == "admin.json"));

    assert!(findings.iter().all(|finding| finding.file != "reader.json"));
}

#[test]
fn sorts_the_most_severe_finding_first() {
    let findings = iam_audit::scan(&[fixtures("terraform"), fixtures("json")]).expect("scans");

    let severities: Vec<_> = findings.iter().map(|finding| finding.severity).collect();
    let mut sorted = severities.clone();
    sorted.sort_by(|a, b| b.cmp(a));

    assert_eq!(severities, sorted);
}

#[test]
fn the_same_tree_scans_the_same_way_twice() {
    let first = iam_audit::scan(&[fixtures("terraform")]).expect("scans");
    let second = iam_audit::scan(&[fixtures("terraform")]).expect("scans");

    assert_eq!(first, second);
}

#[test]
fn exits_one_when_a_finding_reaches_the_fail_on_threshold() {
    let output = Command::new(binary())
        .arg("scan")
        .arg(fixtures("json"))
        .args(["--fail-on", "high", "--no-color"])
        .output()
        .expect("runs");

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stdout).contains("critical"));
}

#[test]
fn exits_zero_when_nothing_reaches_the_threshold() {
    let output = Command::new(binary())
        .arg("scan")
        .arg(fixtures("json/reader.json"))
        .args(["--fail-on", "low", "--no-color"])
        .output()
        .expect("runs");

    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("No findings"));
}

#[test]
fn exits_zero_without_fail_on_even_with_findings() {
    // Reporting is not failing: the gate is opt-in.
    let output = Command::new(binary())
        .arg("scan")
        .arg(fixtures("json"))
        .arg("--no-color")
        .output()
        .expect("runs");

    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn exits_two_when_the_path_does_not_exist() {
    let output = Command::new(binary())
        .arg("scan")
        .arg("./no-such-directory")
        .output()
        .expect("runs");

    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("no such file or directory"));
}

#[test]
fn exits_two_on_an_unknown_severity() {
    let output = Command::new(binary())
        .arg("scan")
        .arg(fixtures("json"))
        .args(["--fail-on", "urgent"])
        .output()
        .expect("runs");

    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown severity"));
}

#[test]
fn writes_valid_sarif_to_a_file() {
    let directory = tempfile::tempdir().expect("temp dir");
    let out = directory.path().join("iam.sarif");

    let status = Command::new(binary())
        .arg("scan")
        .arg(fixtures("terraform"))
        .args(["--format", "sarif"])
        .arg("--out")
        .arg(&out)
        .status()
        .expect("runs");

    assert!(status.success());

    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("reads")).expect("valid JSON");

    assert_eq!(document["version"], "2.1.0");
    assert!(!document["runs"][0]["results"]
        .as_array()
        .expect("results")
        .is_empty());
}

#[test]
fn min_severity_hides_the_quieter_findings() {
    let output = Command::new(binary())
        .arg("scan")
        .arg(fixtures("terraform"))
        .args(["--format", "json", "--min-severity", "critical"])
        .output()
        .expect("runs");

    let document: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid JSON");

    let severities: Vec<_> = document["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| finding["severity"].as_str().expect("a severity"))
        .collect();

    assert!(!severities.is_empty());
    assert!(severities.iter().all(|severity| *severity == "critical"));
}

#[test]
fn lists_the_files_it_would_read() {
    let output = Command::new(binary())
        .arg("files")
        .arg(fixtures("terraform"))
        .output()
        .expect("runs");

    let listed = String::from_utf8_lossy(&output.stdout);

    assert!(listed.contains("iam.tf"));
    assert!(listed.contains("trust.tf"));
}

#[test]
fn lists_its_rules() {
    let output = Command::new(binary()).arg("rules").output().expect("runs");

    let listed = String::from_utf8_lossy(&output.stdout);

    for kind in iam_audit::rules::catalogue() {
        assert!(listed.contains(kind.id()), "{} is missing", kind.id());
    }
}

#[test]
fn prints_no_escape_sequences_when_the_output_is_redirected() {
    // Command::output() is a pipe, not a terminal, so this is the CI case.
    let output = Command::new(binary())
        .arg("scan")
        .arg(fixtures("json"))
        .output()
        .expect("runs");

    assert!(!String::from_utf8_lossy(&output.stdout).contains('\u{1b}'));
}
