//! SARIF 2.1.0 output, for GitHub Code Scanning.
//!
//! Written by hand against the specification rather than through a SARIF
//! crate: the subset GitHub reads is small, and the alternative is a
//! dependency tree for what amounts to one JSON object.
//!
//! Two details matter for the findings to land in the Security tab and stay
//! put across runs:
//!
//! - every result carries a `ruleId` that matches a rule in `tool.driver.rules`;
//! - `partialFingerprints` is set, so GitHub tracks an alert across commits
//!   instead of closing and reopening it when a line moves.

use serde_json::{json, Value};

use crate::finding::{Finding, Kind};
use crate::rules;

const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

pub fn render(findings: &[Finding]) -> String {
    let document = json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": driver() },
            "results": findings.iter().map(result).collect::<Vec<_>>(),
        }],
    });

    serde_json::to_string_pretty(&document).unwrap_or_else(|_| "{}".to_string())
}

fn driver() -> Value {
    json!({
        "name": "iam-audit-rs",
        "version": env!("CARGO_PKG_VERSION"),
        "informationUri": env!("CARGO_PKG_REPOSITORY"),
        "rules": rules::catalogue().into_iter().map(rule).collect::<Vec<_>>(),
    })
}

fn rule(kind: Kind) -> Value {
    json!({
        "id": kind.id(),
        "name": kind.title().replace(' ', ""),
        "shortDescription": { "text": kind.title() },
        "fullDescription": { "text": kind.description() },
        "defaultConfiguration": { "level": "error" },
        "properties": { "tags": ["security", "aws", "iam"] },
    })
}

fn result(finding: &Finding) -> Value {
    json!({
        "ruleId": finding.kind.id(),
        "level": finding.severity.sarif_level(),
        "message": { "text": format!("{}. {}", finding.detail.trim_end_matches('.'), finding.remediation) },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": { "uri": finding.file },
                "region": { "startLine": finding.line.unwrap_or(1) },
            },
        }],
        // Keyed on what the finding is about rather than where it sits, so an
        // alert survives the policy moving down the file.
        "partialFingerprints": {
            "iamAuditFinding/v1": fingerprint(finding),
        },
        "properties": {
            "severity": finding.severity.as_str(),
            "policy": finding.policy,
            "actions": finding.actions,
        },
    })
}

/// A stable identity for one finding: rule, file, policy and actions. The line
/// is deliberately left out.
fn fingerprint(finding: &Finding) -> String {
    let material = format!(
        "{}|{}|{}|{}",
        finding.kind.id(),
        finding.file,
        finding.policy,
        finding.actions.join(","),
    );

    // FNV-1a: short, dependency-free, and enough to tell findings apart. This
    // is an identity, not a security property.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;

    for byte in material.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }

    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Severity;

    fn finding() -> Finding {
        Finding {
            kind: Kind::EscalationPath,
            severity: Severity::Critical,
            file: "infra/iam.tf".into(),
            policy: "aws_iam_policy.admin.policy".into(),
            line: Some(12),
            detail: "a detail.".into(),
            actions: vec!["iam:PassRole".into(), "ec2:RunInstances".into()],
            remediation: "a remediation.".into(),
        }
    }

    fn parsed(findings: &[Finding]) -> Value {
        serde_json::from_str(&render(findings)).expect("valid JSON")
    }

    #[test]
    fn declares_the_sarif_version_and_schema() {
        let document = parsed(&[]);

        assert_eq!(document["version"], "2.1.0");
        assert_eq!(document["$schema"], SCHEMA);
    }

    #[test]
    fn every_result_rule_id_exists_in_the_driver() {
        let document = parsed(&[finding()]);

        let declared: Vec<String> = document["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .expect("rules")
            .iter()
            .map(|rule| rule["id"].as_str().expect("an id").to_string())
            .collect();

        for result in document["runs"][0]["results"].as_array().expect("results") {
            let id = result["ruleId"].as_str().expect("a ruleId").to_string();

            assert!(declared.contains(&id), "{id} is not declared");
        }
    }

    #[test]
    fn carries_the_location_and_the_line() {
        let document = parsed(&[finding()]);
        let location = &document["runs"][0]["results"][0]["locations"][0]["physicalLocation"];

        assert_eq!(location["artifactLocation"]["uri"], "infra/iam.tf");
        assert_eq!(location["region"]["startLine"], 12);
    }

    #[test]
    fn defaults_a_missing_line_to_the_first() {
        let mut without = finding();
        without.line = None;

        let document = parsed(&[without]);

        assert_eq!(
            document["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
                ["startLine"],
            1
        );
    }

    #[test]
    fn a_fingerprint_survives_the_policy_moving_down_the_file() {
        let first = finding();
        let mut moved = finding();
        moved.line = Some(300);

        assert_eq!(fingerprint(&first), fingerprint(&moved));
    }

    #[test]
    fn a_different_finding_gets_a_different_fingerprint() {
        let first = finding();
        let mut other = finding();
        other.actions = vec!["iam:PutRolePolicy".into()];

        assert_ne!(fingerprint(&first), fingerprint(&other));
    }

    #[test]
    fn maps_severity_onto_the_three_sarif_levels() {
        assert_eq!(Severity::Critical.sarif_level(), "error");
        assert_eq!(Severity::High.sarif_level(), "error");
        assert_eq!(Severity::Medium.sarif_level(), "warning");
        assert_eq!(Severity::Note.sarif_level(), "note");
    }

    #[test]
    fn keeps_our_own_severity_in_properties_since_sarif_has_no_scale() {
        let document = parsed(&[finding()]);

        assert_eq!(
            document["runs"][0]["results"][0]["properties"]["severity"],
            "critical"
        );
    }
}
