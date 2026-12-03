//! The checks, and the order a report lists them in.

pub mod escalation;
pub mod trust;
pub mod wildcard;

use crate::finding::Finding;
use crate::load::Source;

/// Runs every rule against one policy document.
///
/// A policy that allows `*` on `*` matches every escalation path there is, and
/// listing all of them buries the one thing a reviewer needs to know. So the
/// paths are collapsed into the wildcard finding: the report says it is an
/// administrator, and how many paths that implies, in one line.
pub fn run(source: &Source) -> Vec<Finding> {
    let mut findings = Vec::new();
    let paths = escalation::check(source);
    let wildcards = wildcard::check(source);

    let administrator = wildcards
        .iter()
        .any(|finding| finding.detail.contains("is an administrator"));

    if administrator {
        findings.extend(wildcards.into_iter().map(|mut finding| {
            if finding.detail.contains("is an administrator") && !paths.is_empty() {
                finding.detail.push_str(&format!(
                    ", and matches {} of the {} escalation paths this version \
                     knows — they are not listed separately because the \
                     wildcard is the finding",
                    paths.len(),
                    escalation::path_count(),
                ));
            }

            finding
        }));
    } else {
        findings.extend(paths);
        findings.extend(wildcards);
    }

    findings.extend(trust::check(source));

    findings
}

/// Every rule the scanner knows, for the SARIF tool descriptor and `--rules`.
pub fn catalogue() -> Vec<crate::finding::Kind> {
    use crate::finding::Kind;

    vec![
        Kind::EscalationPath,
        Kind::RiskyWildcard,
        Kind::ConfusedDeputy,
        Kind::UnboundedTrust,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::load::SourceKind;
    use crate::policy::PolicyDocument;

    #[test]
    fn an_administrator_policy_is_one_finding_not_twenty_seven() {
        let source = Source {
            kind: SourceKind::Json,
            file: "admin.json".into(),
            policy: "admin".into(),
            line: Some(1),
            document: PolicyDocument::parse(
                r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#,
            )
            .expect("parses"),
        };

        let findings = run(&source);

        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert!(findings[0].detail.contains("is an administrator"));
        assert!(findings[0].detail.contains("escalation paths"));
    }

    #[test]
    fn a_narrower_policy_still_lists_its_paths() {
        let source = Source {
            kind: SourceKind::Json,
            file: "deployer.json".into(),
            policy: "deployer".into(),
            line: Some(1),
            document: PolicyDocument::parse(
                r#"{"Statement":[{"Effect":"Allow","Action":["iam:PassRole","ec2:RunInstances"],"Resource":"*"}]}"#,
            )
            .expect("parses"),
        };

        let findings = run(&source);

        assert!(findings
            .iter()
            .any(|finding| finding.kind == crate::finding::Kind::EscalationPath));
    }

    #[test]
    fn a_least_privilege_policy_reports_nothing() {
        let source = Source {
            kind: SourceKind::Json,
            file: "reader.json".into(),
            policy: "reader".into(),
            line: Some(1),
            document: PolicyDocument::parse(
                r#"{"Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::uploads/*"}]}"#,
            )
            .expect("parses"),
        };

        assert!(run(&source).is_empty());
    }
}
