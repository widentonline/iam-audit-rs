//! Wildcards wide enough to matter on their own.
//!
//! `"Action": "*"` with `"Resource": "*"` is an administrator however it is
//! written, and a service wildcard on IAM, KMS or STS is close behind. A
//! wildcard on a narrow service with a named resource is ordinary and is not
//! reported: a scanner that flags every `s3:*` on one bucket trains its reader
//! to ignore it.

use crate::finding::{Finding, Kind, Severity};
use crate::load::Source;
use crate::policy::Statement;

/// Services where a full-service wildcard is a finding by itself.
const SENSITIVE_SERVICES: &[(&str, Severity, &str)] = &[
    (
        "iam",
        Severity::Critical,
        "every IAM action, which includes writing policies and creating credentials",
    ),
    (
        "sts",
        Severity::High,
        "every STS action, which includes assuming any role",
    ),
    (
        "kms",
        Severity::High,
        "every KMS action, which includes decrypting with and deleting any key",
    ),
    (
        "organizations",
        Severity::High,
        "every Organizations action, which reaches other accounts",
    ),
    (
        "secretsmanager",
        Severity::High,
        "every Secrets Manager action, which includes reading every secret",
    ),
    (
        "ssm",
        Severity::Medium,
        "every SSM action, which includes running commands on instances",
    ),
    (
        "cloudtrail",
        Severity::High,
        "every CloudTrail action, which includes stopping the audit trail",
    ),
    (
        "guardduty",
        Severity::Medium,
        "every GuardDuty action, which includes disabling detection",
    ),
    (
        "config",
        Severity::Medium,
        "every Config action, which includes deleting the compliance record",
    ),
    (
        "ec2",
        Severity::Medium,
        "every EC2 action, which includes changing security groups and routing",
    ),
    (
        "s3",
        Severity::Medium,
        "every S3 action, which includes deleting buckets and their policies",
    ),
    (
        "lambda",
        Severity::Medium,
        "every Lambda action, which includes replacing function code",
    ),
];

pub fn check(source: &Source) -> Vec<Finding> {
    let mut findings = Vec::new();

    for statement in &source.document.statement {
        if !statement.effect.allows() {
            continue;
        }

        findings.extend(full_admin(source, statement));
        findings.extend(sensitive_service(source, statement));
        findings.extend(not_action_allow(source, statement));
    }

    findings
}

/// `"Action": "*"` on `"Resource": "*"`.
fn full_admin(source: &Source, statement: &Statement) -> Option<Finding> {
    let starred = statement.actions().contains(&"*");

    if !starred || !statement.resource_is_wildcard() {
        return None;
    }

    Some(finding(
        source,
        statement,
        Severity::Critical,
        "\"Action\": \"*\" on \"Resource\": \"*\" is an administrator, whatever \
         the policy is named"
            .to_string(),
        vec!["*".to_string()],
        "Replace the wildcard with the actions this principal actually calls. \
         Start from CloudTrail: the actions it has used in the last 90 days are \
         the honest list."
            .to_string(),
    ))
}

/// `"Action": "iam:*"` and friends.
fn sensitive_service(source: &Source, statement: &Statement) -> Vec<Finding> {
    statement
        .actions()
        .iter()
        .filter_map(|action| {
            let (service, verb) = action.split_once(':')?;

            if verb != "*" {
                return None;
            }

            let (_, severity, description) = SENSITIVE_SERVICES
                .iter()
                .find(|(name, _, _)| *name == service.to_lowercase())?;

            // On a named resource this is how a service role is meant to look.
            if !statement.resource_is_wildcard() {
                return None;
            }

            Some(finding(
                source,
                statement,
                *severity,
                format!("\"{action}\" on an unrestricted resource grants {description}"),
                vec![(*action).to_string()],
                format!(
                    "List the {service} actions this principal calls instead of \
                     the service wildcard, and scope the resource to the ARNs it \
                     touches."
                ),
            ))
        })
        .collect()
}

/// `{"Effect": "Allow", "NotAction": [...]}` — an allow of everything except a
/// list, which is an administrator with a blind spot rather than a restriction.
fn not_action_allow(source: &Source, statement: &Statement) -> Option<Finding> {
    let excluded = statement.not_action.as_ref()?;

    Some(finding(
        source,
        statement,
        Severity::High,
        format!(
            "\"Effect\": \"Allow\" with \"NotAction\" allows every action except \
             {}, so any service added to AWS tomorrow is allowed too",
            excluded.values().join(", ")
        ),
        excluded.values().iter().map(|a| (*a).to_string()).collect(),
        "Invert it: list what is allowed with Action, or move the exclusion \
         into a separate statement with \"Effect\": \"Deny\"."
            .to_string(),
    ))
}

fn finding(
    source: &Source,
    statement: &Statement,
    severity: Severity,
    detail: String,
    actions: Vec<String>,
    remediation: String,
) -> Finding {
    let policy = match &statement.sid {
        Some(sid) if !sid.is_empty() => format!("{} ({sid})", source.policy),
        _ => source.policy.clone(),
    };

    Finding {
        kind: Kind::RiskyWildcard,
        severity,
        file: source.file.clone(),
        policy,
        line: source.line,
        detail,
        actions,
        remediation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::load::SourceKind;
    use crate::policy::PolicyDocument;

    fn source(json: &str) -> Source {
        Source {
            kind: SourceKind::Json,
            file: "policy.json".into(),
            policy: "policy".into(),
            line: Some(1),
            document: PolicyDocument::parse(json).expect("parses"),
        }
    }

    #[test]
    fn reports_star_on_star_as_critical() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#,
        ));

        assert!(findings
            .iter()
            .any(|finding| finding.severity == Severity::Critical
                && finding.detail.contains("is an administrator")));
    }

    #[test]
    fn reports_a_sensitive_service_wildcard() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}"#,
        ));

        let finding = findings.first().expect("a finding");

        assert_eq!(finding.severity, Severity::Critical);
        assert!(finding.detail.contains("every IAM action"));
    }

    #[test]
    fn leaves_a_service_wildcard_on_a_named_resource_alone() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::uploads/*"}]}"#,
        ));

        assert!(findings.is_empty(), "{findings:#?}");
    }

    #[test]
    fn leaves_a_narrow_service_alone_even_unrestricted() {
        // Not every wildcard is worth a reviewer's attention.
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"polly:*","Resource":"*"}]}"#,
        ));

        assert!(findings.is_empty(), "{findings:#?}");
    }

    #[test]
    fn reports_an_allow_written_with_not_action() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}"#,
        ));

        let finding = findings
            .iter()
            .find(|finding| finding.detail.contains("NotAction"))
            .expect("the NotAction finding");

        assert_eq!(finding.severity, Severity::High);
        assert!(finding.detail.contains("iam:*"));
    }

    #[test]
    fn ignores_a_deny_statement() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#,
        ));

        assert!(findings.is_empty());
    }

    #[test]
    fn names_the_sid_so_one_file_with_many_statements_is_unambiguous() {
        let findings = check(&source(
            r#"{"Statement":[{"Sid":"AdminEverything","Effect":"Allow","Action":"*","Resource":"*"}]}"#,
        ));

        assert_eq!(findings[0].policy, "policy (AdminEverything)");
    }

    #[test]
    fn treats_a_service_scoped_arn_wildcard_as_unrestricted() {
        // "arn:aws:s3:::*" is every bucket, which is not a restriction.
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::*"}]}"#,
        ));

        assert!(!findings.is_empty());
    }
}
