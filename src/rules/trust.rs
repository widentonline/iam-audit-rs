//! Trust and resource policies: who is allowed in.
//!
//! Two problems live here. A trust policy whose principal is `*` with no
//! condition is open to every AWS account. A trust policy for a third-party
//! service is open to every *customer* of that service unless it pins an
//! external id or a source — the confused deputy, which looks narrow because
//! it names a vendor and is not narrow at all.

use crate::finding::{Finding, Kind, Severity};
use crate::load::Source;
use crate::policy::Statement;

/// Condition keys that bind a trust to one caller.
const BINDING_KEYS: &[&str] = &[
    "sts:externalid",
    "aws:sourcearn",
    "aws:sourceaccount",
    "aws:sourceowner",
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:principalarn",
    "aws:principalaccount",
    "aws:sourceidentity",
    "aws:resourceorgid",
];

/// Service principals that act on behalf of many customers, so a trust that
/// does not pin the source is reachable by any of them.
const DEPUTY_SERVICES: &[&str] = &[
    "cloudtrail.amazonaws.com",
    "s3.amazonaws.com",
    "sns.amazonaws.com",
    "sqs.amazonaws.com",
    "events.amazonaws.com",
    "lambda.amazonaws.com",
    "config.amazonaws.com",
    "logs.amazonaws.com",
    "apigateway.amazonaws.com",
    "cloudwatch.amazonaws.com",
    "backup.amazonaws.com",
    "delivery.logs.amazonaws.com",
];

pub fn check(source: &Source) -> Vec<Finding> {
    let mut findings = Vec::new();

    for statement in &source.document.statement {
        if !statement.effect.allows() {
            continue;
        }

        let Some(principal) = &statement.principal else {
            continue;
        };

        if principal.is_wildcard() {
            findings.push(unbounded(source, statement));
            continue;
        }

        findings.extend(confused_deputy(source, statement, principal.services()));
    }

    findings
}

/// `"Principal": "*"` with nothing narrowing it.
fn unbounded(source: &Source, statement: &Statement) -> Finding {
    let bound = has_binding_key(statement);

    let severity = if bound {
        // A condition that pins the caller is how a cross-account trust is
        // meant to be written, so this is a note rather than a problem.
        Severity::Note
    } else if statement.allows_action("sts:AssumeRole") {
        Severity::Critical
    } else {
        Severity::High
    };

    let detail = if bound {
        format!(
            "\"Principal\": \"*\" is narrowed by {}, which is the documented way \
             to write this, but the wildcard principal means a mistake in that \
             condition opens the policy to every account",
            binding_keys(statement).join(", ")
        )
    } else {
        format!(
            "\"Principal\": \"*\" with no binding condition allows {} from every \
             AWS account",
            action_list(statement)
        )
    };

    Finding {
        kind: Kind::UnboundedTrust,
        severity,
        file: source.file.clone(),
        policy: named(source, statement),
        line: source.line,
        detail,
        actions: statement
            .actions()
            .iter()
            .map(|a| (*a).to_string())
            .collect(),
        remediation: if bound {
            "Name the account or organisation in the principal as well, so the \
             condition is a second control rather than the only one."
                .to_string()
        } else {
            "Name the accounts, roles or organisation that may use this policy, \
             or add an aws:PrincipalOrgID condition."
                .to_string()
        },
    }
}

/// A service principal with no source pinned.
fn confused_deputy(source: &Source, statement: &Statement, services: Vec<&str>) -> Vec<Finding> {
    if has_binding_key(statement) {
        return Vec::new();
    }

    services
        .iter()
        .filter(|service| DEPUTY_SERVICES.contains(&service.to_lowercase().as_str()))
        .map(|service| Finding {
            kind: Kind::ConfusedDeputy,
            severity: Severity::High,
            file: source.file.clone(),
            policy: named(source, statement),
            line: source.line,
            detail: format!(
                "\"{service}\" is trusted with no aws:SourceArn or \
                 aws:SourceAccount condition, so any customer of that service \
                 can make it call in on their behalf"
            ),
            actions: statement
                .actions()
                .iter()
                .map(|a| (*a).to_string())
                .collect(),
            remediation: format!(
                "Add a condition pinning the caller: aws:SourceArn for the \
                 specific resource, or aws:SourceAccount for this account, on \
                 the statement trusting {service}."
            ),
        })
        .collect()
}

fn has_binding_key(statement: &Statement) -> bool {
    statement
        .condition_keys()
        .iter()
        .any(|key| BINDING_KEYS.contains(&key.as_str()))
}

fn binding_keys(statement: &Statement) -> Vec<String> {
    statement
        .condition_keys()
        .into_iter()
        .filter(|key| BINDING_KEYS.contains(&key.as_str()))
        .collect()
}

fn action_list(statement: &Statement) -> String {
    let actions = statement.actions();

    if actions.is_empty() {
        "every action".to_string()
    } else {
        actions.join(", ")
    }
}

fn named(source: &Source, statement: &Statement) -> String {
    match &statement.sid {
        Some(sid) if !sid.is_empty() => format!("{} ({sid})", source.policy),
        _ => source.policy.clone(),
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
            file: "trust.json".into(),
            policy: "trust".into(),
            line: Some(1),
            document: PolicyDocument::parse(json).expect("parses"),
        }
    }

    #[test]
    fn reports_a_wildcard_principal_on_assume_role_as_critical() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"*"}}]}"#,
        ));

        let finding = findings.first().expect("a finding");

        assert_eq!(finding.kind, Kind::UnboundedTrust);
        assert_eq!(finding.severity, Severity::Critical);
    }

    #[test]
    fn reports_a_wildcard_principal_on_other_actions_as_high() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Principal":"*","Resource":"arn:aws:s3:::public/*"}]}"#,
        ));

        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].detail.contains("s3:GetObject"));
    }

    #[test]
    fn downgrades_a_wildcard_principal_that_is_pinned_by_a_condition() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-abc123"}}}]}"#,
        ));

        assert_eq!(findings[0].severity, Severity::Note);
        assert!(findings[0].detail.contains("aws:principalorgid"));
    }

    #[test]
    fn reports_a_service_principal_with_no_source_condition() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"cloudtrail.amazonaws.com"}}]}"#,
        ));

        let finding = findings.first().expect("a finding");

        assert_eq!(finding.kind, Kind::ConfusedDeputy);
        assert!(finding.detail.contains("aws:SourceArn"));
    }

    #[test]
    fn accepts_a_service_principal_pinned_by_source_arn() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"cloudtrail.amazonaws.com"},"Condition":{"ArnLike":{"aws:SourceArn":"arn:aws:cloudtrail:eu-west-1:111122223333:trail/main"}}}]}"#,
        ));

        assert!(findings.is_empty(), "{findings:#?}");
    }

    #[test]
    fn accepts_a_service_principal_pinned_by_source_account() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"s3.amazonaws.com"},"Condition":{"StringEquals":{"aws:SourceAccount":"111122223333"}}}]}"#,
        ));

        assert!(findings.is_empty());
    }

    #[test]
    fn leaves_a_service_that_acts_for_one_account_alone() {
        // ec2.amazonaws.com assuming an instance profile is not a deputy: it
        // acts inside this account only.
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"ec2.amazonaws.com"}}]}"#,
        ));

        assert!(findings.is_empty(), "{findings:#?}");
    }

    #[test]
    fn leaves_a_named_account_principal_alone() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::111122223333:root"}}]}"#,
        ));

        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_a_statement_with_no_principal() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#,
        ));

        assert!(findings.is_empty());
    }
}
