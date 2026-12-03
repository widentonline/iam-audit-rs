//! Privilege escalation paths.
//!
//! A path is a set of actions that, held together, let a principal grant
//! itself more than the policy appears to give it. Each one below is a
//! published technique rather than a guess, and each is reported as the path
//! it is — the actions that combine — because a finding that says only
//! "iam:PassRole" tells a reviewer nothing about why it matters.
//!
//! The reference set is the AWS IAM privilege escalation work published by
//! Rhino Security Labs; the wording and the grouping here are our own.

use crate::finding::{Finding, Kind, Severity};
use crate::load::Source;
use crate::policy::PolicyDocument;

/// One escalation technique.
struct Path {
    /// Every action must be allowed for the path to exist.
    requires: &'static [&'static str],
    severity: Severity,
    detail: &'static str,
    remediation: &'static str,
}

const PATHS: &[Path] = &[
    Path {
        requires: &["iam:CreatePolicyVersion"],
        severity: Severity::Critical,
        detail: "iam:CreatePolicyVersion can set a new default version of any \
                 managed policy, which rewrites the permissions of everything \
                 attached to it",
        remediation: "Scope the resource to the specific policy ARNs that may \
                      be versioned, and require iam:PolicyARN conditions.",
    },
    Path {
        requires: &["iam:SetDefaultPolicyVersion"],
        severity: Severity::Critical,
        detail: "iam:SetDefaultPolicyVersion can activate an older version of \
                 a managed policy, including one that granted more than the \
                 current default",
        remediation: "Remove the action, or scope it to policies that have no \
                      privileged historic versions.",
    },
    Path {
        requires: &[
            "iam:PassRole",
            "lambda:CreateFunction",
            "lambda:InvokeFunction",
        ],
        severity: Severity::Critical,
        detail: "a function can be created with a more privileged execution \
                 role and then invoked, which runs code as that role",
        remediation: "Restrict iam:PassRole to the exact role ARNs the caller \
                      may pass, with an iam:PassedToService condition.",
    },
    Path {
        requires: &[
            "iam:PassRole",
            "lambda:CreateFunction",
            "lambda:CreateEventSourceMapping",
        ],
        severity: Severity::Critical,
        detail: "a function created with a privileged role can be triggered \
                 through an event source instead of a direct invoke",
        remediation: "Restrict iam:PassRole to the exact role ARNs, and deny \
                      lambda:CreateEventSourceMapping where it is not needed.",
    },
    Path {
        requires: &["iam:PassRole", "lambda:UpdateFunctionCode"],
        severity: Severity::Critical,
        detail: "the code of an existing function can be replaced, which runs \
                 arbitrary code as that function's execution role",
        remediation: "Scope lambda:UpdateFunctionCode to the functions the \
                      caller owns.",
    },
    Path {
        requires: &["iam:PassRole", "ec2:RunInstances"],
        severity: Severity::Critical,
        detail: "an instance can be launched with a privileged instance \
                 profile, and its credentials read from the metadata service",
        remediation: "Restrict iam:PassRole to the instance profiles this \
                      caller may use, with iam:PassedToService ec2.amazonaws.com.",
    },
    Path {
        requires: &["iam:PassRole", "cloudformation:CreateStack"],
        severity: Severity::Critical,
        detail: "a stack can be created with a privileged service role, and \
                 the template decides what that role does",
        remediation: "Restrict iam:PassRole to the deployment roles intended \
                      for CloudFormation.",
    },
    Path {
        requires: &["iam:PassRole", "glue:CreateDevEndpoint"],
        severity: Severity::Critical,
        detail: "a development endpoint can be created with a privileged role \
                 and reached over SSH",
        remediation: "Restrict iam:PassRole, or deny glue:CreateDevEndpoint \
                      outright where Glue is not in use.",
    },
    Path {
        requires: &[
            "iam:PassRole",
            "datapipeline:CreatePipeline",
            "datapipeline:PutPipelineDefinition",
        ],
        severity: Severity::Critical,
        detail: "a pipeline can be defined to run commands under a privileged \
                 role",
        remediation: "Restrict iam:PassRole to the pipeline roles in use.",
    },
    Path {
        requires: &[
            "iam:PassRole",
            "sagemaker:CreateNotebookInstance",
            "sagemaker:CreatePresignedNotebookInstanceUrl",
        ],
        severity: Severity::Critical,
        detail: "a notebook can be created with a privileged role and opened \
                 through a presigned URL",
        remediation: "Restrict iam:PassRole to the SageMaker execution roles.",
    },
    Path {
        requires: &["iam:AttachUserPolicy"],
        severity: Severity::Critical,
        detail: "any managed policy can be attached to a user, AdministratorAccess included",
        remediation: "Scope the resource to the users in scope and add an \
                      iam:PolicyARN condition listing what may be attached.",
    },
    Path {
        requires: &["iam:AttachRolePolicy"],
        severity: Severity::Critical,
        detail: "any managed policy can be attached to a role, AdministratorAccess included",
        remediation: "Scope the resource to the roles in scope and add an \
                      iam:PolicyARN condition.",
    },
    Path {
        requires: &["iam:AttachGroupPolicy"],
        severity: Severity::Critical,
        detail: "any managed policy can be attached to a group the caller belongs to",
        remediation: "Scope the resource to the groups in scope and add an \
                      iam:PolicyARN condition.",
    },
    Path {
        requires: &["iam:PutUserPolicy"],
        severity: Severity::Critical,
        detail: "an inline policy can be written onto a user, with any contents",
        remediation: "Remove the action; inline policies cannot be constrained \
                      by an iam:PolicyARN condition.",
    },
    Path {
        requires: &["iam:PutRolePolicy"],
        severity: Severity::Critical,
        detail: "an inline policy can be written onto a role, with any contents",
        remediation: "Remove the action; inline policies cannot be constrained \
                      by an iam:PolicyARN condition.",
    },
    Path {
        requires: &["iam:PutGroupPolicy"],
        severity: Severity::Critical,
        detail: "an inline policy can be written onto a group, with any contents",
        remediation: "Remove the action; inline policies cannot be constrained \
                      by an iam:PolicyARN condition.",
    },
    Path {
        requires: &["iam:CreateAccessKey"],
        severity: Severity::High,
        detail: "an access key can be minted for another user, giving long-term \
                 credentials for that user's permissions",
        remediation: "Scope the resource to the caller's own user ARN, or to \
                      the service accounts this role manages.",
    },
    Path {
        requires: &["iam:CreateLoginProfile"],
        severity: Severity::High,
        detail: "a console password can be set for a user that has none",
        remediation: "Scope the resource to the users this role administers.",
    },
    Path {
        requires: &["iam:UpdateLoginProfile"],
        severity: Severity::High,
        detail: "the console password of another user can be reset",
        remediation: "Scope the resource to the users this role administers.",
    },
    Path {
        requires: &["iam:AddUserToGroup"],
        severity: Severity::High,
        detail: "the caller can join a group that holds more permissions",
        remediation: "Scope the resource to the groups this role administers.",
    },
    Path {
        requires: &["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"],
        severity: Severity::Critical,
        detail: "the trust policy of a privileged role can be rewritten to \
                 trust the caller, who can then assume it",
        remediation: "Scope iam:UpdateAssumeRolePolicy to roles this caller \
                      owns, and sts:AssumeRole to the roles it may assume.",
    },
    Path {
        requires: &["iam:CreateRole", "iam:AttachRolePolicy", "sts:AssumeRole"],
        severity: Severity::Critical,
        detail: "a role can be created, given a privileged policy, and assumed",
        remediation: "Require a permissions boundary on created roles with an \
                      iam:PermissionsBoundary condition.",
    },
    Path {
        requires: &["ssm:SendCommand"],
        severity: Severity::High,
        detail: "commands can be run on any managed instance, under whatever \
                 instance profile that instance holds",
        remediation: "Scope the resource to the instances in scope, by ARN or \
                      by an ssm:resourceTag condition.",
    },
    Path {
        requires: &["ssm:StartSession"],
        severity: Severity::High,
        detail: "a shell can be opened on any managed instance, under that \
                 instance's profile",
        remediation: "Scope the resource to the instances in scope.",
    },
    Path {
        requires: &["sts:AssumeRole"],
        severity: Severity::High,
        detail: "any role in the account can be assumed, so the policy grants \
                 whatever the most privileged role grants",
        remediation: "List the role ARNs this principal may assume instead of \
                      using a wildcard resource.",
    },
    Path {
        requires: &["secretsmanager:GetSecretValue"],
        severity: Severity::Medium,
        detail: "every secret in the account can be read, including the \
                 credentials other systems authenticate with",
        remediation: "Scope the resource to the secret ARNs this service needs.",
    },
    Path {
        requires: &["iam:PassRole", "ecs:RunTask"],
        severity: Severity::Critical,
        detail: "a task can be run with a privileged task role, and the task \
                 definition decides what it does",
        remediation: "Restrict iam:PassRole to the task roles in use, with an \
                      iam:PassedToService condition.",
    },
];

/// How many techniques this version knows, for the collapsed report line.
pub fn path_count() -> usize {
    PATHS.len()
}

/// Reports every escalation path the document allows.
///
/// A path only counts when the statement granting it is unrestricted. The same
/// actions scoped to one role ARN are how a deployment role is meant to look,
/// and reporting those would bury the real findings.
pub fn check(source: &Source) -> Vec<Finding> {
    PATHS
        .iter()
        .filter_map(|path| matched(source, path))
        .collect()
}

fn matched(source: &Source, path: &Path) -> Option<Finding> {
    let document: &PolicyDocument = &source.document;

    // Every action in the path must be allowed somewhere in the document, and
    // the statements granting them must not be scoped to named resources.
    let mut unrestricted = false;

    for action in path.requires {
        let statement = document.statement_allowing(action)?;

        if statement.resource_is_wildcard() {
            unrestricted = true;
        }
    }

    if !unrestricted {
        return None;
    }

    Some(Finding {
        kind: Kind::EscalationPath,
        severity: path.severity,
        file: source.file.clone(),
        policy: source.policy.clone(),
        line: source.line,
        detail: format!("{}: {}", path.requires.join(" + "), path.detail),
        actions: path.requires.iter().map(|a| (*a).to_string()).collect(),
        remediation: path.remediation.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::load::SourceKind;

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
    fn reports_pass_role_with_lambda_create_and_invoke() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":["iam:PassRole","lambda:CreateFunction","lambda:InvokeFunction"],"Resource":"*"}]}"#,
        ));

        let path = findings
            .iter()
            .find(|finding| {
                finding
                    .actions
                    .contains(&"lambda:InvokeFunction".to_string())
            })
            .expect("the lambda path");

        assert_eq!(path.severity, Severity::Critical);
        assert!(path.detail.contains("iam:PassRole + lambda:CreateFunction"));
    }

    #[test]
    fn does_not_report_a_path_that_is_missing_an_action() {
        // PassRole alone escalates nothing: something has to consume the role.
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":"*"}]}"#,
        ));

        assert!(findings.is_empty(), "{findings:#?}");
    }

    #[test]
    fn does_not_report_a_path_scoped_to_named_resources() {
        let findings = check(&source(
            r#"{"Statement":[
                {"Effect":"Allow","Action":"iam:PassRole","Resource":"arn:aws:iam::111122223333:role/task"},
                {"Effect":"Allow","Action":["ecs:RunTask"],"Resource":"arn:aws:ecs:eu-west-1:111122223333:task-definition/app"}
            ]}"#,
        ));

        assert!(findings.is_empty(), "{findings:#?}");
    }

    #[test]
    fn reports_a_path_spread_across_two_statements() {
        // The actions rarely sit in one statement in a real policy.
        let findings = check(&source(
            r#"{"Statement":[
                {"Effect":"Allow","Action":"iam:PassRole","Resource":"*"},
                {"Effect":"Allow","Action":"ec2:RunInstances","Resource":"*"}
            ]}"#,
        ));

        assert!(findings
            .iter()
            .any(|finding| finding.actions.contains(&"ec2:RunInstances".to_string())));
    }

    #[test]
    fn a_wildcard_action_matches_every_path() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#,
        ));

        assert_eq!(findings.len(), PATHS.len());
    }

    #[test]
    fn an_iam_wildcard_matches_only_the_iam_paths() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}"#,
        ));

        // Every finding must be reachable with IAM actions alone.
        assert!(findings.iter().all(|finding| finding
            .actions
            .iter()
            .all(|action| action.starts_with("iam:"))));
        assert!(!findings.is_empty());
    }

    #[test]
    fn a_deny_of_everything_reports_nothing() {
        let findings = check(&source(
            r#"{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#,
        ));

        assert!(findings.is_empty());
    }

    #[test]
    fn every_path_carries_a_remediation() {
        assert!(PATHS
            .iter()
            .all(|path| !path.remediation.is_empty() && !path.detail.is_empty()));
    }

    #[test]
    fn every_path_names_at_least_one_action() {
        assert!(PATHS.iter().all(|path| !path.requires.is_empty()));
    }
}
