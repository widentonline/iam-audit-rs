//! Pulls IAM policy documents out of Terraform.
//!
//! Terraform writes a policy in one of three ways, and all three appear in the
//! same repository:
//!
//! 1. `jsonencode({ ... })` inside `aws_iam_policy.policy` — the common one.
//! 2. A heredoc or quoted string holding raw JSON.
//! 3. `data "aws_iam_policy_document"` blocks, which are HCL rather than JSON.
//!
//! The first two are turned back into JSON and handed to the normal parser.
//! The third is translated here, because a policy expressed as HCL has the same
//! meaning and leaving it unread would make the tool quietly blind to whichever
//! convention a repository happens to use.

use hcl::{Block, Body, Expression, Structure};

use crate::policy::PolicyDocument;

/// A policy document found in a Terraform file, with enough context to point a
/// finding at it.
#[derive(Debug, Clone)]
pub struct Extracted {
    /// `aws_iam_policy.admin`, or `data.aws_iam_policy_document.admin`.
    pub name: String,
    pub document: PolicyDocument,
}

/// Resource types whose named attribute holds a policy document.
const POLICY_ATTRIBUTES: &[(&str, &str)] = &[
    ("aws_iam_policy", "policy"),
    ("aws_iam_role_policy", "policy"),
    ("aws_iam_user_policy", "policy"),
    ("aws_iam_group_policy", "policy"),
    ("aws_s3_bucket_policy", "policy"),
    ("aws_kms_key", "policy"),
    ("aws_sqs_queue_policy", "policy"),
    ("aws_sns_topic_policy", "policy"),
    ("aws_secretsmanager_secret_policy", "policy"),
    ("aws_iam_role", "assume_role_policy"),
];

/// Extracts every policy document in one Terraform file.
///
/// A file that does not parse yields nothing rather than an error: a tree under
/// review often contains a module written for a newer Terraform than the one
/// this was built against, and refusing to scan the other twenty files because
/// of it would be the wrong trade.
pub fn extract(source: &str) -> Vec<Extracted> {
    let Ok(body) = hcl::from_str::<Body>(source) else {
        return Vec::new();
    };

    let mut found = Vec::new();

    for block in body.blocks() {
        match block.identifier() {
            "resource" => found.extend(from_resource(block)),
            "data" => found.extend(from_data(block)),
            _ => {}
        }
    }

    found
}

/// `resource "aws_iam_policy" "admin" { policy = jsonencode({ ... }) }`
fn from_resource(block: &Block) -> Vec<Extracted> {
    let labels = labels(block);
    let (Some(kind), Some(name)) = (labels.first(), labels.get(1)) else {
        return Vec::new();
    };

    POLICY_ATTRIBUTES
        .iter()
        .filter(|(resource, _)| resource == kind)
        .filter_map(|(_, attribute)| {
            let expression = attribute_value(block.body(), attribute)?;
            let document = document_from(expression)?;

            Some(Extracted {
                name: format!("{kind}.{name}.{attribute}"),
                document,
            })
        })
        .collect()
}

/// `data "aws_iam_policy_document" "admin" { statement { ... } }`
fn from_data(block: &Block) -> Vec<Extracted> {
    let labels = labels(block);
    let (Some(kind), Some(name)) = (labels.first(), labels.get(1)) else {
        return Vec::new();
    };

    if kind != "aws_iam_policy_document" {
        return Vec::new();
    }

    let statements: Vec<_> = block
        .body()
        .blocks()
        .filter(|inner| inner.identifier() == "statement")
        .filter_map(|inner| statement_json(inner.body()))
        .collect();

    if statements.is_empty() {
        return Vec::new();
    }

    let json = serde_json::json!({ "Version": "2012-10-17", "Statement": statements });

    serde_json::from_value(json)
        .ok()
        .map(|document| Extracted {
            name: format!("data.{kind}.{name}"),
            document,
        })
        .into_iter()
        .collect()
}

/// Translates one HCL `statement` block into the JSON shape of a statement.
fn statement_json(body: &Body) -> Option<serde_json::Value> {
    let mut statement = serde_json::Map::new();

    // Terraform defaults an omitted effect to Allow, which is the opposite of
    // the JSON grammar's requirement that it be stated.
    let effect = attribute_value(body, "effect")
        .and_then(string_of)
        .unwrap_or_else(|| "Allow".to_string());

    statement.insert("Effect".into(), effect.into());

    if let Some(sid) = attribute_value(body, "sid").and_then(string_of) {
        statement.insert("Sid".into(), sid.into());
    }

    for (hcl_name, json_name) in [
        ("actions", "Action"),
        ("not_actions", "NotAction"),
        ("resources", "Resource"),
        ("not_resources", "NotResource"),
    ] {
        if let Some(values) = attribute_value(body, hcl_name).and_then(strings_of) {
            statement.insert(json_name.into(), values.into());
        }
    }

    let principals = principals_json(body, "principals");
    if let Some(principals) = principals {
        statement.insert("Principal".into(), principals);
    }

    if let Some(principals) = principals_json(body, "not_principals") {
        statement.insert("NotPrincipal".into(), principals);
    }

    let conditions = conditions_json(body);
    if !conditions.is_empty() {
        statement.insert("Condition".into(), serde_json::Value::Object(conditions));
    }

    (!statement.is_empty()).then_some(serde_json::Value::Object(statement))
}

/// `principals { type = "AWS" identifiers = ["*"] }`, possibly several.
fn principals_json(body: &Body, identifier: &str) -> Option<serde_json::Value> {
    let mut map = serde_json::Map::new();

    for block in body.blocks().filter(|b| b.identifier() == identifier) {
        let Some(kind) = attribute_value(block.body(), "type").and_then(string_of) else {
            continue;
        };
        let Some(identifiers) = attribute_value(block.body(), "identifiers").and_then(strings_of)
        else {
            continue;
        };

        if let Some(existing) = map
            .entry(kind)
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
        {
            existing.extend(identifiers);
        }
    }

    (!map.is_empty()).then_some(serde_json::Value::Object(map))
}

/// `condition { test = "StringEquals" variable = "sts:ExternalId" values = [...] }`
fn conditions_json(body: &Body) -> serde_json::Map<String, serde_json::Value> {
    let mut operators = serde_json::Map::new();

    for block in body.blocks().filter(|b| b.identifier() == "condition") {
        let test = attribute_value(block.body(), "test").and_then(string_of);
        let variable = attribute_value(block.body(), "variable").and_then(string_of);
        let values = attribute_value(block.body(), "values").and_then(strings_of);

        let (Some(test), Some(variable), Some(values)) = (test, variable, values) else {
            continue;
        };

        let entry = operators
            .entry(test)
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));

        if let Some(map) = entry.as_object_mut() {
            map.insert(variable, values.into());
        }
    }

    operators
}

/// Reads a policy out of `jsonencode(...)` or a raw JSON string.
fn document_from(expression: &Expression) -> Option<PolicyDocument> {
    if let Some(text) = string_of(expression) {
        return PolicyDocument::parse(&text).ok();
    }

    let json = jsonencode_argument(expression)?;

    serde_json::from_value(json).ok()
}

/// The argument of a `jsonencode(...)` call, converted to JSON.
///
/// An expression that interpolates a variable has no value until Terraform
/// runs, so those entries are dropped rather than guessed at. A policy whose
/// actions are a literal list — which is the overwhelming majority — converts
/// cleanly.
fn jsonencode_argument(expression: &Expression) -> Option<serde_json::Value> {
    let Expression::FuncCall(call) = expression else {
        return None;
    };

    if call.name.to_string() != "jsonencode" {
        return None;
    }

    to_json(call.args.first()?)
}

fn to_json(expression: &Expression) -> Option<serde_json::Value> {
    match expression {
        Expression::Null => Some(serde_json::Value::Null),
        Expression::Bool(value) => Some((*value).into()),
        // A number in a policy is a condition value, not arithmetic, so the
        // textual form is what matters and round-tripping through it avoids
        // deciding whether 1 is an integer or a float.
        Expression::Number(value) => serde_json::from_str(&value.to_string()).ok(),
        Expression::String(value) => Some(value.clone().into()),
        Expression::Array(values) => Some(serde_json::Value::Array(
            values.iter().filter_map(to_json).collect(),
        )),
        Expression::Object(entries) => {
            let mut map = serde_json::Map::new();

            for (key, value) in entries {
                let key = match key {
                    hcl::ObjectKey::Identifier(name) => name.to_string(),
                    hcl::ObjectKey::Expression(inner) => string_of(inner)?,
                    _ => continue,
                };

                if let Some(value) = to_json(value) {
                    map.insert(key, value);
                }
            }

            Some(serde_json::Value::Object(map))
        }
        // A traversal, template or operation needs Terraform's own evaluator.
        _ => None,
    }
}

fn attribute_value<'a>(body: &'a Body, name: &str) -> Option<&'a Expression> {
    body.iter().find_map(|structure| match structure {
        Structure::Attribute(attribute) if attribute.key.as_str() == name => Some(&attribute.expr),
        _ => None,
    })
}

fn string_of(expression: &Expression) -> Option<String> {
    match expression {
        Expression::String(value) => Some(value.clone()),
        _ => None,
    }
}

fn strings_of(expression: &Expression) -> Option<Vec<serde_json::Value>> {
    match expression {
        Expression::String(value) => Some(vec![value.clone().into()]),
        Expression::Array(values) => {
            let collected: Vec<_> = values
                .iter()
                .filter_map(string_of)
                .map(serde_json::Value::from)
                .collect();

            (!collected.is_empty()).then_some(collected)
        }
        _ => None,
    }
}

fn labels(block: &Block) -> Vec<String> {
    block
        .labels()
        .iter()
        .map(|label| label.as_str().to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_jsonencode_policy() {
        let found = extract(
            r#"
            resource "aws_iam_policy" "admin" {
              name = "admin"
              policy = jsonencode({
                Version = "2012-10-17"
                Statement = [{
                  Effect   = "Allow"
                  Action   = ["iam:PassRole", "lambda:CreateFunction"]
                  Resource = "*"
                }]
              })
            }
            "#,
        );

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "aws_iam_policy.admin.policy");
        assert!(found[0].document.allows("iam:PassRole"));
        assert!(found[0].document.allows("lambda:CreateFunction"));
    }

    #[test]
    fn reads_a_heredoc_policy() {
        let found = extract(
            r#"
            resource "aws_iam_role_policy" "inline" {
              policy = "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:*\",\"Resource\":\"*\"}]}"
            }
            "#,
        );

        assert_eq!(found.len(), 1);
        assert!(found[0].document.allows("s3:GetObject"));
    }

    #[test]
    fn reads_an_assume_role_policy_from_a_role() {
        let found = extract(
            r#"
            resource "aws_iam_role" "runner" {
              assume_role_policy = jsonencode({
                Statement = [{
                  Effect    = "Allow"
                  Action    = "sts:AssumeRole"
                  Principal = { AWS = "*" }
                }]
              })
            }
            "#,
        );

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "aws_iam_role.runner.assume_role_policy");
        assert!(found[0].document.statement[0]
            .principal
            .as_ref()
            .expect("principal")
            .is_wildcard());
    }

    #[test]
    fn translates_a_policy_document_data_block() {
        let found = extract(
            r#"
            data "aws_iam_policy_document" "trust" {
              statement {
                actions = ["sts:AssumeRole"]

                principals {
                  type        = "AWS"
                  identifiers = ["arn:aws:iam::111122223333:root"]
                }

                condition {
                  test     = "StringEquals"
                  variable = "sts:ExternalId"
                  values   = ["shared-secret"]
                }
              }
            }
            "#,
        );

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "data.aws_iam_policy_document.trust");

        let statement = &found[0].document.statement[0];

        // Terraform leaves `effect` out when it means Allow.
        assert!(statement.allows_action("sts:AssumeRole"));
        assert!(statement.has_condition());
        assert_eq!(statement.condition_keys(), vec!["sts:externalid"]);
    }

    #[test]
    fn keeps_an_explicit_deny_in_a_data_block() {
        let found = extract(
            r#"
            data "aws_iam_policy_document" "deny" {
              statement {
                effect    = "Deny"
                actions   = ["iam:*"]
                resources = ["*"]
              }
            }
            "#,
        );

        assert!(!found[0].document.allows("iam:PassRole"));
    }

    #[test]
    fn skips_a_policy_it_cannot_evaluate_without_terraform() {
        // The actions come from a variable, so there is nothing to judge.
        let found = extract(
            r#"
            resource "aws_iam_policy" "dynamic" {
              policy = jsonencode({
                Statement = [{
                  Effect = "Allow"
                  Action = var.actions
                }]
              })
            }
            "#,
        );

        assert_eq!(found.len(), 1);
        // The statement survives, with no action to match against.
        assert!(!found[0].document.allows("iam:PassRole"));
    }

    #[test]
    fn a_file_that_does_not_parse_yields_nothing() {
        assert!(extract("resource \"aws_iam_policy\" {").is_empty());
    }

    #[test]
    fn ignores_resources_that_hold_no_policy() {
        assert!(extract(r#"resource "aws_s3_bucket" "logs" { bucket = "logs" }"#).is_empty());
    }
}
