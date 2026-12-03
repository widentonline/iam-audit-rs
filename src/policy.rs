//! The IAM policy document model, and the wildcard matching the rules rely on.
//!
//! The shapes here follow the AWS policy grammar rather than a convenient
//! subset: every field that AWS allows to be either a string or a list of
//! strings is parsed as both, because a policy written by hand is as likely to
//! use one as the other and a scanner that only reads one silently passes the
//! other.

use serde::Deserialize;

/// A value AWS accepts as either a single string or an array of strings.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    pub fn values(&self) -> Vec<&str> {
        match self {
            Self::One(value) => vec![value.as_str()],
            Self::Many(values) => values.iter().map(String::as_str).collect(),
        }
    }
}

/// `"Effect": "Allow" | "Deny"`. An unknown effect is treated as `Deny`, which
/// is the safe reading: a statement we cannot classify must not be reported as
/// granting anything.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default)]
pub enum Effect {
    Allow,
    Deny,
    #[default]
    #[serde(other)]
    Unknown,
}

impl Effect {
    pub fn allows(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// `"Principal"`, which is `"*"`, a map of principal types, or absent.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Principal {
    /// `"Principal": "*"`
    Any(String),
    /// `"Principal": { "AWS": [...], "Service": "..." }`
    Map(std::collections::BTreeMap<String, OneOrMany>),
}

impl Principal {
    /// Whether this principal is the whole world: `"*"`, or an `AWS` entry of
    /// `"*"`. Both mean "any AWS account", which is only safe behind a
    /// condition.
    pub fn is_wildcard(&self) -> bool {
        match self {
            Self::Any(value) => value == "*",
            Self::Map(map) => map.values().any(|value| value.values().contains(&"*")),
        }
    }

    /// Service principals named here, e.g. `ec2.amazonaws.com`.
    pub fn services(&self) -> Vec<&str> {
        match self {
            Self::Any(_) => Vec::new(),
            Self::Map(map) => map
                .get("Service")
                .map(OneOrMany::values)
                .unwrap_or_default(),
        }
    }
}

/// One statement of a policy document.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
pub struct Statement {
    pub sid: Option<String>,
    #[serde(default = "default_effect")]
    pub effect: Effect,
    pub action: Option<OneOrMany>,
    pub not_action: Option<OneOrMany>,
    pub resource: Option<OneOrMany>,
    pub not_resource: Option<OneOrMany>,
    pub principal: Option<Principal>,
    pub not_principal: Option<Principal>,
    #[serde(default)]
    pub condition: Option<serde_json::Value>,
}

fn default_effect() -> Effect {
    Effect::Unknown
}

impl Statement {
    /// Whether this statement allows `action` on at least one resource.
    ///
    /// `NotAction` inverts the test: `{"NotAction": "iam:*", "Effect": "Allow"}`
    /// allows everything except IAM, so any action outside IAM matches.
    pub fn allows_action(&self, action: &str) -> bool {
        if !self.effect.allows() {
            return false;
        }

        match (&self.action, &self.not_action) {
            (Some(actions), _) => actions
                .values()
                .iter()
                .any(|pattern| action_matches(pattern, action)),
            (None, Some(excluded)) => !excluded
                .values()
                .iter()
                .any(|pattern| action_matches(pattern, action)),
            (None, None) => false,
        }
    }

    /// Whether the statement's resource is unrestricted. `NotResource` is
    /// treated as unrestricted too: it names what is excluded, so everything
    /// else is in scope.
    pub fn resource_is_wildcard(&self) -> bool {
        match (&self.resource, &self.not_resource) {
            (Some(resources), _) => resources
                .values()
                .iter()
                .any(|value| *value == "*" || value.ends_with(":*") || *value == "arn:aws:*"),
            (None, Some(_)) => true,
            (None, None) => false,
        }
    }

    /// Resources as written, for the finding text.
    pub fn resources(&self) -> Vec<&str> {
        self.resource
            .as_ref()
            .map(OneOrMany::values)
            .unwrap_or_default()
    }

    pub fn actions(&self) -> Vec<&str> {
        self.action
            .as_ref()
            .map(OneOrMany::values)
            .unwrap_or_default()
    }

    pub fn has_condition(&self) -> bool {
        match &self.condition {
            Some(serde_json::Value::Object(map)) => !map.is_empty(),
            Some(serde_json::Value::Null) | None => false,
            Some(_) => true,
        }
    }

    /// Condition keys used anywhere in the block, lowercased, so a lookup does
    /// not depend on how the author capitalised `aws:SourceArn`.
    pub fn condition_keys(&self) -> Vec<String> {
        let Some(serde_json::Value::Object(operators)) = &self.condition else {
            return Vec::new();
        };

        operators
            .values()
            .filter_map(|value| value.as_object())
            .flat_map(|keys| keys.keys())
            .map(|key| key.to_lowercase())
            .collect()
    }
}

/// A whole policy document.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
pub struct PolicyDocument {
    pub version: Option<String>,
    pub id: Option<String>,
    #[serde(default, deserialize_with = "statements")]
    pub statement: Vec<Statement>,
}

/// `"Statement"` is one object or a list of them.
fn statements<'de, D>(deserializer: D) -> Result<Vec<Statement>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Shape {
        One(Box<Statement>),
        Many(Vec<Statement>),
    }

    Ok(match Shape::deserialize(deserializer)? {
        Shape::One(statement) => vec![*statement],
        Shape::Many(statements) => statements,
    })
}

impl PolicyDocument {
    pub fn parse(source: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(source)
    }

    /// Whether any statement in the document allows `action`.
    pub fn allows(&self, action: &str) -> bool {
        self.statement
            .iter()
            .any(|statement| statement.allows_action(action))
    }

    /// The first statement that allows `action`, for pointing a finding at it.
    pub fn statement_allowing(&self, action: &str) -> Option<&Statement> {
        self.statement
            .iter()
            .find(|statement| statement.allows_action(action))
    }
}

/// Matches one IAM action pattern against a concrete action.
///
/// IAM wildcards are not globs: `*` matches any run of characters including
/// the `:` separator, and `?` matches exactly one. Matching is
/// case-insensitive, because IAM treats `s3:GetObject` and `S3:getobject` as
/// the same action.
pub fn action_matches(pattern: &str, action: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let action = action.to_lowercase();

    glob(pattern.as_bytes(), action.as_bytes())
}

/// Wildcard match with backtracking, iterative so a long pattern cannot blow
/// the stack and so the cost stays linear in practice rather than exponential
/// on patterns like `s3:*get*object`.
fn glob(pattern: &[u8], value: &[u8]) -> bool {
    let (mut p, mut v) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);

    while v < value.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some(p);
                mark = v;
                p += 1;
            }
            Some(b'?') => {
                p += 1;
                v += 1;
            }
            Some(byte) if *byte == value[v] => {
                p += 1;
                v += 1;
            }
            _ => match star {
                // Give the last `*` one more character and try again.
                Some(index) => {
                    p = index + 1;
                    mark += 1;
                    v = mark;
                }
                None => return false,
            },
        }
    }

    pattern[p..].iter().all(|byte| *byte == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_an_exact_action() {
        assert!(action_matches("s3:GetObject", "s3:GetObject"));
        assert!(!action_matches("s3:GetObject", "s3:PutObject"));
    }

    #[test]
    fn ignores_case_the_way_iam_does() {
        assert!(action_matches("S3:GETOBJECT", "s3:getobject"));
        assert!(action_matches("iam:passrole", "iam:PassRole"));
    }

    #[test]
    fn a_star_crosses_the_service_separator() {
        // "*" alone is every action in every service, separator included.
        assert!(action_matches("*", "iam:PassRole"));
        assert!(action_matches("s3:*", "s3:GetObject"));
        assert!(!action_matches("s3:*", "iam:PassRole"));
    }

    #[test]
    fn a_star_matches_inside_an_action_name() {
        assert!(action_matches("iam:Pass*", "iam:PassRole"));
        assert!(action_matches("iam:*Role", "iam:PassRole"));
        assert!(action_matches("iam:*Policy*", "iam:CreatePolicyVersion"));
        assert!(!action_matches("iam:Put*", "iam:PassRole"));
    }

    #[test]
    fn a_question_mark_matches_exactly_one_character() {
        assert!(action_matches("s3:GetObjec?", "s3:GetObject"));
        assert!(!action_matches("s3:GetObje?", "s3:GetObject"));
    }

    #[test]
    fn backtracks_without_blowing_up() {
        let pattern = format!("{}x", "*a".repeat(24));
        let value = "a".repeat(200);

        // The point is that it returns at all; the answer is false because the
        // value has no trailing `x`.
        assert!(!action_matches(&pattern, &value));
    }

    #[test]
    fn reads_a_single_statement_object() {
        let document = PolicyDocument::parse(
            r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}}"#,
        )
        .expect("parses");

        assert_eq!(document.statement.len(), 1);
        assert!(document.allows("s3:GetObject"));
    }

    #[test]
    fn a_deny_statement_allows_nothing() {
        let document = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#,
        )
        .expect("parses");

        assert!(!document.allows("iam:PassRole"));
    }

    #[test]
    fn an_unknown_effect_is_read_as_deny() {
        let document = PolicyDocument::parse(r#"{"Statement":[{"Effect":"Permit","Action":"*"}]}"#)
            .expect("parses");

        assert!(!document.allows("iam:PassRole"));
    }

    #[test]
    fn not_action_allows_everything_it_does_not_name() {
        let document = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}"#,
        )
        .expect("parses");

        assert!(document.allows("s3:GetObject"));
        assert!(!document.allows("iam:PassRole"));
    }

    #[test]
    fn not_resource_counts_as_unrestricted() {
        let document = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Allow","Action":"*","NotResource":"arn:aws:s3:::secrets/*"}]}"#,
        )
        .expect("parses");

        assert!(document.statement[0].resource_is_wildcard());
    }

    #[test]
    fn reads_a_wildcard_principal_in_either_shape() {
        let any: Principal = serde_json::from_str(r#""*""#).expect("parses");
        let map: Principal = serde_json::from_str(r#"{"AWS":"*"}"#).expect("parses");
        let named: Principal =
            serde_json::from_str(r#"{"AWS":"arn:aws:iam::111122223333:root"}"#).expect("parses");

        assert!(any.is_wildcard());
        assert!(map.is_wildcard());
        assert!(!named.is_wildcard());
    }

    #[test]
    fn collects_condition_keys_case_insensitively() {
        let statement: Statement = serde_json::from_str(
            r#"{"Effect":"Allow","Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"abc"}}}"#,
        )
        .expect("parses");

        assert!(statement.has_condition());
        assert_eq!(statement.condition_keys(), vec!["sts:externalid"]);
    }

    #[test]
    fn an_empty_condition_block_is_no_condition() {
        let statement: Statement =
            serde_json::from_str(r#"{"Effect":"Allow","Action":"*","Condition":{}}"#)
                .expect("parses");

        assert!(!statement.has_condition());
    }
}
