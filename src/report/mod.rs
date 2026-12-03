//! How findings are rendered.

pub mod sarif;
pub mod text;

use std::fmt;
use std::str::FromStr;

/// Output formats the CLI accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    #[default]
    Text,
    Sarif,
    Json,
}

impl FromStr for Format {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "sarif" => Ok(Self::Sarif),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "unknown format `{other}`, expected text, sarif or json"
            )),
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Text => "text",
            Self::Sarif => "sarif",
            Self::Json => "json",
        })
    }
}

/// Plain JSON, for a consumer that is neither a person nor GitHub.
pub fn json(findings: &[crate::Finding]) -> String {
    let payload: Vec<_> = findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "rule": finding.kind.id(),
                "title": finding.kind.title(),
                "severity": finding.severity.as_str(),
                "file": finding.file,
                "line": finding.line,
                "policy": finding.policy,
                "detail": finding.detail,
                "actions": finding.actions,
                "remediation": finding.remediation,
            })
        })
        .collect();

    serde_json::to_string_pretty(&serde_json::json!({ "findings": payload }))
        .unwrap_or_else(|_| "{\"findings\":[]}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_formats_the_readme_documents() {
        assert_eq!("text".parse::<Format>(), Ok(Format::Text));
        assert_eq!("SARIF".parse::<Format>(), Ok(Format::Sarif));
        assert_eq!("json".parse::<Format>(), Ok(Format::Json));
        assert!("xml".parse::<Format>().is_err());
    }

    #[test]
    fn an_unknown_format_names_the_ones_that_work() {
        let error = "xml".parse::<Format>().expect_err("an error");

        assert!(error.contains("text"));
        assert!(error.contains("sarif"));
        assert!(error.contains("json"));
    }
}
