//! Finds policy documents on disk.
//!
//! A scan target is a directory, a Terraform file or a policy JSON file. A
//! directory is walked for both, skipping the places that hold machine-written
//! copies of what is already being scanned — `.terraform/`, `.git/`,
//! `node_modules/` — because a module cached there would otherwise be reported
//! once per caller.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::policy::PolicyDocument;
use crate::terraform;

/// Where a document came from, which decides how it is parsed and how a finding
/// names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Json,
    Terraform,
}

/// One policy document, ready for the rules.
#[derive(Debug, Clone)]
pub struct Source {
    pub kind: SourceKind,
    /// Path as given on the command line, so the report is not full of
    /// absolute paths from the runner's checkout directory.
    pub file: String,
    pub policy: String,
    pub line: Option<usize>,
    pub document: PolicyDocument,
}

/// Directories whose contents are copies of something else.
const SKIPPED: &[&str] = &[".terraform", ".git", "node_modules", "target", "vendor"];

/// Collects every policy document under the given paths.
pub fn collect<P: AsRef<Path>>(paths: &[P]) -> io::Result<Vec<Source>> {
    let mut sources = Vec::new();

    for path in paths {
        let path = path.as_ref();

        if path.is_dir() {
            walk(path, path, &mut sources)?;
        } else {
            read_file(path, path, &mut sources)?;
        }
    }

    sources.sort_by(|a, b| a.file.cmp(&b.file).then_with(|| a.policy.cmp(&b.policy)));

    Ok(sources)
}

fn walk(root: &Path, directory: &Path, sources: &mut Vec<Source>) -> io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(directory)?.collect::<Result<_, _>>()?;

    // Sorted so a scan of the same tree reports in the same order twice.
    entries.sort_by_key(std::fs::DirEntry::file_name);

    for entry in entries {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();

        if path.is_dir() {
            if SKIPPED.contains(&name.as_ref()) {
                continue;
            }

            walk(root, &path, sources)?;
            continue;
        }

        read_file(root, &path, sources)?;
    }

    Ok(())
}

fn read_file(root: &Path, path: &Path, sources: &mut Vec<Source>) -> io::Result<()> {
    let Some(kind) = kind_of(path) else {
        return Ok(());
    };

    let contents = match fs::read_to_string(path) {
        Ok(contents) => contents,
        // A binary file with a .json extension, or one we may not read: skip
        // it rather than abandon the scan.
        Err(error) if matches!(error.kind(), io::ErrorKind::InvalidData) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Ok(()),
        Err(error) => return Err(error),
    };

    let display = relative(root, path);

    match kind {
        SourceKind::Terraform => {
            for extracted in terraform::extract(&contents) {
                let line = line_of(&contents, &extracted.name);

                sources.push(Source {
                    kind,
                    file: display.clone(),
                    policy: extracted.name,
                    line,
                    document: extracted.document,
                });
            }
        }
        SourceKind::Json => {
            // A JSON file that is not a policy document is common in an infra
            // repository (a lockfile, a tfvars file), so one that parses into
            // no statements is passed over in silence.
            if let Ok(document) = PolicyDocument::parse(&contents) {
                if !document.statement.is_empty() {
                    sources.push(Source {
                        kind,
                        file: display.clone(),
                        policy: stem(path),
                        line: Some(1),
                        document,
                    });
                }
            }
        }
    }

    Ok(())
}

fn kind_of(path: &Path) -> Option<SourceKind> {
    match path.extension()?.to_string_lossy().as_ref() {
        "tf" => Some(SourceKind::Terraform),
        "json" => Some(SourceKind::Json),
        _ => None,
    }
}

/// The line a Terraform policy's resource block starts on.
///
/// Derived from the resource name rather than from the parser, because
/// `hcl-rs` deserialises into a value tree with no spans. It is a convenience
/// for the report: a finding without it is still correct, which is why the
/// field is optional.
fn line_of(contents: &str, policy: &str) -> Option<usize> {
    let mut parts = policy.split('.');
    let first = parts.next()?;
    let second = parts.next()?;

    let (kind, name) = if first == "data" {
        (second, parts.next()?)
    } else {
        (first, second)
    };

    let needle = format!("\"{kind}\" \"{name}\"");

    contents
        .lines()
        .position(|line| line.contains(&needle))
        .map(|index| index + 1)
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .map(|relative| {
            if relative.as_os_str().is_empty() {
                path.to_string_lossy().to_string()
            } else {
                // A single file target strips to nothing useful, so the
                // original path is kept in that case.
                relative.to_string_lossy().to_string()
            }
        })
        .unwrap_or_else(|_| path.to_string_lossy().to_string())
}

fn stem(path: &Path) -> String {
    path.file_stem()
        .map(|stem| stem.to_string_lossy().to_string())
        .unwrap_or_else(|| "policy".to_string())
}

/// The paths a scan would read, for `--list`.
pub fn candidates<P: AsRef<Path>>(paths: &[P]) -> io::Result<Vec<PathBuf>> {
    fn visit(directory: &Path, found: &mut Vec<PathBuf>) -> io::Result<()> {
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            let name = path.file_name().map(|n| n.to_string_lossy().to_string());

            if path.is_dir() {
                if name.is_some_and(|name| SKIPPED.contains(&name.as_str())) {
                    continue;
                }

                visit(&path, found)?;
            } else if kind_of(&path).is_some() {
                found.push(path);
            }
        }

        Ok(())
    }

    let mut found = Vec::new();

    for path in paths {
        let path = path.as_ref();

        if path.is_dir() {
            visit(path, &mut found)?;
        } else if kind_of(path).is_some() {
            found.push(path.to_path_buf());
        }
    }

    found.sort();

    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{create_dir_all, write};

    fn tree() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("temp dir");
        let root = directory.path();

        create_dir_all(root.join("modules")).expect("modules");
        create_dir_all(root.join(".terraform/modules/admin")).expect("cache");

        write(
            root.join("iam.tf"),
            r#"
resource "aws_iam_policy" "admin" {
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "*" }]
  })
}
"#,
        )
        .expect("iam.tf");

        write(
            root.join("modules/policy.json"),
            r#"{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}"#,
        )
        .expect("policy.json");

        // Machine-written copy of the same module.
        write(
            root.join(".terraform/modules/admin/iam.tf"),
            r#"resource "aws_iam_policy" "admin" { policy = jsonencode({ Statement = [] }) }"#,
        )
        .expect("cached");

        // A JSON file that is not a policy.
        write(root.join("terraform.tfstate.json"), r#"{"version":4}"#).expect("state");

        directory
    }

    #[test]
    fn collects_terraform_and_json_from_a_directory() {
        let directory = tree();

        let sources = collect(&[directory.path()]).expect("collects");

        let names: Vec<_> = sources.iter().map(|s| s.policy.as_str()).collect();

        assert_eq!(names, vec!["aws_iam_policy.admin.policy", "policy"]);
    }

    #[test]
    fn skips_the_terraform_cache_directory() {
        let directory = tree();

        let sources = collect(&[directory.path()]).expect("collects");

        assert!(
            sources
                .iter()
                .all(|source| !source.file.contains(".terraform")),
            "a cached module was scanned: {:?}",
            sources.iter().map(|s| &s.file).collect::<Vec<_>>()
        );
    }

    #[test]
    fn passes_over_json_that_is_not_a_policy() {
        let directory = tree();

        let sources = collect(&[directory.path()]).expect("collects");

        assert!(sources
            .iter()
            .all(|source| !source.file.contains("tfstate")));
    }

    #[test]
    fn reports_paths_relative_to_the_scan_root() {
        let directory = tree();

        let sources = collect(&[directory.path()]).expect("collects");

        assert!(sources.iter().any(|source| source.file == "iam.tf"));
        assert!(sources
            .iter()
            .any(|source| source.file == "modules/policy.json"));
    }

    #[test]
    fn finds_the_line_a_terraform_policy_starts_on() {
        let directory = tree();

        let sources = collect(&[directory.path()]).expect("collects");
        let terraform = sources
            .iter()
            .find(|source| source.kind == SourceKind::Terraform)
            .expect("a terraform source");

        assert_eq!(terraform.line, Some(2));
    }

    #[test]
    fn accepts_a_single_file_as_a_target() {
        let directory = tree();
        let file = directory.path().join("modules/policy.json");

        let sources = collect(&[&file]).expect("collects");

        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].policy, "policy");
    }

    #[test]
    fn lists_the_files_a_scan_would_read() {
        let directory = tree();

        let candidates = candidates(&[directory.path()]).expect("lists");
        let names: Vec<_> = candidates
            .iter()
            .filter_map(|path| path.file_name())
            .map(|name| name.to_string_lossy().to_string())
            .collect();

        assert_eq!(
            names,
            vec!["iam.tf", "policy.json", "terraform.tfstate.json"]
        );
    }
}
