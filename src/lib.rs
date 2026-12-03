//! `iam-audit-rs` reads AWS IAM policies from disk and reports the paths that
//! end in more privilege than the policy appears to grant.
//!
//! The entry point is [`scan`], which takes a set of paths and returns the
//! findings. Everything it needs comes off the filesystem: there is no AWS
//! client here, nothing is signed, and nothing is sent anywhere. A CI runner
//! therefore needs no credentials to run it, which is the point.

pub mod finding;
pub mod load;
pub mod policy;
pub mod report;
pub mod rules;
pub mod terraform;

pub use finding::{Finding, Kind, Severity};
pub use load::{Source, SourceKind};

use std::io;
use std::path::Path;

/// Scans every policy document found under `paths`.
///
/// Findings come back sorted: most severe first, then by file and policy name,
/// so two runs over the same tree print the same report and a diff of two
/// reports is about the policies rather than about directory order.
pub fn scan<P: AsRef<Path>>(paths: &[P]) -> io::Result<Vec<Finding>> {
    let sources = load::collect(paths)?;
    let mut findings = Vec::new();

    for source in &sources {
        findings.extend(rules::run(source));
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.policy.cmp(&b.policy))
            .then_with(|| a.kind.id().cmp(b.kind.id()))
            .then_with(|| a.detail.cmp(&b.detail))
    });

    Ok(findings)
}
