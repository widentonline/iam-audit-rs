//! `iam-audit-rs` — the command line entry point.
//!
//! Exit codes, which are what makes this usable as a CI gate:
//!
//! | code | meaning |
//! | ---- | ------- |
//! | 0    | scanned, nothing at or above `--fail-on` |
//! | 1    | at least one finding at or above `--fail-on` |
//! | 2    | could not scan (no such path, unreadable file, bad arguments) |

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use iam_audit::finding::Severity;
use iam_audit::report::{self, Format};
use iam_audit::{load, rules};

#[derive(Parser)]
#[command(
    name = "iam-audit-rs",
    version,
    about = "Finds risky wildcards and privilege escalation paths in AWS IAM policies.",
    long_about = None,
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan Terraform and policy JSON for findings.
    Scan {
        /// Directories or files to scan. Defaults to the current directory.
        #[arg(default_value = ".")]
        paths: Vec<PathBuf>,

        /// text, sarif or json.
        #[arg(long, short, default_value_t = Format::Text)]
        format: Format,

        /// Write the report here instead of to stdout.
        #[arg(long, short)]
        out: Option<PathBuf>,

        /// Exit 1 when a finding at or above this severity is reported.
        #[arg(long, value_name = "SEVERITY")]
        fail_on: Option<String>,

        /// Hide findings below this severity.
        #[arg(long, value_name = "SEVERITY")]
        min_severity: Option<String>,

        /// Never colour the output, even on a terminal.
        #[arg(long)]
        no_color: bool,
    },

    /// List the files a scan would read, and stop.
    Files {
        #[arg(default_value = ".")]
        paths: Vec<PathBuf>,
    },

    /// List the rules this version knows.
    Rules,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("iam-audit-rs: {error}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    match Cli::parse().command {
        Command::Scan {
            paths,
            format,
            out,
            fail_on,
            min_severity,
            no_color,
        } => scan(paths, format, out, fail_on, min_severity, no_color),
        Command::Files { paths } => files(&paths),
        Command::Rules => {
            rules_table();
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn scan(
    paths: Vec<PathBuf>,
    format: Format,
    out: Option<PathBuf>,
    fail_on: Option<String>,
    min_severity: Option<String>,
    no_color: bool,
) -> Result<ExitCode, String> {
    for path in &paths {
        if !path.exists() {
            return Err(format!("{}: no such file or directory", path.display()));
        }
    }

    let threshold = severity(fail_on.as_deref())?;
    let floor = severity(min_severity.as_deref())?;

    let sources = load::collect(&paths).map_err(|error| error.to_string())?;
    let scanned = sources.len();

    let mut findings = iam_audit::scan(&paths).map_err(|error| error.to_string())?;

    if let Some(floor) = floor {
        findings.retain(|finding| finding.severity >= floor);
    }

    let tripped = threshold
        .map(|threshold| findings.iter().any(|finding| finding.severity >= threshold))
        .unwrap_or(false);

    let colour = !no_color && out.is_none() && io::stdout().is_terminal();

    let rendered = match format {
        Format::Text => report::text::render(&findings, scanned, colour),
        Format::Sarif => report::sarif::render(&findings),
        Format::Json => report::json(&findings),
    };

    match out {
        Some(path) => {
            std::fs::write(&path, rendered)
                .map_err(|error| format!("{}: {error}", path.display()))?;

            // The report went to a file, so the terminal still gets the line
            // that says what happened.
            println!("{}", report::text::summary(&findings, scanned));
            println!("Report written to {}", path.display());
        }
        None => {
            let mut stdout = io::stdout().lock();

            stdout
                .write_all(rendered.as_bytes())
                .map_err(|error| error.to_string())?;
        }
    }

    Ok(if tripped {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn files(paths: &[PathBuf]) -> Result<ExitCode, String> {
    for path in load::candidates(paths).map_err(|error| error.to_string())? {
        println!("{}", path.display());
    }

    Ok(ExitCode::SUCCESS)
}

fn rules_table() {
    for kind in rules::catalogue() {
        println!("{}  {}", kind.id(), kind.title());
        println!("        {}", kind.description());
    }
}

fn severity(value: Option<&str>) -> Result<Option<Severity>, String> {
    value
        .map(|value| {
            Severity::parse(value).ok_or_else(|| {
                format!("unknown severity `{value}`, expected note, low, medium, high or critical")
            })
        })
        .transpose()
}
