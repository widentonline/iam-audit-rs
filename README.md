# IAM Audit

A command line scanner for AWS IAM policies. It reads Terraform files and policy JSON from disk, builds the graph of what each principal can reach, and reports the paths that end in more privilege than the policy appears to grant.

<p align="center">
  <a href="https://webdirect.dev"><img src="docs/logos/webdirect.png" alt="WebDirect" height="72"></a>
  &nbsp;&nbsp;
  <a href="https://teninvent.ro"><img src="docs/logos/teninvent.png" alt="TEN INVENT" height="72"></a>
</p>

<p align="center">
  Created by <a href="https://webdirect.dev">WebDirect</a> and <a href="https://teninvent.ro">TEN INVENT</a>.<br>
  Contact <a href="mailto:office@webdirect.dev">office@webdirect.dev</a>
  · <a href="mailto:office@teninvent.ro">office@teninvent.ro</a>
</p>


`"Action": "*"` is easy to find with grep. The policies worth finding are the ones that read as narrow: `iam:PassRole` beside `lambda:CreateFunction` is an administrator, written in two lines that each look harmless. This tool reports the path, not the wildcard.

## Features

- Privilege escalation paths across statements, roles and trust policies, reported as a path rather than a single finding.
- SARIF output, so findings appear in the Security tab of the repository that holds the infrastructure.
- Runs offline. No AWS credentials, no API calls, nothing for a CI runner to leak.
- Reads Terraform and plain policy JSON from the same invocation.
- Confused deputy checks: an assume-role trust with no `sts:ExternalId` and no `aws:SourceArn`.
- No C or OpenSSL dependencies. One static binary on the runner.

## Requirements

- [Rust](https://rustup.rs/) stable and Cargo

## Install

Not on crates.io yet. Build it from source:

```sh
git clone https://github.com/widentonline/iam-audit-rs
cd iam-audit-rs
cargo install --path .
```

## Use

```sh
iam-audit-rs scan ./infra
iam-audit-rs scan ./infra --format sarif --out iam.sarif
iam-audit-rs scan ./infra --fail-on high
iam-audit-rs scan ./infra --min-severity high
iam-audit-rs files ./infra
iam-audit-rs rules
```

`--fail-on` sets the exit code, which is what makes the command useful as a gate:

```yaml
- run: iam-audit-rs scan ./infra --format sarif --out iam.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: iam.sarif
```

Exit codes: `0` nothing at or above the threshold, `1` something was, `2` the
scan could not run.

## What it reports

| Rule | Finding | Example |
| --- | --- | --- |
| IAM001 | Privilege escalation path | `iam:PassRole` with `lambda:CreateFunction` and `lambda:InvokeFunction` |
| IAM002 | Risky wildcard | `iam:*` on `"Resource": "*"`, or `Allow` written with `NotAction` |
| IAM003 | Confused deputy | A service principal with no `aws:SourceArn` or `aws:SourceAccount` |
| IAM004 | Unbounded trust | `"Principal": "*"` with no condition narrowing it |

A finding is only raised where the statement granting it is unrestricted. The
same actions scoped to one role ARN are how a deployment role is meant to look,
and reporting those would bury the rest. A policy that allows `*` on `*`
matches every escalation path at once, so those are collapsed into the one
finding that matters.

## What it reads

- `*.tf` — `jsonencode(...)`, a raw JSON string, and `data "aws_iam_policy_document"` blocks, which are HCL rather than JSON
- `*.json` — a policy document; a JSON file that is not one is passed over
- Resource types: `aws_iam_policy`, `aws_iam_role` (`assume_role_policy`), `aws_iam_role_policy`, `aws_iam_user_policy`, `aws_iam_group_policy`, `aws_s3_bucket_policy`, `aws_kms_key`, `aws_sqs_queue_policy`, `aws_sns_topic_policy`, `aws_secretsmanager_secret_policy`

`.terraform/`, `.git/`, `node_modules/`, `target/` and `vendor/` are skipped: a
cached module there would be reported once per caller.

An expression that needs Terraform's own evaluator — `var.actions`, a
template, a traversal — is left unjudged rather than guessed at.

## How it works

```
policy parser -> action matching -> rules -> text / SARIF / JSON
```

Action matching follows IAM rather than globbing: `*` crosses the `:`
separator, `?` matches one character, and the comparison is case-insensitive.

## Tests

```sh
cargo test --workspace
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check
```

## Status

Early. The rules and the output are covered by tests and the SARIF is valid
against the 2.1.0 schema, but this has not yet been run against a large
production estate. Findings and false positives are both worth an issue.

## Security

A security problem does not go in an issue. Write to
[security@wident.online](mailto:security@wident.online), or use the form at
[wident.online/security](https://wident.online/security#reporting). The key and
the policy are at
[wident.online/.well-known/security.txt](https://wident.online/.well-known/security.txt).
A reply comes within 72 hours, and the advisory is published once a patch
exists.

## License

Apache-2.0.
