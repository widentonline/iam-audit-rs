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

- [Rust](https://rustup.rs/) stable and Cargo, to build from source

## Install

```sh
cargo install iam-audit-rs
```

## Use

```sh
iam-audit-rs scan ./infra
iam-audit-rs scan ./infra --format sarif --out iam.sarif
iam-audit-rs scan ./infra --fail-on high
```

`--fail-on` sets the exit code, which is what makes the command useful as a gate:

```yaml
- run: iam-audit-rs scan ./infra --format sarif --out iam.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: iam.sarif
```

## What it reports

| Finding | Example |
| --- | --- |
| Privilege escalation path | `iam:PassRole` with `lambda:CreateFunction` |
| Risky wildcard | `s3:*` on `arn:aws:s3:::*` |
| Confused deputy | Trust policy with no external id and no source ARN |
| Unbounded trust | `Principal: "*"` with no condition block |

## How it works

```
IAM policy parser -> reachability graph -> SARIF output
```

## Tests

```sh
cargo test --workspace
cargo clippy -- -D warnings
```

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
