# AWS Config rules and remediation mapping

Machine-readable version: [`config/rules.json`](config/rules.json).

| Config managed rule | Severity | Handling |
|---|---|---|
| `s3-bucket-public-read-prohibited` | Critical | **Auto** — `remediate_public_s3` applies S3 Block Public Access (all four settings) |
| `s3-bucket-public-write-prohibited` | Critical | **Auto** — `remediate_public_s3` |
| `s3-account-level-public-access-blocks-periodic` | High | Manual — one-time account-level Block Public Access setting |
| `restricted-ssh` | Critical | **Auto** — `remediate_open_sg` revokes `0.0.0.0/0` / `::/0` on port 22 |
| `restricted-common-ports` | High | **Auto** — `remediate_open_sg` revokes world-open 3389/3306/5432/6379/27017 |
| `encrypted-volumes` | High | **Semi-auto** — `remediate_unencrypted_ebs` creates an encrypted snapshot copy and notifies; the volume swap is manual |
| `ebs-snapshot-public-restorable-check` | Critical | Alert/manual — remove public snapshot permissions |
| `root-account-mfa-enabled` | Critical | Manual — root MFA enrolment cannot be automated safely |
| `iam-user-mfa-enabled` | High | Alert/manual — user enrols MFA |
| `cloudtrail-enabled` | High | Manual — enable multi-region trail |
| `vpc-flow-logs-enabled` | Medium | Manual — enable VPC Flow Logs |
| `rds-storage-encrypted` | High | Manual — encrypted snapshot copy + restore in a maintenance window |

Design rule of thumb: automate only remediations that are **idempotent,
non-destructive, and reversible**. Anything involving data movement, account
credentials, or downtime is detect-and-alert with a documented manual path.
