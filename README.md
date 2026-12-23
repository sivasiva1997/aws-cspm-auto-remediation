# AWS CSPM Auto-Remediation

> Multi-account AWS Cloud Security Posture Management (CSPM) with automated detection and remediation, modelled on production cloud-security work. All examples are generic — no confidential employer details or real account IDs are included.

## Overview

Cloud misconfigurations — a public S3 bucket, a security group open to the world, an unencrypted volume — are still the most common cause of cloud breaches. This project shows how to continuously detect those issues across many AWS accounts and fix the safe, well-understood ones automatically, while escalating the rest to a human with full context.

It combines AWS-native services (Security Hub, GuardDuty, AWS Config) with event-driven Lambda remediation, so findings are handled in minutes instead of waiting for a weekly report.

## Architecture

```text
Member AWS accounts                Security / audit account
---------------------              --------------------------
AWS Config rules        ──┐
GuardDuty findings      ──┼──►  Security Hub (aggregation)
Security Hub standards  ──┘            │
                                       ▼
                              EventBridge rules
                                       │
                     ┌─────────────────┼─────────────────┐
                     ▼                 ▼                 ▼
              Lambda: fix        Lambda: fix        Lambda: alert
              public S3 / SG     unencrypted EBS    root MFA missing
                     │                 │                 │
                     └────────► SNS / ticketing ◄────────┘
```

- **AWS Organizations** groups accounts; a delegated administrator account runs Security Hub and Config aggregation.
- **AWS Config** managed and custom rules evaluate resources continuously and on change.
- **GuardDuty** adds threat detection (compromised credentials, crypto-mining, exfiltration signals).
- **Security Hub** normalises findings (ASFF), scores posture against CIS / AWS FSBP benchmarks, and suppresses known exceptions.
- **EventBridge** routes high-severity, auto-fixable findings to remediation Lambdas; everything else goes to alerting.

## Features / Auto-Remediations

| Finding | Detection | Automated response |
| --- | --- | --- |
| Public S3 bucket | Config `s3-bucket-public-read-prohibited`, Security Hub | Enable S3 Block Public Access, remove public bucket policy, notify owner |
| Security group open to 0.0.0.0/0 on SSH/RDP | Config `restricted-ssh`, `restricted-common-ports` | Revoke the offending ingress rule, snapshot the original rule for audit, notify |
| Unencrypted EBS volume | Config `encrypted-volumes` | Tag and report; schedule encrypted snapshot-copy workflow (no destructive action) |
| Root account without MFA | Config `root-account-mfa-enabled`, IAM credential report | Immediate high-severity alert — root MFA is never auto-changed |
| GuardDuty high-severity finding | GuardDuty → Security Hub | Alert with account, resource and finding context; optional isolation runbook |

Safety principles: remediations are idempotent, least-privilege, dry-run capable, fully logged to CloudTrail/CloudWatch, and reversible where possible. Destructive fixes are alert-only by design.

## Tech Stack

- **AWS:** Organizations, Security Hub, GuardDuty, AWS Config, EventBridge, Lambda, SNS, IAM, S3, EC2/EBS
- **Languages:** Python 3 (boto3) for remediation Lambdas
- **IaC / deployment:** CloudFormation StackSets (or Terraform) for multi-account rollout
- **Benchmarks:** CIS AWS Foundations, AWS Foundational Security Best Practices

## How It Works

1. Config rules and GuardDuty evaluate every member account continuously.
2. Findings flow into Security Hub in the security account, de-duplicated and scored.
3. EventBridge matches findings that are on the approved auto-remediation list.
4. The matching Lambda assumes a scoped cross-account role, re-checks the resource (to avoid acting on stale findings), applies the fix, and records before/after state.
5. SNS notifies the owning team with what changed and how to request an exception; exceptions are time-boxed suppressions in Security Hub, not silent ignores.
6. A weekly posture report tracks finding counts, mean-time-to-remediate, and repeat offenders per account.

## Getting Started

1. Enable AWS Organizations with a dedicated security/audit account.
2. Delegate Security Hub, GuardDuty and Config administration to that account.
3. Deploy the Config rule pack and remediation Lambdas with StackSets, starting in **dry-run / alert-only mode**.
4. Review one week of would-be remediations, tune exceptions, then enable auto-fix rule by rule.

## Roadmap

- [ ] Additional remediations: public RDS snapshots, unused IAM access keys, CloudTrail gaps
- [ ] Slack/Teams approval flow for medium-risk fixes
- [ ] Posture dashboard (QuickSight) with per-team scorecards
- [ ] SCP guardrails to prevent recurrence of the top findings

## Author

**J Siva Jegathesan** — Senior AWS DevOps Engineer | Cloud Security Engineer
[LinkedIn](https://www.linkedin.com/in/siva-j) · Chennai, India
