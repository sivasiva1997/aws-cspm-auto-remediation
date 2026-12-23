# AWS CSPM Auto-Remediation

Event-driven auto-remediation for common AWS cloud security posture (CSPM)
findings: public S3 buckets, security groups open to the world on sensitive
ports, and unencrypted EBS volumes. Detection comes from **AWS Config**
managed rules and **CloudTrail** API calls; remediation is done by three
small Python **Lambda** functions wired up with **EventBridge** and deployed
with **AWS SAM**.

Built by **J Siva Jegathesan** — Senior AWS DevOps / Cloud Security Engineer.
[Portfolio](https://sivasiva1997.github.io) ·
[LinkedIn](https://www.linkedin.com/in/siva-j) ·
[GitHub](https://github.com/sivasiva1997)

> **Safety first:** the stack deploys with `DRY_RUN=true`. In dry-run mode the
> handlers log exactly what they *would* do and make no mutating API calls.
> Review the CloudWatch logs, then redeploy with `DryRun=false`.

## Architecture

```mermaid
flowchart LR
    subgraph Detect
        CT[CloudTrail API call<br/>PutBucketAcl / AuthorizeSecurityGroupIngress / CreateVolume]
        CFG[AWS Config managed rules<br/>NON_COMPLIANT]
    end
    CT --> EB[Amazon EventBridge]
    CFG --> EB
    EB --> L1[Lambda: remediate_public_s3<br/>PutPublicAccessBlock - all true]
    EB --> L2[Lambda: remediate_open_sg<br/>Revoke 0.0.0.0/0 and ::/0 on<br/>22, 3389, 3306, 5432, 6379, 27017]
    EB --> L3[Lambda: remediate_unencrypted_ebs<br/>Snapshot, then encrypted<br/>snapshot copy, tag, notify]
    L3 -. manual volume swap .-> OPS[Engineer]
    L1 --> CW[CloudWatch Logs<br/>structured JSON]
    L2 --> CW
    L3 --> CW
    L3 -. optional .-> SNS[SNS notification]
```

Two trigger paths per finding, on purpose:

- **Fast path** — CloudTrail API call via EventBridge (near real-time: the
  misconfiguration is fixed seconds after it is made).
- **Safety net** — AWS Config compliance change (`NON_COMPLIANT`), which
  catches drift that Config evaluates later or resources created before the
  fast path existed.

## How it works

| Finding | Config rule(s) | Handler | Remediation |
|---|---|---|---|
| Public S3 bucket | `s3-bucket-public-read-prohibited`, `s3-bucket-public-write-prohibited` | `lambda/remediate_public_s3.py` | `PutPublicAccessBlock` with all four settings `True`. Idempotent; does not delete policies/ACLs. |
| World-open security group | `restricted-ssh`, `restricted-common-ports` | `lambda/remediate_open_sg.py` | Revokes only `0.0.0.0/0` / `::/0` ingress covering ports 22, 3389, 3306, 5432, 6379, 27017 (incl. all-traffic rules and port ranges). Public 80/443 and private-CIDR rules are untouched. |
| Unencrypted EBS volume | `encrypted-volumes` | `lambda/remediate_unencrypted_ebs.py` | Creates a snapshot, copies it with encryption enabled, tags both, optionally notifies via SNS, and reports the manual next steps. |

The full rule list — including detect-and-alert rules that are intentionally
**not** automated (root MFA, CloudTrail enablement, RDS encryption, …) — is in
[`config-rules.md`](config-rules.md) / [`config/rules.json`](config/rules.json).
Event patterns live in [`eventbridge/patterns.json`](eventbridge/patterns.json),
and a standalone least-privilege policy in
[`iam/lambda-execution-policy.json`](iam/lambda-execution-policy.json)
(the SAM template scopes an even narrower policy per function).

### Why the EBS flow stops where it does

Automate only what is **idempotent, non-destructive, and reversible**.
Encrypting a volume in place is impossible; the real fix is a volume swap,
which needs a maintenance window and application validation. So the Lambda
does the safe preparation (encrypted snapshot copy, tagged and reported) and
a human finishes: create a volume from the encrypted snapshot, swap it in,
validate, then delete the original volume and the intermediate snapshot.
The IAM policy enforces this — it grants no `ec2:DeleteVolume`,
`ec2:DeleteSnapshot`, or `ec2:DetachVolume`.

## Repository layout

```
.
├── template.yaml                  # SAM template (3 functions, triggers, IAM)
├── lambda/
│   ├── common.py                  # logging, dry-run check, tagging, client factory
│   ├── remediate_public_s3.py
│   ├── remediate_open_sg.py
│   └── remediate_unencrypted_ebs.py
├── config/rules.json              # Config managed rules + remediation mapping
├── config-rules.md
├── eventbridge/patterns.json      # EventBridge event patterns
├── iam/lambda-execution-policy.json
└── tests/test_remediation.py      # unittest + mock, no AWS credentials needed
```

## Deployment

Prerequisites: AWS SAM CLI, AWS credentials for a **sandbox/dev account**,
CloudTrail and AWS Config enabled in the target region (Config rules from
`config/rules.json` created — via console, CLI, or your IaC of choice).

```bash
sam build
# First deploy: dry-run is the default. Review CloudWatch logs before enabling.
sam deploy --guided

# After validating dry-run logs, enable real remediation:
sam deploy --parameter-overrides DryRun=false
```

Optional parameters: `KmsKeyId` (customer-managed key for the encrypted
snapshot copy) and `SnsTopicArn` (completion notifications). If you set them,
also grant `kms:Encrypt/Decrypt/GenerateDataKey/CreateGrant` on that key
and/or `sns:Publish` on that topic to the EBS function's role — see the
comment in `template.yaml`.

### Try it in a sandbox account

1. Deploy with the default `DryRun=true`.
2. Create a test bucket and try to make it public, or open port 22 to
   `0.0.0.0/0` on a throwaway security group.
3. Watch the function's CloudWatch log group: you should see a structured
   `*_dry_run` JSON line describing the exact action it would take.
4. Redeploy with `DryRun=false`, repeat, and confirm the bucket is blocked /
   the rule is revoked within seconds.

## Safety and dry-run

- `DRY_RUN=true` is the deploy-time default; handlers check it before every
  mutating call and return a summary dict with `status: "dry_run"`.
- Handlers return structured summaries (`status`, `remediated`, `dry_run`, …)
  and log one JSON line per decision — easy to alarm on in CloudWatch.
- Already-compliant resources and unrecognised event shapes are skipped, not
  errored, so duplicate Config + CloudTrail events are harmless.
- Least-privilege IAM per function (see `template.yaml`): the S3 function
  cannot read objects, the SG function can only describe/revoke, and the EBS
  function cannot delete or detach anything.
- All created snapshots are tagged `RemediatedBy=aws-cspm-auto-remediation`
  plus the source volume ID, so cleanup and auditing are straightforward.

## Testing

Standard library only — no boto3 install and no AWS credentials required.
Handlers accept injected clients, and `boto3` is imported lazily inside
`common.get_client()`, so tests pass mocks instead.

```bash
python3 -m unittest discover -s tests -v
```

Coverage highlights: Config and CloudTrail event parsing, dry-run making no
mutating calls, compliant-resource skips, IPv4/IPv6 and port-range matching
for security groups (private rules and public 443 preserved), and the EBS
snapshot → encrypted-copy flow asserting the original volume is **never**
deleted or detached.

## Author

**J Siva Jegathesan** — Senior AWS DevOps / Cloud Security Engineer, Chennai.

- Portfolio: https://sivasiva1997.github.io
- LinkedIn: https://www.linkedin.com/in/siva-j
- GitHub: https://github.com/sivasiva1997

## License

MIT — use it, adapt it, and please test in a sandbox account first.
