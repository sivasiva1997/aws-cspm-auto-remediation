"""Block public access on an S3 bucket that has become public.

Triggers (see eventbridge/patterns.json):
  * AWS Config compliance change for s3-bucket-public-read-prohibited /
    s3-bucket-public-write-prohibited (NON_COMPLIANT), or
  * CloudTrail API calls via EventBridge: PutBucketAcl, PutBucketPolicy,
    DeletePublicAccessBlock.

Remediation is ``PutPublicAccessBlock`` with all four settings True. It is
idempotent and does not delete bucket policies/ACLs, so it is safe to run
repeatedly. Set DRY_RUN=true to log the intended action without calling AWS.
"""

from __future__ import annotations

from typing import Any, Mapping, Optional

from common import compliance_type, dig, first_present, get_client, get_logger, is_dry_run, log_event

logger = get_logger(__name__)

PUBLIC_ACCESS_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def extract_bucket_name(event: Mapping[str, Any]) -> Optional[str]:
    """Pull the bucket name out of Config, CloudTrail, or direct events."""
    return first_present(
        [
            event.get("bucket"),
            event.get("bucket_name"),
            dig(event, "detail", "bucket"),
            dig(event, "detail", "bucketName"),
            # CloudTrail via EventBridge
            dig(event, "detail", "requestParameters", "bucketName"),
            # AWS Config compliance change: resourceId is the bucket name,
            # configurationItem.resourceName carries it too.
            dig(event, "detail", "configurationItem", "resourceName")
            if dig(event, "detail", "configurationItem", "resourceType") == "AWS::S3::Bucket"
            else None,
            dig(event, "detail", "resourceId")
            if dig(event, "detail", "resourceType") == "AWS::S3::Bucket"
            else None,
        ]
    )


def lambda_handler(
    event: Mapping[str, Any],
    context: Any = None,
    s3_client: Any = None,
) -> dict[str, Any]:
    """Remediate one bucket. ``s3_client`` is injectable for unit tests."""
    event = event or {}
    bucket = extract_bucket_name(event)
    dry_run = is_dry_run()
    summary: dict[str, Any] = {
        "action": "block_public_access",
        "bucket": bucket,
        "dry_run": dry_run,
        "remediated": False,
    }

    if compliance_type(event) == "COMPLIANT":
        summary.update(status="skipped", reason="resource already compliant")
        log_event(logger, "s3_public_access_skipped", **summary)
        return summary

    if not bucket:
        summary.update(status="skipped", reason="no bucket name found in event")
        log_event(logger, "s3_public_access_skipped", **summary)
        return summary

    if dry_run:
        summary.update(status="dry_run", would_apply=PUBLIC_ACCESS_BLOCK)
        log_event(logger, "s3_public_access_dry_run", **summary)
        return summary

    try:
        client = get_client("s3", s3_client)
        client.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration=PUBLIC_ACCESS_BLOCK,
        )
    except Exception as exc:  # surface in summary; Lambda logs carry detail
        summary.update(status="error", error=f"{type(exc).__name__}: {exc}")
        log_event(logger, "s3_public_access_error", **summary)
        return summary

    summary.update(status="remediated", remediated=True, applied=PUBLIC_ACCESS_BLOCK)
    log_event(logger, "s3_public_access_blocked", **summary)
    return summary


# SAM/Console conventional alias.
handler = lambda_handler
