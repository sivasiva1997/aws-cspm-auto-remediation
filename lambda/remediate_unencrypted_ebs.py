"""Start the encrypted-copy flow for an unencrypted EBS volume.

Triggers (see eventbridge/patterns.json):
  * AWS Config compliance change for encrypted-volumes (NON_COMPLIANT), or
  * CloudTrail CreateVolume via EventBridge.

Flow implemented here (the safe, non-destructive part):
  1. Describe the volume; stop if it is already encrypted.
  2. Create a snapshot of the unencrypted volume (tagged).
  3. Copy that snapshot with encryption enabled (tagged) - this is the
     standard way to get an encrypted snapshot from an unencrypted volume.
  4. Tag the encrypted snapshot and optionally notify via SNS.
  5. Report the remaining MANUAL steps.

Deliberately NOT automated: creating/swapping the replacement volume,
detaching the original, or deleting anything. Volume swaps need a
maintenance window and application validation, so a human finishes the job:
create a volume from the encrypted snapshot, attach it, verify, then delete
the original volume and the intermediate unencrypted snapshot.

Set DRY_RUN=true to log the plan without creating snapshots. Set
KMS_KEY_ID to encrypt the copy with a customer-managed key, and
SNS_TOPIC_ARN to publish a completion notice.
"""

from __future__ import annotations

import os
from typing import Any, Mapping, Optional

from common import (
    compliance_type,
    dig,
    first_present,
    get_client,
    get_logger,
    is_dry_run,
    log_event,
    remediation_tags,
    tag_specifications,
)

logger = get_logger(__name__)

MANUAL_NEXT_STEPS = [
    "Wait for the encrypted snapshot copy to reach status 'completed'.",
    "Create a new volume from the encrypted snapshot in the target AZ.",
    "In a maintenance window: stop/detach, swap volumes, restart, validate.",
    "After validation, manually delete the original unencrypted volume.",
    "Manually delete the intermediate unencrypted snapshot.",
]


def extract_volume_id(event: Mapping[str, Any]) -> Optional[str]:
    """Pull the volume id out of Config, CloudTrail, or direct events."""
    return first_present(
        [
            event.get("volume_id"),
            dig(event, "detail", "volumeId"),
            dig(event, "detail", "requestParameters", "volumeId"),
            dig(event, "detail", "responseElements", "volumeId"),
            dig(event, "detail", "resourceId")
            if dig(event, "detail", "resourceType") == "AWS::EC2::Volume"
            else None,
        ]
    )


def _region_for(volume: Mapping[str, Any]) -> str:
    env_region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    if env_region:
        return env_region
    az = volume.get("AvailabilityZone", "")
    return az[:-1] if az else "us-east-1"  # e.g. ap-south-1a -> ap-south-1


def _notify(sns_client: Any, summary: Mapping[str, Any]) -> bool:
    topic_arn = os.environ.get("SNS_TOPIC_ARN", "").strip()
    if not topic_arn:
        return False
    try:
        client = get_client("sns", sns_client)
        client.publish(
            TopicArn=topic_arn,
            Subject="EBS encryption remediation started",
            Message=(
                f"Volume {summary.get('volume_id')}: encrypted snapshot "
                f"{summary.get('encrypted_snapshot_id')} copy initiated. "
                "Manual volume swap still required - see Lambda logs/README."
            ),
        )
        return True
    except Exception as exc:  # notification failure must not fail remediation
        log_event(logger, "ebs_notify_failed", error=f"{type(exc).__name__}: {exc}")
        return False


def lambda_handler(
    event: Mapping[str, Any],
    context: Any = None,
    ec2_client: Any = None,
    sns_client: Any = None,
) -> dict[str, Any]:
    """Remediate one volume. Clients are injectable for unit tests."""
    event = event or {}
    volume_id = extract_volume_id(event)
    dry_run = is_dry_run()
    summary: dict[str, Any] = {
        "action": "encrypt_ebs_volume_via_snapshot_copy",
        "volume_id": volume_id,
        "dry_run": dry_run,
        "remediated": False,
        "manual_next_steps": MANUAL_NEXT_STEPS,
    }

    if compliance_type(event) == "COMPLIANT":
        summary.update(status="skipped", reason="resource already compliant")
        log_event(logger, "ebs_encryption_skipped", **summary)
        return summary

    if not volume_id:
        summary.update(status="skipped", reason="no volume id found in event")
        log_event(logger, "ebs_encryption_skipped", **summary)
        return summary

    try:
        client = get_client("ec2", ec2_client)
        response = client.describe_volumes(VolumeIds=[volume_id])
        volumes = response.get("Volumes", [])
        if not volumes:
            summary.update(status="skipped", reason="volume not found")
            log_event(logger, "ebs_encryption_skipped", **summary)
            return summary
        volume = volumes[0]

        if volume.get("Encrypted"):
            summary.update(status="no_action", reason="volume already encrypted")
            log_event(logger, "ebs_encryption_no_action", **summary)
            return summary

        summary["availability_zone"] = volume.get("AvailabilityZone")
        if dry_run:
            summary.update(
                status="dry_run",
                would_create_snapshot_of=volume_id,
                would_copy_snapshot_encrypted=True,
            )
            log_event(logger, "ebs_encryption_dry_run", **summary)
            return summary

        tags_extra = {"SourceVolumeId": volume_id}
        snapshot = client.create_snapshot(
            VolumeId=volume_id,
            Description=f"CSPM remediation: pre-encryption snapshot of {volume_id}",
            TagSpecifications=tag_specifications("snapshot", tags_extra),
        )
        snapshot_id = snapshot.get("SnapshotId")
        summary["snapshot_id"] = snapshot_id

        copy_kwargs: dict[str, Any] = {
            "SourceRegion": _region_for(volume),
            "SourceSnapshotId": snapshot_id,
            "Encrypted": True,
            "Description": f"CSPM remediation: encrypted copy for {volume_id}",
            "TagSpecifications": tag_specifications("snapshot", tags_extra),
        }
        kms_key_id = os.environ.get("KMS_KEY_ID", "").strip()
        if kms_key_id:
            copy_kwargs["KmsKeyId"] = kms_key_id
        copied = client.copy_snapshot(**copy_kwargs)
        encrypted_snapshot_id = copied.get("SnapshotId")
        summary["encrypted_snapshot_id"] = encrypted_snapshot_id

        if encrypted_snapshot_id:
            client.create_tags(
                Resources=[encrypted_snapshot_id],
                Tags=remediation_tags(tags_extra),
            )
    except Exception as exc:
        summary.update(status="error", error=f"{type(exc).__name__}: {exc}")
        log_event(logger, "ebs_encryption_error", **summary)
        return summary

    # Copy is asynchronous; "initiated" is the honest status, not "done".
    summary.update(status="initiated", remediated=True)
    summary["notified"] = _notify(sns_client, summary)
    log_event(logger, "ebs_encryption_initiated", **summary)
    return summary


handler = lambda_handler
