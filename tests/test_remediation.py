"""Unit tests for the CSPM auto-remediation handlers.

Stdlib only (unittest + unittest.mock). boto3 is NOT required and no AWS
credentials are used: every handler receives a mock client, and the S3
dry-run path proves no client is created at all.

Run from the project root:
    python3 -m unittest discover -s tests -v
"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambda"))

import common  # noqa: E402
import remediate_open_sg as sg  # noqa: E402
import remediate_public_s3 as s3  # noqa: E402
import remediate_unencrypted_ebs as ebs  # noqa: E402


def config_event(resource_id, resource_type, rule, compliance="NON_COMPLIANT"):
    return {
        "source": "aws.config",
        "detail-type": "Config Rules Compliance Change",
        "detail": {
            "configRuleName": rule,
            "resourceId": resource_id,
            "resourceType": resource_type,
            "newEvaluationResult": {"complianceType": compliance},
        },
    }


class TestCommon(unittest.TestCase):
    def test_is_dry_run_truthy_values(self):
        for value in ("true", "True", "1", "yes", "on"):
            self.assertTrue(common.is_dry_run({"DRY_RUN": value}), value)

    def test_is_dry_run_falsy_and_missing(self):
        for env in ({"DRY_RUN": "false"}, {"DRY_RUN": ""}, {}):
            self.assertFalse(common.is_dry_run(env), env)

    def test_remediation_tags_include_extra(self):
        tags = common.remediation_tags({"SourceVolumeId": "vol-0123"})
        self.assertIn({"Key": "RemediatedBy", "Value": "aws-cspm-auto-remediation"}, tags)
        self.assertIn({"Key": "SourceVolumeId", "Value": "vol-0123"}, tags)


class TestPublicS3(unittest.TestCase):
    def test_blocks_public_access_from_config_event(self):
        client = mock.MagicMock()
        event = config_event("example-public-bucket", "AWS::S3::Bucket",
                             "s3-bucket-public-read-prohibited")
        with mock.patch.dict(os.environ, {"DRY_RUN": "false"}):
            result = s3.lambda_handler(event, s3_client=client)
        self.assertEqual(result["status"], "remediated")
        self.assertTrue(result["remediated"])
        client.put_public_access_block.assert_called_once_with(
            Bucket="example-public-bucket",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )

    def test_cloudtrail_event_shape(self):
        client = mock.MagicMock()
        event = {"detail": {"eventName": "PutBucketAcl",
                            "requestParameters": {"bucketName": "example-bucket"}}}
        with mock.patch.dict(os.environ, {"DRY_RUN": "false"}):
            result = s3.lambda_handler(event, s3_client=client)
        self.assertEqual(result["bucket"], "example-bucket")
        client.put_public_access_block.assert_called_once()

    def test_dry_run_makes_no_aws_call_and_needs_no_client(self):
        # No client injected: dry-run must return before any boto3 use.
        with mock.patch.dict(os.environ, {"DRY_RUN": "true"}):
            result = s3.lambda_handler({"bucket": "example-bucket"})
        self.assertEqual(result["status"], "dry_run")
        self.assertFalse(result["remediated"])

    def test_compliant_event_is_skipped(self):
        client = mock.MagicMock()
        event = config_event("example-bucket", "AWS::S3::Bucket",
                             "s3-bucket-public-read-prohibited", compliance="COMPLIANT")
        with mock.patch.dict(os.environ, {"DRY_RUN": "false"}):
            result = s3.lambda_handler(event, s3_client=client)
        self.assertEqual(result["status"], "skipped")
        client.put_public_access_block.assert_not_called()

    def test_missing_bucket_is_skipped(self):
        with mock.patch.dict(os.environ, {"DRY_RUN": "false"}):
            result = s3.lambda_handler({}, s3_client=mock.MagicMock())
        self.assertEqual(result["status"], "skipped")

    def test_aws_error_is_reported_not_raised(self):
        client = mock.MagicMock()
        client.put_public_access_block.side_effect = RuntimeError("AccessDenied")
        with mock.patch.dict(os.environ, {"DRY_RUN": "false"}):
            result = s3.lambda_handler({"bucket": "example-bucket"}, s3_client=client)
        self.assertEqual(result["status"], "error")
        self.assertIn("AccessDenied", result["error"])


def sg_client(permissions):
    client = mock.MagicMock()
    client.describe_security_groups.return_value = {
        "SecurityGroups": [{"GroupId": "sg-0123456789abcdef0", "IpPermissions": permissions}]
    }
    return client


class TestOpenSecurityGroup(unittest.TestCase):
    PERMISSIONS = [
        # Offending: SSH open to the world (IPv4)
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
         "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "10.0.0.0/8"}],
         "Ipv6Ranges": []},
        # Offending: RDP open to the world (IPv6)
        {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389,
         "IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
        # OK: public HTTPS is intentional
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
         "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []},
        # OK: PostgreSQL only from a private range
        {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
         "IpRanges": [{"CidrIp": "172.16.0.0/12"}], "Ipv6Ranges": []},
    ]

    def test_revokes_only_world_open_sensitive_ports(self):
        client = sg_client(self.PERMISSIONS)
        event = config_event("sg-0123456789abcdef0", "AWS::EC2::SecurityGroup", "restricted-ssh")
        with mock.patch.dict(os.environ, {"DRY_RUN": "false"}):
            result = sg.lambda_handler(event, ec2_client=client)
        self.assertEqual(result["status"], "remediated")
        client.revoke_security_group_ingress.assert_called_once()
        _, kwargs = client.revoke_security_group_ingress.call_args
        self.assertEqual(kwargs["GroupId"], "sg-0123456789abcdef0")
        revoked = kwargs["IpPermissions"]
        self.assertEqual(len(revoked), 2)
        # Private 10.0.0.0/8 SSH rule must survive: only 0.0.0.0/0 is revoked.
        self.assertEqual(revoked[0]["IpRanges"], [{"CidrIp": "0.0.0.0/0"}])
        self.assertEqual(revoked[1]["Ipv6Ranges"], [{"CidrIpv6": "::/0"}])

    def test_dry_run_reports_without_revoking(self):
        client = sg_client(self.PERMISSIONS)
        with mock.patch.dict(os.environ, {"DRY_RUN": "true"}):
            result = sg.lambda_handler({"group_id": "sg-0123456789abcdef0"}, ec2_client=client)
        self.assertEqual(result["status"], "dry_run")
        self.assertEqual(len(result["revoked"]), 2)
        client.revoke_security_group_ingress.assert_not_called()

    def test_all_traffic_rule_and_port_range_overlap(self):
        permissions = [
            {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []},
            {"IpProtocol": "tcp", "FromPort": 3300, "ToPort": 3310,  # covers 3306
             "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []},
            {"IpProtocol": "udp", "FromPort": 53, "ToPort": 53,
             "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []},
        ]
        offending = sg.find_offending_permissions(permissions)
        self.assertEqual(len(offending), 2)

    def test_no_offending_rules_is_no_action(self):
        client = sg_client([self.PERMISSIONS[2], self.PERMISSIONS[3]])
        with mock.patch.dict(os.environ, {"DRY_RUN": "false"}):
            result = sg.lambda_handler({"group_id": "sg-0123456789abcdef0"}, ec2_client=client)
        self.assertEqual(result["status"], "no_action")
        client.revoke_security_group_ingress.assert_not_called()


def ebs_client(encrypted=False):
    client = mock.MagicMock()
    client.describe_volumes.return_value = {
        "Volumes": [{
            "VolumeId": "vol-0123456789abcdef0",
            "Encrypted": encrypted,
            "AvailabilityZone": "ap-south-1a",
            "Size": 20,
            "VolumeType": "gp3",
        }]
    }
    client.create_snapshot.return_value = {"SnapshotId": "snap-0aaa"}
    client.copy_snapshot.return_value = {"SnapshotId": "snap-0bbb"}
    return client


class TestUnencryptedEbs(unittest.TestCase):
    def test_snapshot_then_encrypted_copy_and_never_deletes(self):
        client = ebs_client(encrypted=False)
        event = config_event("vol-0123456789abcdef0", "AWS::EC2::Volume", "encrypted-volumes")
        env = {"DRY_RUN": "false", "AWS_REGION": "ap-south-1"}
        with mock.patch.dict(os.environ, env):
            os.environ.pop("SNS_TOPIC_ARN", None)
            os.environ.pop("KMS_KEY_ID", None)
            result = ebs.lambda_handler(event, ec2_client=client)
        self.assertEqual(result["status"], "initiated")
        self.assertEqual(result["snapshot_id"], "snap-0aaa")
        self.assertEqual(result["encrypted_snapshot_id"], "snap-0bbb")
        self.assertTrue(result["manual_next_steps"])
        client.create_snapshot.assert_called_once()
        _, copy_kwargs = client.copy_snapshot.call_args
        self.assertTrue(copy_kwargs["Encrypted"])
        self.assertEqual(copy_kwargs["SourceSnapshotId"], "snap-0aaa")
        self.assertEqual(copy_kwargs["SourceRegion"], "ap-south-1")
        client.create_tags.assert_called_once()
        # Safety contract: original volume/snapshots are never deleted.
        client.delete_volume.assert_not_called()
        client.delete_snapshot.assert_not_called()
        client.detach_volume.assert_not_called()

    def test_already_encrypted_is_no_action(self):
        client = ebs_client(encrypted=True)
        with mock.patch.dict(os.environ, {"DRY_RUN": "false"}):
            result = ebs.lambda_handler({"volume_id": "vol-0123456789abcdef0"},
                                        ec2_client=client)
        self.assertEqual(result["status"], "no_action")
        client.create_snapshot.assert_not_called()

    def test_dry_run_creates_no_snapshot(self):
        client = ebs_client(encrypted=False)
        with mock.patch.dict(os.environ, {"DRY_RUN": "true"}):
            result = ebs.lambda_handler({"volume_id": "vol-0123456789abcdef0"},
                                        ec2_client=client)
        self.assertEqual(result["status"], "dry_run")
        client.create_snapshot.assert_not_called()
        client.copy_snapshot.assert_not_called()

    def test_sns_notification_when_topic_configured(self):
        client = ebs_client(encrypted=False)
        sns = mock.MagicMock()
        env = {
            "DRY_RUN": "false",
            "AWS_REGION": "ap-south-1",
            "SNS_TOPIC_ARN": "arn:aws:sns:ap-south-1:111122223333:cspm-alerts",
        }
        with mock.patch.dict(os.environ, env):
            result = ebs.lambda_handler({"volume_id": "vol-0123456789abcdef0"},
                                        ec2_client=client, sns_client=sns)
        self.assertTrue(result["notified"])
        sns.publish.assert_called_once()


if __name__ == "__main__":
    unittest.main()
