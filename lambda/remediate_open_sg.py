"""Revoke world-open ingress on sensitive ports in a security group.

Triggers (see eventbridge/patterns.json):
  * AWS Config compliance change for restricted-ssh / restricted-common-ports
    (NON_COMPLIANT), or
  * CloudTrail AuthorizeSecurityGroupIngress via EventBridge.

Only ingress rules that (a) allow 0.0.0.0/0 or ::/0 and (b) cover a sensitive
port are revoked. Public web ports (80/443) and private-CIDR rules are left
untouched. Set DRY_RUN=true to log what would be revoked without calling AWS.
"""

from __future__ import annotations

from typing import Any, Mapping, Optional

from common import compliance_type, dig, first_present, get_client, get_logger, is_dry_run, log_event

logger = get_logger(__name__)

# SSH, RDP, MySQL, PostgreSQL, Redis, MongoDB.
SENSITIVE_PORTS = frozenset({22, 3389, 3306, 5432, 6379, 27017})
OPEN_IPV4 = "0.0.0.0/0"
OPEN_IPV6 = "::/0"


def extract_group_id(event: Mapping[str, Any]) -> Optional[str]:
    """Pull the security group id out of Config, CloudTrail, or direct events."""
    return first_present(
        [
            event.get("group_id"),
            event.get("security_group_id"),
            dig(event, "detail", "groupId"),
            dig(event, "detail", "requestParameters", "groupId"),
            dig(event, "detail", "responseElements", "groupId"),
            dig(event, "detail", "resourceId")
            if dig(event, "detail", "resourceType") == "AWS::EC2::SecurityGroup"
            else None,
        ]
    )


def _covers_sensitive_port(permission: Mapping[str, Any]) -> bool:
    protocol = str(permission.get("IpProtocol", "")).lower()
    if protocol in ("-1", "all"):
        return True  # all traffic includes every sensitive port
    if protocol not in ("tcp", "6"):
        return False  # sensitive services above are TCP; leave UDP/ICMP alone
    from_port = permission.get("FromPort")
    to_port = permission.get("ToPort")
    if from_port is None or to_port is None:
        return True  # TCP with no port range means all ports
    return any(from_port <= port <= to_port for port in SENSITIVE_PORTS)


def find_offending_permissions(
    ip_permissions: list[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Return revoke-ready permission blocks containing only open ranges."""
    offending: list[dict[str, Any]] = []
    for permission in ip_permissions or []:
        if not _covers_sensitive_port(permission):
            continue
        open_v4 = [r for r in permission.get("IpRanges", []) if r.get("CidrIp") == OPEN_IPV4]
        open_v6 = [r for r in permission.get("Ipv6Ranges", []) if r.get("CidrIpv6") == OPEN_IPV6]
        if not open_v4 and not open_v6:
            continue
        revoke: dict[str, Any] = {"IpProtocol": permission.get("IpProtocol")}
        if permission.get("FromPort") is not None:
            revoke["FromPort"] = permission["FromPort"]
            revoke["ToPort"] = permission["ToPort"]
        if open_v4:
            revoke["IpRanges"] = [{"CidrIp": OPEN_IPV4}]
        if open_v6:
            revoke["Ipv6Ranges"] = [{"CidrIpv6": OPEN_IPV6}]
        offending.append(revoke)
    return offending


def lambda_handler(
    event: Mapping[str, Any],
    context: Any = None,
    ec2_client: Any = None,
) -> dict[str, Any]:
    """Remediate one security group. ``ec2_client`` is injectable for tests."""
    event = event or {}
    group_id = extract_group_id(event)
    dry_run = is_dry_run()
    summary: dict[str, Any] = {
        "action": "revoke_open_ingress",
        "group_id": group_id,
        "dry_run": dry_run,
        "remediated": False,
        "revoked": [],
    }

    if compliance_type(event) == "COMPLIANT":
        summary.update(status="skipped", reason="resource already compliant")
        log_event(logger, "sg_open_ingress_skipped", **summary)
        return summary

    if not group_id:
        summary.update(status="skipped", reason="no security group id found in event")
        log_event(logger, "sg_open_ingress_skipped", **summary)
        return summary

    try:
        client = get_client("ec2", ec2_client)
        response = client.describe_security_groups(GroupIds=[group_id])
        groups = response.get("SecurityGroups", [])
        if not groups:
            summary.update(status="skipped", reason="security group not found")
            log_event(logger, "sg_open_ingress_skipped", **summary)
            return summary

        offending = find_offending_permissions(groups[0].get("IpPermissions", []))
        summary["revoked"] = offending
        if not offending:
            summary.update(status="no_action", reason="no world-open sensitive ports")
            log_event(logger, "sg_open_ingress_no_action", **summary)
            return summary

        if dry_run:
            summary.update(status="dry_run")
            log_event(logger, "sg_open_ingress_dry_run", **summary)
            return summary

        client.revoke_security_group_ingress(GroupId=group_id, IpPermissions=offending)
    except Exception as exc:
        summary.update(status="error", error=f"{type(exc).__name__}: {exc}")
        log_event(logger, "sg_open_ingress_error", **summary)
        return summary

    summary.update(status="remediated", remediated=True)
    log_event(logger, "sg_open_ingress_revoked", **summary)
    return summary


handler = lambda_handler
