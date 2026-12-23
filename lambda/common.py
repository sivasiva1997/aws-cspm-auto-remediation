"""Shared helpers for the CSPM auto-remediation Lambda functions.

Design notes
------------
* ``boto3`` is imported lazily, inside :func:`get_client`, so the handlers
  (and their unit tests) import cleanly on a machine without boto3 or AWS
  credentials. Tests inject mock clients instead of creating real ones.
* Dry-run is the safe default at deploy time (``DRY_RUN=true`` in the SAM
  template); handlers check :func:`is_dry_run` before any mutating call.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Iterable, Mapping, Optional

_TRUTHY = {"1", "true", "yes", "y", "on"}

REMEDIATION_TAG_KEY = "RemediatedBy"
REMEDIATION_TAG_VALUE = "aws-cspm-auto-remediation"


def get_logger(name: str) -> logging.Logger:
    """Return a logger configured for Lambda's stdout log capture."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
        logger.addHandler(handler)
    logger.setLevel(os.environ.get("LOG_LEVEL", "INFO").upper())
    logger.propagate = False
    return logger


def is_dry_run(env: Optional[Mapping[str, str]] = None) -> bool:
    """True when DRY_RUN is set to a truthy value (true/1/yes/on)."""
    source = os.environ if env is None else env
    return str(source.get("DRY_RUN", "false")).strip().lower() in _TRUTHY


def log_event(logger: logging.Logger, event_name: str, **fields: Any) -> None:
    """Emit one structured (JSON) log line per remediation decision."""
    record = {"event": event_name, **fields}
    logger.info(json.dumps(record, default=str, sort_keys=True))


def get_client(service: str, injected: Any = None) -> Any:
    """Return the injected client if given, otherwise build a boto3 client.

    boto3 is imported here, not at module import time, so unit tests can
    import the handlers and pass mocks without boto3 installed.
    """
    if injected is not None:
        return injected
    try:
        import boto3  # noqa: PLC0415 - lazy import is intentional
    except ImportError as exc:  # pragma: no cover - exercised only w/o boto3
        raise RuntimeError(
            f"boto3 is required to create a real {service!r} client; "
            "inject a client instead when testing"
        ) from exc
    return boto3.client(service)


def remediation_tags(extra: Optional[Mapping[str, str]] = None) -> list[dict[str, str]]:
    """Standard tags stamped on every resource this project creates."""
    tags = [
        {"Key": REMEDIATION_TAG_KEY, "Value": REMEDIATION_TAG_VALUE},
        {"Key": "ManagedBy", "Value": "lambda-auto-remediation"},
    ]
    for key, value in (extra or {}).items():
        if value:
            tags.append({"Key": key, "Value": str(value)})
    return tags


def tag_specifications(
    resource_type: str, extra: Optional[Mapping[str, str]] = None
) -> list[dict[str, Any]]:
    """EC2-style TagSpecifications block for create/copy calls."""
    return [{"ResourceType": resource_type, "Tags": remediation_tags(extra)}]


def dig(mapping: Any, *keys: str, default: Any = None) -> Any:
    """Safely walk nested dicts: dig(event, 'detail', 'requestParameters')."""
    current = mapping
    for key in keys:
        if not isinstance(current, Mapping) or key not in current:
            return default
        current = current[key]
    return current


def first_present(values: Iterable[Any]) -> Optional[Any]:
    """Return the first truthy value, or None."""
    for value in values:
        if value:
            return value
    return None


def compliance_type(event: Mapping[str, Any]) -> Optional[str]:
    """Compliance type from an AWS Config compliance-change event, if any."""
    return first_present(
        [
            dig(event, "detail", "newEvaluationResult", "complianceType"),
            dig(event, "detail", "complianceType"),
            event.get("complianceType") if isinstance(event, Mapping) else None,
        ]
    )
