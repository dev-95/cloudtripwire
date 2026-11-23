"""CloudTrail lookups and grouping for the leaked-key activity report.

LookupEvents (checked 2026-11-22):
- https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
  Management events from the last 90 days, at most 50 per page, and "limited to two per
  second, per account, per Region": the handler's client uses adaptive retries.
- https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupAttribute.html
  AttributeKey "AccessKeyId".
- Event history is per region. IAM and STS (global) events are recorded in us-east-1
  (https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html).

Everything here is pure except lookup_region, which takes the client as an argument.
"""

import json
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from tripwire.killswitch.events import mask_key
from tripwire.killswitch.handler import error_code

PAGE_SIZE = 50  # the LookupEvents maximum
MAX_PAGES = 20  # per region: 1,000 calls is plenty to see what a leaked key did
MAX_STORED_GROUPS = 500  # keeps the DynamoDB item far below its 400 KB limit
MAX_STORED_HIGH_RISK = 100

# Calls that create access, spend money, open data, or hide tracks. Listed first and one
# by one in the report. ponytail: a fixed list; extend it when a real leak shows a gap.
HIGH_RISK = frozenset(
    {
        # IAM: new identities, keys, passwords, permissions
        "CreateUser",
        "CreateAccessKey",
        "CreateLoginProfile",
        "UpdateLoginProfile",
        "CreateRole",
        "UpdateAssumeRolePolicy",
        "AttachUserPolicy",
        "AttachRolePolicy",
        "AttachGroupPolicy",
        "PutUserPolicy",
        "PutRolePolicy",
        "PutGroupPolicy",
        "CreatePolicyVersion",
        "AddUserToGroup",
        # Compute that costs money (crypto mining)
        "RunInstances",
        "RequestSpotInstances",
        "RequestSpotFleet",
        "CreateFleet",
        "ImportKeyPair",
        "CreateKeyPair",
        "AuthorizeSecurityGroupIngress",
        # Data exposure
        "PutBucketPolicy",
        "PutBucketAcl",
        "DeletePublicAccessBlock",
        "PutPublicAccessBlock",
        "GetSecretValue",
        # Covering tracks
        "StopLogging",
        "DeleteTrail",
        "UpdateTrail",
        "DeleteDetector",
    }
)

_KEY_ID = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{12,}\b")


def mask_keys(text: str) -> str:
    """Mask every access key ID in text to its last 4 characters."""
    return _KEY_ID.sub(lambda m: mask_key(m.group()), text)


@dataclass(frozen=True)
class Call:
    time: datetime
    region: str
    name: str
    source: str  # e.g. "iam.amazonaws.com"
    error: str  # CloudTrail errorCode, "" when the call succeeded
    ip: str
    resources: tuple[str, ...]  # full names (may include new key IDs); mask before showing

    @property
    def high_risk(self) -> bool:
        return self.name in HIGH_RISK

    def to_item(self) -> dict[str, Any]:
        return {
            "time": self.time.isoformat(),
            "region": self.region,
            "event": self.name,
            "source": self.source,
            "error": self.error,
            "ip": self.ip,
            "resources": list(self.resources),
        }


def to_call(event: dict[str, Any], region: str) -> Call:
    """One LookupEvents event. errorCode and sourceIPAddress live in the raw record."""
    try:
        raw = json.loads(event.get("CloudTrailEvent") or "{}")
    except ValueError:
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    return Call(
        time=event["EventTime"],
        region=region,
        name=event.get("EventName") or "?",
        source=event.get("EventSource") or "",
        error=str(raw.get("errorCode") or ""),
        ip=str(raw.get("sourceIPAddress") or ""),
        resources=tuple(
            r["ResourceName"] for r in event.get("Resources") or [] if r.get("ResourceName")
        ),
    )


@dataclass
class RegionResult:
    calls: list[Call] = field(default_factory=list)
    truncated: bool = False  # more calls exist: page cap or time budget reached
    error: str = ""  # error code if a lookup failed; calls found before it are kept


def lookup_region(
    cloudtrail,
    region: str,
    key_id: str,
    start: datetime,
    end: datetime,
    out_of_time: Callable[[], bool],
    max_pages: int = MAX_PAGES,
) -> RegionResult:
    """Every call the key made in one region between start and end. Never raises."""
    result = RegionResult()
    pages = cloudtrail.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "AccessKeyId", "AttributeValue": key_id}],
        StartTime=start,
        EndTime=end,
        PaginationConfig={"PageSize": PAGE_SIZE},
    )
    try:
        for n, page in enumerate(pages, 1):
            result.calls.extend(to_call(e, region) for e in page.get("Events", []))
            if page.get("NextToken") and (n >= max_pages or out_of_time()):
                result.truncated = True
                break
    except Exception as e:  # throttled past all retries, access denied, ...
        result.error = error_code(e)
    return result


def groups(calls: Iterable[Call]) -> list[tuple[str, str, str, int]]:
    """(region, event name, error code, count): high-risk first, then by region and count."""
    counts = Counter((c.region, c.name, c.error) for c in calls)
    return sorted(
        ((r, n, e, k) for (r, n, e), k in counts.items()),
        key=lambda g: (g[1] not in HIGH_RISK, g[0], -g[3], g[1], g[2]),
    )


def high_risk_calls(calls: Iterable[Call]) -> list[Call]:
    return sorted((c for c in calls if c.high_risk), key=lambda c: (c.time, c.region))
