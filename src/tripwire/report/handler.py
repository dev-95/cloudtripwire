"""Activity report Lambda entry point.

Invoked once by the one-time EventBridge Scheduler schedule the kill switch creates
(REPORT_DELAY_MINUTES after it handled a leaked key; docs/killswitch.md). Read-only:
1. Look up what the key did with CloudTrail LookupEvents, region by region.
2. Store the report in the DynamoDB action log (full key ID and resource names).
3. Send one alert: high-risk calls first, then every call grouped by region, event name
   and error code. Key IDs are masked to the last 4 characters, in alerts and logs.

Input (built by killswitch.handler.schedule_report):
    {"key_id", "user", "account_id", "trigger", "triggered_at"}
"""

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import cache
from typing import Any

import boto3
from botocore.config import Config as BotoConfig

from tripwire.common import notify, regions, state
from tripwire.common.config import load_config
from tripwire.killswitch.events import mask_key
from tripwire.killswitch.handler import error_code, send_alert
from tripwire.report.cloudtrail import (
    MAX_PAGES,
    MAX_STORED_GROUPS,
    MAX_STORED_HIGH_RISK,
    PAGE_SIZE,
    Call,
    RegionResult,
    groups,
    high_risk_calls,
    lookup_region,
    mask_keys,
)

logger = logging.getLogger()
logger.setLevel(logging.INFO)

GLOBAL_REGION = "us-east-1"  # IAM/STS events are only in this region's Event history
BUDGET_RESERVE_MS = 60_000  # stop looking up with this much Lambda time left


@cache
def _dynamodb():
    return boto3.resource("dynamodb")


@cache
def _cloudtrail(region: str):
    # LookupEvents allows 2 requests/s per region. Adaptive mode backs off on
    # ThrottlingException and then rate-limits on the client side.
    retries = {"mode": "adaptive", "total_max_attempts": 10}
    return boto3.client("cloudtrail", region_name=region, config=BotoConfig(retries=retries))


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass
class Lookup:
    """Everything the report found, per region."""

    start: datetime
    end: datetime
    results: dict[str, RegionResult] = field(default_factory=dict)
    not_checked: list[str] = field(default_factory=list)  # time budget ran out first
    regions_error: str = ""  # couldn't list regions: only us-east-1 was checked

    @property
    def calls(self) -> list[Call]:
        return [c for r in self.results.values() for c in r.calls]

    @property
    def failed(self) -> dict[str, str]:
        return {region: r.error for region, r in self.results.items() if r.error}

    @property
    def truncated(self) -> list[str]:
        return [region for region, r in self.results.items() if r.truncated]


def run_lookups(cloudtrail_for, region_names, key_id, start, end, out_of_time) -> Lookup:
    lookup = Lookup(start=start, end=end)
    for region in region_names:
        if out_of_time():
            lookup.not_checked.append(region)
            continue
        lookup.results[region] = lookup_region(
            cloudtrail_for(region), region, key_id, start, end, out_of_time
        )
    return lookup


def _hm(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%H:%MZ")


def call_line(c: Call) -> str:
    what = f"{_hm(c.time)} {c.region} {c.name}"
    if c.resources:
        what += f" {', '.join(c.resources)}"
    if c.ip:
        what += f" from {c.ip}"
    return f"• {what}: failed ({c.error})" if c.error else f"• ⚠️ {what}: succeeded"


def group_line(region: str, name: str, error: str, count: int) -> str:
    line = f"• {region} {name} ×{count}"
    return f"{line}, failed ({error})" if error else line


def build_message(request: dict[str, Any], lookup: Lookup, hours: int, saved: str) -> str:
    """The alert. `saved` is "" when the action log write worked, else its error code."""
    calls = lookup.calls
    active = sorted({c.region for c in calls})
    header = f"🔎 CloudTripwire activity report: key {mask_key(request['key_id'])}"
    intro = [
        f"User: {request.get('user') or 'unknown'} · Account: "
        f"{request.get('account_id') or 'unknown'}",
        f"Window: last {hours} h, to {lookup.end:%Y-%m-%d %H:%M}Z. Found {len(calls)} calls"
        f" in {len(active)} of {len(lookup.results)} regions checked.",
    ]
    body: list[str] = []
    if risky := high_risk_calls(calls):
        body += ["High-risk calls:", *(call_line(c) for c in risky)]
    if calls:
        body += ["All calls by region:", *(group_line(*g) for g in groups(calls))]
    else:
        body.append("• No recorded calls by this key in the window.")

    footer = []
    if lookup.regions_error:
        footer.append(f"Couldn't list regions ({lookup.regions_error}); only checked us-east-1.")
    if failed := lookup.failed:
        footer.append("Couldn't check: " + ", ".join(f"{r} ({e})" for r, e in failed.items()))
    if lookup.truncated:
        footer.append(
            f"Stopped early in {', '.join(lookup.truncated)} (over {MAX_PAGES * PAGE_SIZE}"
            " calls or out of time); see CloudTrail Event history."
        )
    if lookup.not_checked:
        footer.append(f"Not checked (out of time): {', '.join(lookup.not_checked)}")
    footer.append(
        f"Couldn't save the full report ({saved})."
        if saved
        else "Full report (unmasked resource names): DynamoDB action log, activity_report."
    )
    footer.append("CloudTrail can lag up to 15 min: check Event history for anything later.")
    return mask_keys(notify.fit_message(header, intro + body, footer))


def report_item(request: dict[str, Any], lookup: Lookup, hours: int) -> dict[str, Any]:
    calls = lookup.calls
    return {
        "key_user": request.get("user") or "",
        "account_id": request.get("account_id") or "",
        "trigger": request.get("trigger") or "",
        "triggered_at": request.get("triggered_at") or "",
        "lookback_hours": hours,
        "lookback_start": lookup.start.isoformat(),
        "lookback_end": lookup.end.isoformat(),
        "regions_checked": sorted(lookup.results),
        "regions_failed": lookup.failed,
        "regions_truncated": lookup.truncated,
        "regions_not_checked": lookup.not_checked,
        "total_calls": len(calls),
        "groups": [
            {"region": r, "event": n, "error": e, "count": k}
            for r, n, e, k in groups(calls)[:MAX_STORED_GROUPS]
        ],
        "high_risk": [c.to_item() for c in high_risk_calls(calls)[:MAX_STORED_HIGH_RISK]],
    }


def parse_request(event: Any) -> dict[str, Any] | None:
    if isinstance(event, dict) and isinstance(event.get("key_id"), str) and event["key_id"]:
        return event
    return None


def _region_names(configured) -> tuple[list[str], str]:
    """Enabled regions (limited by `regions` config) plus us-east-1 for IAM/STS events."""
    try:
        names = regions.enabled_regions(configured)
    except Exception as e:
        return [GLOBAL_REGION], error_code(e)
    return sorted({*names, GLOBAL_REGION}), ""


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    started = time.monotonic()
    request = parse_request(event)
    if request is None:
        logger.warning(json.dumps({"event": "report_skipped", "reason": "no key_id in input"}))
        return {"status": "skipped"}
    config = load_config()
    key, hours, now = request["key_id"], config.report_lookback_hours, _now()

    def out_of_time() -> bool:
        return context is not None and context.get_remaining_time_in_millis() < BUDGET_RESERVE_MS

    region_names, regions_error = _region_names(config.regions)
    lookup = run_lookups(
        _cloudtrail, region_names, key, now - timedelta(hours=hours), now, out_of_time
    )
    lookup.regions_error = regions_error

    saved = ""
    try:
        state.log_report(
            _dynamodb().Table(config.state_table), key, report_item(request, lookup, hours), now
        )
    except Exception as e:  # the alert still goes out
        saved = error_code(e)
        logger.error(json.dumps({"event": "report_save_failed", "error": saved}))

    send_alert(build_message(request, lookup, hours, saved), config)
    summary = {
        "status": "reported",
        "key": mask_key(key),
        "regions_checked": len(lookup.results),
        "calls": len(lookup.calls),
        "high_risk": len(high_risk_calls(lookup.calls)),
        "regions_failed": lookup.failed,
        "regions_truncated": lookup.truncated,
        "regions_not_checked": lookup.not_checked,
        "saved": not saved,
        "duration_s": round(time.monotonic() - started, 2),
    }
    logger.info(json.dumps({"event": "report_summary"} | summary))
    return summary
