"""Activity report: CloudTrail parsing/grouping, lookup paging, and the handler.

moto doesn't implement cloudtrail LookupEvents, so CloudTrail is stubbed with botocore
Stubber and the pages in tests/fixtures/cloudtrail_lookup_events.json.
"""

import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
import pytest
from boto3.dynamodb.conditions import Key
from botocore.stub import Stubber

from tests.helpers import create_state_table, dynamodb
from tripwire.common import notify, regions
from tripwire.report import handler
from tripwire.report.cloudtrail import (
    Call,
    groups,
    high_risk_calls,
    lookup_region,
    mask_keys,
    to_call,
)

KEY = "AKIAEXAMPLE0000TEST"
NEW_KEY = "AKIAEXAMPLE0000NEWK"  # created by the "attacker" in the fixture
TABLE = "cloudtripwire-state"
NOW = datetime(2026, 11, 22, 12, 0, tzinfo=UTC)
START = NOW - timedelta(hours=24)
FIXTURES = Path(__file__).parent.parent / "fixtures"


def pages(region: str) -> list[dict]:
    data = json.loads((FIXTURES / "cloudtrail_lookup_events.json").read_text(encoding="utf-8"))
    out = data[region]
    for page in out:  # boto3 returns datetimes; Stubber passes the dict through as is
        for e in page["Events"]:
            e["EventTime"] = datetime.fromisoformat(e["EventTime"].replace("Z", "+00:00"))
    return out


def expected(token: str | None = None) -> dict:
    params = {
        "LookupAttributes": [{"AttributeKey": "AccessKeyId", "AttributeValue": KEY}],
        "StartTime": START,
        "EndTime": NOW,
        "MaxResults": 50,
    }
    return params | ({"NextToken": token} if token else {})


def stubbed(region: str, responses: list[dict | str]) -> tuple:
    """A real cloudtrail client whose calls return `responses` in order (str = error code)."""
    # Fake credentials: without them botocore searches for some (incl. the instance
    # metadata service), which costs ~2 s per test.
    client = boto3.client(
        "cloudtrail",
        region_name=region,
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    stub = Stubber(client)
    token = None
    for r in responses:
        if isinstance(r, str):
            stub.add_client_error("lookup_events", service_error_code=r, expected_params=None)
        else:
            stub.add_response("lookup_events", r, expected(token))
            token = r.get("NextToken")
    stub.activate()
    return client, stub


def never() -> bool:
    return False


def call(name: str, error: str = "", region: str = "us-east-1", minute: int = 0) -> Call:
    return Call(NOW + timedelta(minutes=minute), region, name, "x.amazonaws.com", error, "", ())


# --- pure parsing and grouping ---------------------------------------------


def test_to_call_reads_error_ip_and_resources_from_the_raw_record():
    create_user = pages("us-east-1")[0]["Events"][1]
    c = to_call(create_user, "us-east-1")
    assert (c.name, c.error, c.ip, c.resources) == (
        "CreateUser",
        "AccessDenied",
        "203.0.113.7",
        ("backdoor",),
    )
    assert c.high_risk


@pytest.mark.parametrize("raw", ["not json", "[1, 2]", None])
def test_to_call_survives_a_bad_raw_record(raw):
    event = {"EventTime": NOW, "EventName": "ListBuckets", "CloudTrailEvent": raw}
    c = to_call(event, "eu-west-1")
    assert (c.name, c.error, c.ip, c.resources) == ("ListBuckets", "", "", ())


def test_groups_put_high_risk_first_and_split_by_error_code():
    calls = [
        call("DescribeInstances"),
        call("DescribeInstances"),
        call("RunInstances", "Client.UnauthorizedOperation", "eu-west-1"),
        call("RunInstances", "Client.UnauthorizedOperation", "eu-west-1"),
        call("RunInstances", region="eu-west-1"),
        call("CreateUser", "AccessDenied"),
    ]
    assert groups(calls) == [
        ("eu-west-1", "RunInstances", "Client.UnauthorizedOperation", 2),
        ("eu-west-1", "RunInstances", "", 1),
        ("us-east-1", "CreateUser", "AccessDenied", 1),
        ("us-east-1", "DescribeInstances", "", 2),
    ]


def test_high_risk_calls_sorted_by_time():
    calls = [call("CreateUser", minute=5), call("ListBuckets"), call("RunInstances", minute=1)]
    assert [c.name for c in high_risk_calls(calls)] == ["RunInstances", "CreateUser"]


def test_mask_keys_masks_permanent_and_temporary_keys():
    text = f"{KEY} ASIAEXAMPLE00000TMP1 and AKIAIOSFODNN7EXAMPLE, not AKIA1"
    assert mask_keys(text) == "****TEST ****TMP1 and ****MPLE, not AKIA1"


# --- lookup_region (Stubber) -----------------------------------------------


def test_lookup_follows_next_token_across_pages():
    client, stub = stubbed("us-east-1", pages("us-east-1"))
    result = lookup_region(client, "us-east-1", KEY, START, NOW, never)
    stub.assert_no_pending_responses()
    assert [c.name for c in result.calls] == [
        "GetCallerIdentity",
        "CreateUser",
        "CreateAccessKey",
        "DescribeInstances",
        "DescribeInstances",
    ]
    assert not result.truncated and result.error == ""


def test_lookup_stops_at_the_page_cap():
    client, _ = stubbed("us-east-1", pages("us-east-1")[:1])
    result = lookup_region(client, "us-east-1", KEY, START, NOW, never, max_pages=1)
    assert len(result.calls) == 2 and result.truncated


def test_lookup_stops_when_out_of_time():
    client, _ = stubbed("us-east-1", pages("us-east-1")[:1])
    result = lookup_region(client, "us-east-1", KEY, START, NOW, lambda: True)
    assert len(result.calls) == 2 and result.truncated


def test_throttled_past_retries_keeps_earlier_calls_and_reports_the_code():
    client, _ = stubbed("us-east-1", [pages("us-east-1")[0], "ThrottlingException"])
    result = lookup_region(client, "us-east-1", KEY, START, NOW, never)
    assert len(result.calls) == 2 and result.error == "ThrottlingException"


def test_cloudtrail_client_uses_adaptive_retries(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    handler._cloudtrail.cache_clear()
    retries = handler._cloudtrail("eu-west-1").meta.config.retries
    handler._cloudtrail.cache_clear()
    assert retries == {"mode": "adaptive", "total_max_attempts": 10}


# --- handler ----------------------------------------------------------------


class Context:
    """Fake Lambda context: each call to get_remaining_time_in_millis uses up `step` ms."""

    def __init__(self, remaining_ms: int, step: int = 0):
        self.remaining, self.step = remaining_ms, step

    def get_remaining_time_in_millis(self) -> int:
        self.remaining -= self.step
        return self.remaining


@pytest.fixture
def rep(aws, monkeypatch):
    monkeypatch.setenv("STATE_TABLE", TABLE)
    monkeypatch.setattr(handler, "_dynamodb", dynamodb)
    monkeypatch.setattr(handler, "_now", lambda: NOW)
    monkeypatch.setattr(regions, "enabled_regions", lambda configured: ["eu-west-1"])
    create_state_table(TABLE)
    sent: list[str] = []
    monkeypatch.setattr(notify, "send", lambda msg, *a: sent.append(msg) or {"telegram": True})
    clients = {
        "us-east-1": stubbed("us-east-1", pages("us-east-1"))[0],
        "eu-west-1": stubbed("eu-west-1", pages("eu-west-1"))[0],
    }
    monkeypatch.setattr(handler, "_cloudtrail", lambda region: clients[region])
    return sent


def request(**kw) -> dict:
    return {
        "key_id": KEY,
        "user": "bob",
        "account_id": "123456789012",
        "trigger": "health: AWS_RISK_CREDENTIALS_EXPOSED",
        "triggered_at": (NOW - timedelta(minutes=20)).isoformat(),
    } | kw


def stored() -> list[dict]:
    resp = dynamodb().Table(TABLE).query(KeyConditionExpression=Key("pk").eq("ACTION#2026-11-22"))
    return resp["Items"]


def test_report_lists_high_risk_first_and_denied_calls_under_their_error_code(rep):
    summary = handler.handler(request(), None)

    assert summary["status"] == "reported"
    assert summary["regions_checked"] == 2  # eu-west-1 + us-east-1 (always, for IAM/STS)
    assert summary["calls"] == 7 and summary["high_risk"] == 4
    [msg] = rep
    assert msg.startswith("🔎 CloudTripwire activity report: key ****TEST")
    assert "User: bob · Account: 123456789012" in msg
    assert "Found 7 calls in 2 of 2 regions checked." in msg
    assert msg.index("High-risk calls:") < msg.index("All calls by region:")
    assert "11:41Z us-east-1 CreateUser backdoor from 203.0.113.7: failed (AccessDenied)" in msg
    assert "⚠️ 11:42Z us-east-1 CreateAccessKey ****NEWK, bob from 203.0.113.7: succeeded" in msg
    assert "• eu-west-1 RunInstances ×2, failed (Client.UnauthorizedOperation)" in msg
    assert "• us-east-1 DescribeInstances ×2" in msg
    assert "Full report (unmasked resource names): DynamoDB action log" in msg
    assert KEY not in msg and NEW_KEY not in msg


def test_report_is_stored_in_the_action_log_with_full_names(rep):
    handler.handler(request(), None)

    [item] = stored()
    assert item["action"] == "activity_report" and item["resource_id"] == KEY
    assert item["key_user"] == "bob" and item["lookback_hours"] == 24
    assert item["lookback_start"] == START.isoformat()
    assert item["regions_checked"] == ["eu-west-1", "us-east-1"]
    assert item["total_calls"] == 7
    assert {"region": "eu-west-1", "event": "RunInstances", "count": 2} | {
        "error": "Client.UnauthorizedOperation"
    } in item["groups"]
    created = next(h for h in item["high_risk"] if h["event"] == "CreateAccessKey")
    assert NEW_KEY in created["resources"]  # the user needs it to deactivate that key too


def test_no_calls_says_so(rep, monkeypatch):
    empty = {
        "us-east-1": stubbed("us-east-1", [{"Events": []}])[0],
        "eu-west-1": stubbed("eu-west-1", [{"Events": []}])[0],
    }
    monkeypatch.setattr(handler, "_cloudtrail", lambda region: empty[region])
    summary = handler.handler(request(), None)
    assert summary["calls"] == 0
    assert "No recorded calls by this key in the window." in rep[0]


def test_one_failing_region_does_not_stop_the_others(rep, monkeypatch):
    clients = {
        "us-east-1": stubbed("us-east-1", pages("us-east-1"))[0],
        "eu-west-1": stubbed("eu-west-1", ["AccessDeniedException"])[0],
    }
    monkeypatch.setattr(handler, "_cloudtrail", lambda region: clients[region])
    summary = handler.handler(request(), None)
    assert summary["calls"] == 5
    assert summary["regions_failed"] == {"eu-west-1": "AccessDeniedException"}
    assert "Couldn't check: eu-west-1 (AccessDeniedException)" in rep[0]


def test_time_budget_lists_regions_not_checked(rep):
    # 60.5 s left at the first check, 59.5 s at the second: eu-west-1 runs, us-east-1 doesn't.
    summary = handler.handler(request(), Context(remaining_ms=61_500, step=1_000))
    assert summary["regions_not_checked"] == ["us-east-1"]
    assert "Not checked (out of time): us-east-1" in rep[0]


def test_region_list_failure_still_checks_us_east_1(rep, monkeypatch):
    def fail(configured):
        raise RuntimeError("boom")

    monkeypatch.setattr(regions, "enabled_regions", fail)
    summary = handler.handler(request(), None)
    assert summary["regions_checked"] == 1
    assert "Couldn't list regions (RuntimeError); only checked us-east-1." in rep[0]


def test_save_failure_still_sends_the_alert(rep, monkeypatch):
    def fail(*a, **kw):
        raise RuntimeError("dynamodb down")

    monkeypatch.setattr(handler.state, "log_report", fail)
    summary = handler.handler(request(), None)
    assert summary["saved"] is False
    assert "Couldn't save the full report (RuntimeError)." in rep[0]


def test_long_reports_fit_the_message_limit(rep, monkeypatch):
    many = [
        {
            "EventId": str(i),
            "EventName": f"Action{i}",
            "EventTime": NOW,
            "CloudTrailEvent": "{}",
        }
        for i in range(150)
    ]
    big = {
        "us-east-1": stubbed("us-east-1", [{"Events": many}])[0],
        "eu-west-1": stubbed("eu-west-1", [{"Events": many}])[0],
    }
    monkeypatch.setattr(handler, "_cloudtrail", lambda region: big[region])
    handler.handler(request(), None)
    assert len(rep[0]) < notify.MAX_CHARS
    assert "more" in rep[0] and "CloudTrail can lag" in rep[0]  # footer never cut


@pytest.mark.parametrize("event", [{}, {"key_id": ""}, {"key_id": 5}, "nope", None])
def test_input_without_a_key_is_skipped(rep, event):
    assert handler.handler(event, None) == {"status": "skipped"}
    assert rep == []


def test_no_full_key_in_logs(rep, caplog):
    with caplog.at_level(logging.INFO):  # the Lambda's level (handler sets INFO)
        summary = handler.handler(request(), None)
    assert summary["key"] == "****TEST"
    assert KEY not in caplog.text and NEW_KEY not in caplog.text
