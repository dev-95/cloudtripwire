from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest

from tests.helpers import dynamodb
from tripwire.common import state
from tripwire.common.models import Action, Finding

T0 = datetime(2026, 10, 1, 13, 0, tzinfo=UTC)


@pytest.fixture
def table(aws):
    return dynamodb().create_table(
        TableName="cloudtripwire-state",
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
    )


def finding(
    resource_id: str = "vol-1",
    region: str = "us-east-1",
    cost: float = 1.6,
    detector: str = "ebs_unattached",
) -> Finding:
    return Finding(
        detector=detector,
        resource_id=resource_id,
        region=region,
        monthly_cost_usd=cost,
        age_days=None,
        reason="r",
        fix_command="f",
    )


def get(table, f: Finding) -> dict:
    key = {"pk": f"FINDING#{f.region}#{f.resource_id}", "sk": f.detector}
    return table.get_item(Key=key)["Item"]


# --- findings ---


def test_record_new_finding(table):
    [out] = state.record_findings(table, [finding()], T0)

    assert out.age_days == 0
    item = get(table, finding())
    assert item["first_seen"] == item["last_seen"] == T0.isoformat()
    assert item["status"] == "open"
    assert item["monthly_cost_usd"] == Decimal("1.6")  # stored as Decimal, not float


def test_record_keeps_first_seen(table):
    state.record_findings(table, [finding()], T0)
    [out] = state.record_findings(table, [finding(cost=2.0)], T0 + timedelta(days=3, hours=1))

    assert out.age_days == 3
    item = get(table, finding())
    assert item["first_seen"] == T0.isoformat()
    assert item["last_seen"] == (T0 + timedelta(days=3, hours=1)).isoformat()
    assert item["monthly_cost_usd"] == Decimal("2")


def test_open_findings_reads_floats(table):
    state.record_findings(table, [finding(cost=32.85)], T0)

    [item] = state.open_findings(table)

    assert item["monthly_cost_usd"] == 32.85
    assert isinstance(item["monthly_cost_usd"], float)


EBS_US = [("us-east-1", "ebs_unattached")]


def test_resolve_missing_resolves_only_unflagged(table):
    keep, gone = finding("vol-keep"), finding("vol-gone")
    state.record_findings(table, [keep, gone], T0)
    later = T0 + timedelta(days=1)

    resolved = state.resolve_missing(table, [keep], EBS_US, later)

    assert [r["resource_id"] for r in resolved] == ["vol-gone"]
    assert get(table, gone)["status"] == "resolved"
    assert get(table, gone)["resolved_at"] == later.isoformat()
    assert get(table, keep)["status"] == "open"


def test_resolve_missing_never_touches_failed_region(table):
    broken = finding("vol-eu", region="eu-west-3")
    state.record_findings(table, [broken], T0)

    # eu-west-3 errored this run, so none of its pairs are in `scanned`.
    resolved = state.resolve_missing(table, [], EBS_US, T0 + timedelta(days=1))

    assert resolved == []
    assert get(table, broken)["status"] == "open"


def test_resolve_missing_is_per_detector_within_a_region(table):
    ebs = finding("vol-1", region="ca-central-1")
    nat = finding("nat-1", region="ca-central-1", detector="nat_idle")
    state.record_findings(table, [ebs, nat], T0)

    # nat_idle failed in ca-central-1; ebs_unattached ran and no longer flags vol-1.
    scanned = [("ca-central-1", "ebs_unattached")]
    resolved = state.resolve_missing(table, [], scanned, T0 + timedelta(days=1))

    assert [r["resource_id"] for r in resolved] == ["vol-1"]
    assert get(table, ebs)["status"] == "resolved"
    assert get(table, nat)["status"] == "open"


def test_resolve_ignores_already_resolved(table):
    state.record_findings(table, [finding()], T0)
    state.resolve_missing(table, [], EBS_US, T0 + timedelta(days=1))

    assert state.resolve_missing(table, [], EBS_US, T0 + timedelta(days=2)) == []
    assert get(table, finding())["resolved_at"] == (T0 + timedelta(days=1)).isoformat()


def test_reopened_finding_starts_new_first_seen(table):
    state.record_findings(table, [finding()], T0)
    state.resolve_missing(table, [], EBS_US, T0 + timedelta(days=1))
    back = T0 + timedelta(days=5)

    [out] = state.record_findings(table, [finding()], back)

    assert out.age_days == 0
    item = get(table, finding())
    assert item["status"] == "open"
    assert item["first_seen"] == back.isoformat()
    assert "resolved_at" not in item


# --- action log ---


def test_log_action_with_expiry(table):
    ts = datetime(2026, 10, 20, 18, 5, 30, tzinfo=UTC)
    action = Action(
        action="stop_instance",
        resource_id="i-0123456789abcdef0",
        region="us-east-1",
        mode="enforce",
        performed=True,
        timestamp=ts,
        reason="ttl 4h expired",
        undo_command="aws ec2 start-instances --instance-ids i-0123456789abcdef0",
    )

    state.log_action(table, action)

    item = table.get_item(
        Key={"pk": "ACTION#2026-10-20", "sk": f"{ts.isoformat()}#i-0123456789abcdef0"}
    )["Item"]
    assert item["performed"] is True
    assert item["undo_command"] == action.undo_command
    assert item["expires_at"] == int((ts + timedelta(days=90)).timestamp())


def test_log_report_uses_action_log_keys_and_expiry(table):
    ts = datetime(2026, 11, 22, 12, 20, tzinfo=UTC)
    report = {"total_calls": 2, "groups": [{"region": "us-east-1", "event": "X", "count": 2}]}

    state.log_report(table, "AKIAEXAMPLE0000TEST", report, ts)

    item = table.get_item(
        Key={"pk": "ACTION#2026-11-22", "sk": f"{ts.isoformat()}#AKIAEXAMPLE0000TEST"}
    )["Item"]
    assert item["action"] == "activity_report"
    assert item["performed"] is False
    assert item["resource_id"] == "AKIAEXAMPLE0000TEST"
    assert item["total_calls"] == 2 and item["groups"][0]["event"] == "X"
    assert item["expires_at"] == int((ts + timedelta(days=90)).timestamp())


# --- alert dedup ---


def test_should_alert_once_per_resource_and_type(table):
    assert state.should_alert(table, "i-1", "ttl_warning", T0) is True
    assert state.should_alert(table, "i-1", "ttl_warning", T0 + timedelta(hours=1)) is False
    assert state.should_alert(table, "i-1", "ttl_unreadable", T0) is True
    assert state.should_alert(table, "i-2", "ttl_warning", T0) is True


def test_should_alert_keep_for_sets_ttl(table):
    state.should_alert(table, "i-1", "short", T0, keep_for=timedelta(days=2))
    state.should_alert(table, "i-1", "forever", T0)
    short = table.get_item(Key={"pk": "ALERT#i-1", "sk": "short"})["Item"]
    forever = table.get_item(Key={"pk": "ALERT#i-1", "sk": "forever"})["Item"]
    assert short[state.TTL_ATTRIBUTE] == int((T0 + timedelta(days=2)).timestamp())
    assert state.TTL_ATTRIBUTE not in forever
