import io
import json
import logging
import urllib.error
import urllib.request

import pytest

from tests.helpers import client
from tripwire.common import notify
from tripwire.common.config import Config
from tripwire.common.models import Finding

FAKE_TOKEN = "123456:FAKE-TELEGRAM-TOKEN-for-tests"
FAKE_CHAT = "-100000000000"


def finding(rid: str, cost: float, detector: str = "ebs_unattached", age=None) -> Finding:
    return Finding(
        detector=detector,
        resource_id=rid,
        region="us-east-1",
        monthly_cost_usd=cost,
        age_days=age,
        reason="not attached to any instance",
        fix_command=f"aws ec2 delete-volume --volume-id {rid}",
    )


# --- format_digest ---


def test_digest_sorted_by_cost_with_total_and_mode():
    msg = notify.format_digest(
        [
            finding("vol-small", 1.60, age=12),
            finding("nat-big", 32.85, detector="nat_idle"),
            finding("eip-mid", 3.65, detector="eip_unassociated"),
        ]
    )
    lines = msg.splitlines()

    assert lines[0] == "🧟 CloudTripwire: 3 zombies found, about $38/month"
    assert lines[1].startswith("• NAT gateway nat-big (us-east-1): $32.85/mo")
    assert lines[2].startswith("• Elastic IP eip-mid (us-east-1): $3.65/mo")
    assert lines[3].startswith("• EBS volume vol-small (us-east-1): $1.60/mo")
    assert lines[3].endswith("flagged for 12 days")
    assert lines[-1] == "Mode: report only (the sweep never changes anything)"


def test_digest_total_rounds_half_up_and_singular():
    msg = notify.format_digest([finding("vol-1", 2.50)])

    assert msg.splitlines()[0] == "🧟 CloudTripwire: 1 zombie found, about $3/month"


def test_digest_all_clear():
    assert notify.format_digest([]) == (
        "✅ CloudTripwire: no zombies found\nMode: report only (the sweep never changes anything)"
    )


def test_digest_failure_warning_with_findings():
    msg = notify.format_digest([finding("vol-1", 1.0)], checks_failed=2)

    assert msg.splitlines()[-2:] == [
        "Warning: 2 checks failed, see logs",
        "Mode: report only (the sweep never changes anything)",
    ]


def test_digest_failures_without_findings_is_not_an_all_clear():
    msg = notify.format_digest([], checks_failed=1)

    assert "✅" not in msg
    assert msg == (
        "⚠️ CloudTripwire: no zombies found in the checks that ran\n"
        "Warning: 1 check failed, see logs\n"
        "Mode: report only (the sweep never changes anything)"
    )


def test_digest_truncation_keeps_failure_warning():
    findings = [finding(f"vol-{i:04d}", 1.0) for i in range(200)]

    msg = notify.format_digest(findings, checks_failed=3)

    assert len(msg) < notify.MAX_CHARS
    assert "Warning: 3 checks failed, see logs" in msg.splitlines()


def test_digest_truncates_under_limit_with_more_line():
    findings = [finding(f"vol-{i:04d}", 1.0) for i in range(200)]

    msg = notify.format_digest(findings)

    assert len(msg) < notify.MAX_CHARS
    shown = sum(1 for line in msg.splitlines() if line.startswith("• "))
    assert 0 < shown < 200
    assert f"+{200 - shown} more" in msg.splitlines()
    assert msg.splitlines()[-1] == "Mode: report only (the sweep never changes anything)"
    assert "about $200/month" in msg  # total covers hidden findings too


def test_digest_no_more_line_when_everything_fits():
    msg = notify.format_digest([finding("vol-1", 1.0)])

    assert "more" not in msg


# --- send ---


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def channels(aws):
    ssm, sns = client("ssm"), client("sns")
    ssm.put_parameter(Name=notify.TELEGRAM_TOKEN_PARAM, Value=FAKE_TOKEN, Type="SecureString")
    ssm.put_parameter(Name=notify.TELEGRAM_CHAT_PARAM, Value=FAKE_CHAT, Type="SecureString")
    arn = sns.create_topic(Name="cloudtripwire-alerts")["TopicArn"]
    cfg = Config(channels=("telegram", "email"), alert_email="a@b.co", alert_topic_arn=arn)
    return cfg, ssm, sns


def test_send_telegram_and_email(channels, monkeypatch):
    cfg, ssm, sns = channels
    sent = []

    def fake_urlopen(req, timeout):
        sent.append((req, timeout))
        return FakeResponse(b'{"ok": true}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    result = notify.send("hello\nworld", "🧟 CloudTripwire: 1 zombie", cfg, ssm, sns)

    assert result == {"telegram": True, "email": True}
    [(req, timeout)] = sent
    assert timeout == 15  # literal on purpose: a live send took ~10 s, keep the headroom
    assert req.get_method() == "POST"
    assert req.full_url == f"https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage"
    assert json.loads(req.data) == {"chat_id": FAKE_CHAT, "text": "hello\nworld"}  # no parse_mode


@pytest.mark.parametrize(
    "error",
    [
        urllib.error.HTTPError(
            f"https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage", 401, "Unauthorized", {}, None
        ),
        urllib.error.URLError(f"bad url https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage"),
        TimeoutError(f"timed out: bot{FAKE_TOKEN}"),
    ],
)
def test_telegram_failure_never_leaks_token_and_email_still_sent(
    channels, monkeypatch, caplog, error
):
    cfg, ssm, sns = channels

    def failing_urlopen(req, timeout):
        raise error

    monkeypatch.setattr(urllib.request, "urlopen", failing_urlopen)
    caplog.set_level(logging.DEBUG)

    result = notify.send("hello", "subject", cfg, ssm, sns)

    assert result == {"telegram": False, "email": True}
    assert "notify_failed" in caplog.text
    assert FAKE_TOKEN not in caplog.text
    assert "123456" not in caplog.text


def telegram_http_error(status: int, body: bytes) -> urllib.error.HTTPError:
    url = f"https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage"
    return urllib.error.HTTPError(url, status, "error", {}, io.BytesIO(body))


def failure_events(caplog) -> list[dict]:
    return [
        json.loads(r.getMessage())
        for r in caplog.records
        if r.name == "tripwire.common.notify" and "notify_failed" in r.getMessage()
    ]


def raise_on_urlopen(monkeypatch, error: Exception) -> None:
    def failing_urlopen(req, timeout):
        raise error

    monkeypatch.setattr(urllib.request, "urlopen", failing_urlopen)


def test_telegram_error_logs_description(channels, monkeypatch, caplog):
    cfg, ssm, sns = channels
    body = b'{"ok": false, "error_code": 400, "description": "Bad Request: chat not found"}'
    raise_on_urlopen(monkeypatch, telegram_http_error(400, body))
    caplog.set_level(logging.DEBUG)

    assert notify.send("hello", "s", cfg, ssm, sns) == {"telegram": False, "email": True}

    [event] = failure_events(caplog)
    assert event == {
        "event": "notify_failed",
        "channel": "telegram",
        "error": "TelegramError",
        "status": 400,
        "description": "Bad Request: chat not found",
    }
    assert FAKE_TOKEN not in caplog.text


def test_telegram_description_is_scrubbed_of_token(channels, monkeypatch, caplog):
    cfg, ssm, sns = channels
    body = json.dumps({"ok": False, "description": f"bad token bot{FAKE_TOKEN} for bot 123456"})
    raise_on_urlopen(monkeypatch, telegram_http_error(401, body.encode()))
    caplog.set_level(logging.DEBUG)

    notify.send("hello", "s", cfg, ssm, sns)

    [event] = failure_events(caplog)
    assert event["status"] == 401
    assert event["description"] == "bad token bot<redacted> for bot <redacted>"
    assert FAKE_TOKEN not in caplog.text
    assert "123456" not in caplog.text


def test_telegram_error_without_json_body_logs_status_only(channels, monkeypatch, caplog):
    cfg, ssm, sns = channels
    raise_on_urlopen(monkeypatch, telegram_http_error(502, b"<html>Bad Gateway</html>"))

    notify.send("hello", "s", cfg, ssm, sns)

    [event] = failure_events(caplog)
    assert event["status"] == 502
    assert "description" not in event


@pytest.mark.parametrize(
    "unset",
    [
        [notify.TELEGRAM_CHAT_PARAM],
        [notify.TELEGRAM_TOKEN_PARAM],
        [notify.TELEGRAM_TOKEN_PARAM, notify.TELEGRAM_CHAT_PARAM],
    ],
)
def test_placeholder_secret_logs_not_configured_without_calling_telegram(
    channels, monkeypatch, caplog, unset
):
    cfg, ssm, sns = channels
    for name in unset:
        ssm.put_parameter(Name=name, Value="REPLACE_ME", Type="SecureString", Overwrite=True)
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda *a, **k: pytest.fail("Telegram must not be called")
    )

    assert notify.send("hello", "s", cfg, ssm, sns) == {"telegram": False, "email": True}

    [event] = failure_events(caplog)
    assert event["error"] == "TelegramNotConfigured"
    assert event["reason"] == f"Telegram not configured: {', '.join(unset)} still REPLACE_ME"
    assert FAKE_TOKEN not in caplog.text
    assert FAKE_CHAT not in caplog.text


def test_telegram_ok_false_counts_as_failure(channels, monkeypatch, caplog):
    cfg, ssm, sns = channels
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda req, timeout: FakeResponse(b'{"ok": false, "description": "Forbidden"}'),
    )

    assert notify.send("hello", "s", cfg, ssm, sns)["telegram"] is False
    [event] = failure_events(caplog)
    assert event["description"] == "Forbidden"


def test_missing_ssm_parameter_fails_only_telegram(channels, monkeypatch, caplog):
    cfg, ssm, sns = channels
    ssm.delete_parameter(Name=notify.TELEGRAM_TOKEN_PARAM)

    result = notify.send("hello", "s", cfg, ssm, sns)

    assert result == {"telegram": False, "email": True}
    assert "ParameterNotFound" in caplog.text


def test_email_without_topic_arn_fails(channels):
    _, ssm, sns = channels
    cfg = Config(channels=("email",), alert_email="a@b.co")

    assert notify.send("hello", "s", cfg, ssm, sns) == {"email": False}


# --- slack ---

# Kept short on purpose: a realistic-length path would trip gitleaks' slack-webhook rule.
FAKE_WEBHOOK = "https://hooks.slack.com/services/TFAKE/BFAKE/fakeSlackSecret"


@pytest.fixture
def slack(channels):
    cfg, ssm, sns = channels
    ssm.put_parameter(Name=notify.SLACK_WEBHOOK_PARAM, Value=FAKE_WEBHOOK, Type="SecureString")
    cfg = Config(
        channels=("slack", "email"),
        alert_email="a@b.co",
        alert_topic_arn=cfg.alert_topic_arn,
    )
    return cfg, ssm, sns


def test_send_slack_posts_escaped_text(slack, monkeypatch):
    cfg, ssm, sns = slack
    sent = []

    def fake_urlopen(req, timeout):
        sent.append((req, timeout))
        return FakeResponse(b"ok")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    result = notify.send("a < b & c > d\nline 2", "s", cfg, ssm, sns)

    assert result == {"slack": True, "email": True}
    [(req, timeout)] = sent
    assert timeout == 15
    assert req.get_method() == "POST"
    assert req.full_url == FAKE_WEBHOOK
    assert json.loads(req.data) == {"text": "a &lt; b &amp; c &gt; d\nline 2"}


def test_slack_webhook_value_is_trimmed(slack, monkeypatch):
    cfg, ssm, sns = slack
    ssm.put_parameter(
        Name=notify.SLACK_WEBHOOK_PARAM,
        Value=f"  {FAKE_WEBHOOK}\n",
        Type="SecureString",
        Overwrite=True,
    )
    urls = []
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda req, timeout: urls.append(req.full_url) or FakeResponse(b"ok"),
    )

    assert notify.send("hi", "s", cfg, ssm, sns)["slack"] is True
    assert urls == [FAKE_WEBHOOK]


@pytest.mark.parametrize("status,body", [(404, b"no_service"), (400, b"invalid_payload")])
def test_slack_error_logs_code_never_url_and_email_still_sent(
    slack, monkeypatch, caplog, status, body
):
    cfg, ssm, sns = slack
    raise_on_urlopen(
        monkeypatch,
        urllib.error.HTTPError(FAKE_WEBHOOK, status, "err", {}, io.BytesIO(body)),
    )
    caplog.set_level(logging.DEBUG)

    assert notify.send("hello", "s", cfg, ssm, sns) == {"slack": False, "email": True}

    [event] = failure_events(caplog)
    assert event == {
        "event": "notify_failed",
        "channel": "slack",
        "error": "SlackError",
        "status": status,
        "description": body.decode(),
    }
    assert "fakeSlackSecret" not in caplog.text
    assert "TFAKE" not in caplog.text


def test_slack_error_with_odd_body_logs_status_only(slack, monkeypatch, caplog):
    cfg, ssm, sns = slack
    body = f"<html>oops {FAKE_WEBHOOK}</html>".encode()
    raise_on_urlopen(
        monkeypatch,
        urllib.error.HTTPError(FAKE_WEBHOOK, 500, "e", {}, io.BytesIO(body)),
    )

    notify.send("hello", "s", cfg, ssm, sns)

    [event] = failure_events(caplog)
    assert event["status"] == 500
    assert "description" not in event
    assert "fakeSlackSecret" not in caplog.text


@pytest.mark.parametrize(
    "error",
    [
        urllib.error.URLError(f"bad {FAKE_WEBHOOK}"),
        TimeoutError(f"timed out {FAKE_WEBHOOK}"),
    ],
)
def test_slack_network_failure_never_leaks_url(slack, monkeypatch, caplog, error):
    cfg, ssm, sns = slack
    raise_on_urlopen(monkeypatch, error)
    caplog.set_level(logging.DEBUG)

    assert notify.send("hello", "s", cfg, ssm, sns) == {"slack": False, "email": True}
    assert "fakeSlackSecret" not in caplog.text


@pytest.mark.parametrize(
    "value,reason",
    [
        ("REPLACE_ME", "still REPLACE_ME"),
        (
            "http://hooks.slack.com/services/T/B/x",
            "is not a Slack incoming webhook URL",
        ),
        (
            "https://example.com/services/T/B/fakeSlackSecret",
            "is not a Slack incoming webhook URL",
        ),
        (
            "https://hooks.slack.com.evil.example/x",
            "is not a Slack incoming webhook URL",
        ),
    ],
)
def test_slack_bad_webhook_value_is_not_called_or_logged(slack, monkeypatch, caplog, value, reason):
    cfg, ssm, sns = slack
    ssm.put_parameter(
        Name=notify.SLACK_WEBHOOK_PARAM,
        Value=value,
        Type="SecureString",
        Overwrite=True,
    )
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: pytest.fail("must not post"))

    assert notify.send("hello", "s", cfg, ssm, sns) == {"slack": False, "email": True}

    [event] = failure_events(caplog)
    assert event["error"] == "SlackNotConfigured"
    assert event["reason"] == f"Slack not configured: {notify.SLACK_WEBHOOK_PARAM} {reason}"
    assert "fakeSlackSecret" not in caplog.text


def test_slack_govslack_host_allowed(slack, monkeypatch):
    cfg, ssm, sns = slack
    gov = "https://hooks.slack-gov.com/services/T/B/fakeSlackSecret"
    ssm.put_parameter(
        Name=notify.SLACK_WEBHOOK_PARAM, Value=gov, Type="SecureString", Overwrite=True
    )
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout: FakeResponse(b"ok"))

    assert notify.send("hi", "s", cfg, ssm, sns)["slack"] is True


def test_all_three_channels_one_failing(slack, monkeypatch):
    cfg, ssm, sns = slack
    cfg = Config(
        channels=("telegram", "slack", "email"),
        alert_email="a@b.co",
        alert_topic_arn=cfg.alert_topic_arn,
    )

    def urlopen(req, timeout):
        if "hooks.slack.com" in req.full_url:
            raise urllib.error.HTTPError(
                req.full_url, 410, "gone", {}, io.BytesIO(b"no_active_hooks")
            )
        return FakeResponse(b'{"ok": true}')

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)

    assert notify.send("hi", "s", cfg, ssm, sns) == {
        "telegram": True,
        "slack": False,
        "email": True,
    }


def test_sns_subject_is_ascii_single_line_max_100():
    subject = notify._sns_subject("🧟 CloudTripwire:\n" + "x" * 200)

    assert subject.startswith("CloudTripwire: xxx")
    assert len(subject) == 100
    assert notify._sns_subject("🧟") == "CloudTripwire"
