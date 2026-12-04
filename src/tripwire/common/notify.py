"""Telegram / Slack / SNS senders + formatting.

Secrets (bot token, chat id, Slack webhook URL) are read from SSM at send time and never
logged: the Telegram URL contains the token and the Slack webhook URL is itself the secret,
so errors are logged by type and status code only.
"""

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from decimal import ROUND_HALF_UP, Decimal

from botocore.exceptions import ClientError

from tripwire.common.config import Config
from tripwire.common.models import Finding

logger = logging.getLogger(__name__)
# botocore logs full response bodies at DEBUG, including decrypted SSM SecureStrings.
# Pin it to INFO so a DEBUG log level (e.g. Lambda advanced logging) can't leak the token.
logging.getLogger("botocore").setLevel(logging.INFO)

MAX_CHARS = 4000  # Telegram allows 4096; keep a margin
TIMEOUT_SECONDS = 15  # a live kill switch send took ~10 s (2026-11-20); 10 s was too tight
SNS_SUBJECT_MAX = 100
DIGEST_MODE_LINE = "Mode: report only (the sweep never changes anything)"

TELEGRAM_TOKEN_PARAM = "/cloudtripwire/telegram_bot_token"
TELEGRAM_CHAT_PARAM = "/cloudtripwire/telegram_chat_id"
SLACK_WEBHOOK_PARAM = "/cloudtripwire/slack_webhook_url"
# Incoming webhook hosts (Slack and GovSlack), per
# https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/ (checked 2026-12-04).
SLACK_WEBHOOK_HOSTS = ("hooks.slack.com", "hooks.slack-gov.com")
PLACEHOLDER = "REPLACE_ME"  # value Terraform creates the SSM parameters with (terraform/ssm.tf)

LABELS = {
    "ebs_unattached": "EBS volume",
    "eip_unassociated": "Elastic IP",
    "nat_idle": "NAT gateway",
    "elb_no_targets": "Load balancer",
    "snapshots_old": "Snapshot",
    "ec2_stopped_long": "Stopped instance",
}


def _finding_line(f: Finding) -> str:
    line = f"• {LABELS.get(f.detector, f.detector)} {f.resource_id} ({f.region}):"
    line += f" ${f.monthly_cost_usd:.2f}/mo, {f.reason}"
    if f.age_days:
        line += f", flagged for {f.age_days} days"
    return line


def format_digest(findings: Sequence[Finding], checks_failed: int = 0) -> str:
    """Daily digest, most expensive first, kept under MAX_CHARS with a "+N more" line.

    checks_failed > 0 adds a warning (never truncated), so a broken scan can't pass
    for an all-clear. The mode line is fixed: `mode` only affects TTL actions, and the
    sweep never changes anything in either mode.
    """
    checks = "check" if checks_failed == 1 else "checks"
    warning = [f"Warning: {checks_failed} {checks} failed, see logs"] if checks_failed else []
    if not findings:
        header = (
            "⚠️ CloudTripwire: no zombies found in the checks that ran"
            if checks_failed
            else "✅ CloudTripwire: no zombies found"
        )
        return "\n".join([header, *warning, DIGEST_MODE_LINE])

    footer = ["Fix commands: in the sweep Lambda's CloudWatch logs.", *warning, DIGEST_MODE_LINE]

    ordered = sorted(findings, key=lambda f: f.monthly_cost_usd, reverse=True)
    total = Decimal(str(sum(f.monthly_cost_usd for f in ordered)))
    total = total.quantize(Decimal("1"), ROUND_HALF_UP)
    noun = "zombie" if len(ordered) == 1 else "zombies"
    header = f"🧟 CloudTripwire: {len(ordered)} {noun} found, about ${total:,}/month"
    return fit_message(header, [_finding_line(f) for f in ordered], footer)


def fit_message(header: str, lines: Sequence[str], footer: Sequence[str]) -> str:
    """header + as many lines as fit under MAX_CHARS + "+N more" + footer (never cut)."""
    body: list[str] = []
    for line in lines:
        rest = len(lines) - len(body) - 1  # lines still hidden if this one is added
        more = [f"+{rest} more"] if rest else []
        if len("\n".join([header, *body, line, *more, *footer])) >= MAX_CHARS:
            break
        body.append(line)
    if hidden := len(lines) - len(body):
        body.append(f"+{hidden} more")
    return "\n".join([header, *body, *footer])


def _log_failure(channel: str, error: Exception) -> None:
    # Only the type and status/code: str(error) can contain the Telegram URL (and token).
    detail: dict[str, object] = {"event": "notify_failed", "channel": channel}
    detail["error"] = type(error).__name__
    if isinstance(error, (TelegramNotConfigured, SlackNotConfigured)):
        detail["reason"] = str(error)  # names the SSM parameter only, never a value
    elif isinstance(error, (TelegramError, SlackError)):
        detail["status"] = error.status
        if error.description:
            detail["description"] = error.description  # scrubbed / a fixed Slack error code
    elif isinstance(error, urllib.error.HTTPError):
        detail["status"] = error.code
    elif isinstance(error, ClientError):
        detail["code"] = error.response.get("Error", {}).get("Code")
    logger.error(json.dumps(detail))


def _secret(ssm, name: str) -> str:
    return ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]["Value"]


class TelegramNotConfigured(Exception):
    """An SSM secret still holds Terraform's placeholder; the user hasn't set it yet."""


def _send_telegram(message: str, ssm) -> None:
    token, chat_id = _secret(ssm, TELEGRAM_TOKEN_PARAM), _secret(ssm, TELEGRAM_CHAT_PARAM)
    unset = [
        name
        for name, value in ((TELEGRAM_TOKEN_PARAM, token), (TELEGRAM_CHAT_PARAM, chat_id))
        if value.strip() == PLACEHOLDER
    ]
    if unset:
        # Fail before calling Telegram: a placeholder only yields a confusing 401/404/400.
        raise TelegramNotConfigured(
            f"Telegram not configured: {', '.join(unset)} still {PLACEHOLDER}"
        )
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=json.dumps({"chat_id": chat_id, "text": message}).encode(),  # plain text
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as resp:
            body = resp.read()
    except urllib.error.HTTPError as e:
        # `from None` drops the HTTPError (its URL holds the token) from the traceback.
        raise TelegramError(e.code, _telegram_description(e, token)) from None
    if not json.loads(body).get("ok"):
        raise TelegramError(200, _telegram_description(body, token))


class TelegramError(Exception):
    """Telegram API refused a message. Carries only safe fields: status + scrubbed description."""

    def __init__(self, status: int, description: str):
        super().__init__(f"Telegram API error {status}")
        self.status = status
        self.description = description


def _telegram_description(source: bytes | urllib.error.HTTPError, token: str) -> str:
    """Telegram's human-readable error (e.g. "Bad Request: chat not found"), token removed."""
    try:
        body = source.read() if isinstance(source, urllib.error.HTTPError) else source
        description = str(json.loads(body).get("description", ""))
    except Exception:  # no body, not JSON, not an object: just log the status
        return ""
    # Telegram doesn't echo the token, but never trust that: scrub it and the bot id.
    for secret in (token, token.split(":")[0]):
        if len(secret) >= 6:  # a malformed short "token" must not blank out normal words
            description = description.replace(secret, "<redacted>")
    return description[:200]


class SlackNotConfigured(Exception):
    """The webhook SSM parameter is a placeholder or not a Slack incoming webhook URL."""


class SlackError(Exception):
    """Slack refused a message. Carries only the status and Slack's short error code."""

    def __init__(self, status: int, description: str):
        super().__init__(f"Slack webhook error {status}")
        self.status = status
        self.description = description


def _slack_escape(text: str) -> str:
    # Slack treats &, < and > as control characters in message text.
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _slack_error_code(body: bytes) -> str:
    """Slack's plain-text error (e.g. "no_service"), only if it looks like an error code."""
    text = body.decode("utf-8", "replace").strip()
    return text if text and len(text) <= 64 and text.replace("_", "").isalnum() else ""


def _send_slack(message: str, ssm) -> None:
    url = _secret(ssm, SLACK_WEBHOOK_PARAM).strip()
    if url == PLACEHOLDER:
        raise SlackNotConfigured(f"Slack not configured: {SLACK_WEBHOOK_PARAM} still {PLACEHOLDER}")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in SLACK_WEBHOOK_HOSTS:
        # Never post alerts (or log the value) anywhere but Slack's webhook hosts.
        raise SlackNotConfigured(
            f"Slack not configured: {SLACK_WEBHOOK_PARAM} is not a Slack incoming webhook URL"
        )
    req = urllib.request.Request(
        url,
        data=json.dumps({"text": _slack_escape(message)}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as resp:
            resp.read()
    except urllib.error.HTTPError as e:
        try:
            code = _slack_error_code(e.read())
        except Exception:
            code = ""
        # `from None` drops the HTTPError (its URL is the secret webhook) from the traceback.
        raise SlackError(e.code, code) from None


def _sns_subject(subject: str) -> str:
    # SNS subjects: ASCII, no line breaks, at most 100 characters.
    ascii_only = subject.encode("ascii", "ignore").decode()
    return " ".join(ascii_only.split())[:SNS_SUBJECT_MAX] or "CloudTripwire"


def _send_email(message: str, subject: str, config: Config, sns) -> None:
    if not config.alert_topic_arn:
        raise ValueError("ALERT_TOPIC_ARN is not set")
    sns.publish(TopicArn=config.alert_topic_arn, Subject=_sns_subject(subject), Message=message)


def send(message: str, subject: str, config: Config, ssm, sns) -> dict[str, bool]:
    """Send to every configured channel. A failing channel is logged and skipped."""
    results = {}
    for channel in config.channels:
        try:
            if channel == "telegram":
                _send_telegram(message, ssm)
            elif channel == "slack":
                _send_slack(message, ssm)
            elif channel == "email":
                _send_email(message, subject, config, sns)
            else:
                raise NotImplementedError(f"{channel} channel is not available yet")
        except Exception as e:  # one channel must never block the others
            _log_failure(channel, e)
            results[channel] = False
        else:
            logger.info(json.dumps({"event": "notify_sent", "channel": channel}))
            results[channel] = True
    return results
