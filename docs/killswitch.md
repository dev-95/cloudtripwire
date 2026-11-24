# Kill switch

The kill switch reacts to leaked or misused credentials: it deactivates the key,
stops instances launched in the last hour, and alerts you with how to undo it. It
defaults to `enforce` (why: [ADR 0002](decisions/0002-killswitch-enforce-default.md)).
Set `killswitch_mode = "observe"` to get the alert only.

Triggers: AWS Health's exposed-key event (any account, nothing to enable) and, if you
have GuardDuty, its crypto-mining and credential-exfiltration findings. How events
reach the Lambda across regions: [architecture.md](architecture.md#kill-switch-event-routing).
Permissions: [permissions.md](permissions.md#kill-switch-lambda-cloudtripwire-killswitch).

## What the handler does (`src/tripwire/killswitch/handler.py`)

Each step runs even if an earlier one failed; every failure becomes an alert line.

1. **Key.** Health events don't name the user, so it is looked up with
   `iam:GetAccessKeyLastUsed` (GuardDuty `IAMUser` findings name it). Then
   `iam:UpdateAccessKey Status=Inactive`; never deleted. Temporary credentials (`ASIA...`,
   or any non-`IAMUser` type) can't be deactivated: the alert says how to revoke the
   role's sessions instead. CryptoCurrency findings have no key, so this step is skipped.
2. **Instances.** In every enabled region, `pending`/`running` instances launched within
   `killswitch_lookback_minutes` are stopped and tagged `tripwire:quarantined=true`.
   `tripwire=ignore` instances are skipped silently; Auto Scaling group members and Spot
   Instances are alert only (same rule as TTL, `common/tags.ec2_blocked_reason`).
3. **Log.** Each action goes to the DynamoDB action log with its undo command. The key
   undo there has the full key ID so it can be run as is; CloudWatch logs and alerts
   only ever show the last 4 characters. IAM error messages contain the key ID, so only
   error codes are logged.
4. **Schedule the activity report.** If the event names a key, a one-time EventBridge
   Scheduler schedule runs the report Lambda `report_delay_minutes` later (default 20).
   See [Activity report](#activity-report).
5. **Alert.** One message, always (even when nothing was stopped): trigger, account,
   failures first, then what was done or would be done, the report line, then the
   manual next steps (rotate the key, CloudTrail, unknown IAM users/keys/instances,
   AWS Support).

`killswitch_mode = observe` makes no IAM/EC2 write calls and writes no action log; the
alert says "Would deactivate" / "Would stop". The activity report is still scheduled,
because it only reads CloudTrail.

## Activity report

The immediate alert says what the kill switch did; the follow-up report says **what the
key did**. CloudTrail events can take 5–15 minutes to show up, so the report runs later.

- **When:** the kill switch creates schedule `cloudtripwire-report-<sha256(key)[:16]>`
  in schedule group `cloudtripwire`: `at(<now + report_delay_minutes>)` UTC, flexible
  window off, `ActionAfterCompletion = DELETE` (AWS deletes the schedule after it runs,
  so no role has a Delete permission). The name is derived from the key, so a repeated
  event while the first report is pending doesn't schedule a second one (Scheduler
  returns `ConflictException`; the alert says "already scheduled"). Its input holds the
  full key ID, the user, account, trigger and time.
- **Which keys:** any key in the event, including temporary `ASIA...` keys (CloudTrail
  records them even though `UpdateAccessKey` can't touch them). GuardDuty sample
  findings and CryptoCurrency findings (no key) get no report. A failure to schedule
  is one alert line and doesn't affect the other steps.
- **What it reads:** `cloudtrail:LookupEvents` with `AccessKeyId = <key>` over the last
  `report_lookback_hours` (default 24, max 2160 = 90 days, the Event history limit), in
  every enabled region (limited by `regions`) plus always us-east-1, where IAM and STS
  events are recorded. Management events only (Event history has no data events).
- **Rate limit and time budget:** LookupEvents allows 2 requests/s per region. Regions
  run one after another; the client uses botocore adaptive retries (10 attempts), which
  back off and then rate-limit after a `ThrottlingException`. At most 20 pages (1,000
  calls) per region. With less than 60 s of Lambda time left it stops and lists the
  regions it didn't check. A region that fails is listed with its error code; the others
  still run.
- **The message:** "🔎 CloudTripwire activity report: key ****ABCD", the user and
  window, then **high-risk calls** one by one (time, region, event, resource names,
  source IP; ⚠️ if it succeeded, the error code if it failed), then **every call grouped
  by region, event name and error code** ("• eu-west-1 RunInstances ×2, failed
  (Client.UnauthorizedOperation)"). Calls denied after deactivation show up here, which
  tells you the attacker is still trying. Every key ID in the message is masked to its
  last 4 characters, including keys the attacker created. Under 4,000 characters; the
  footer (regions failed / not checked, where the full report is) is never cut.
- **High-risk events** (`src/tripwire/report/cloudtrail.py`, `HIGH_RISK`): new IAM
  users, keys, passwords, roles and policy changes; `RunInstances` and other compute
  launches; key pairs and security group ingress; bucket policy/ACL and public access
  block changes; `GetSecretValue`; CloudTrail and GuardDuty being turned off.
- **Stored:** in the action log (`action = activity_report`, see
  [architecture.md](architecture.md#state-table)) with the full key ID and **unmasked**
  resource names, so you can find and deactivate a key the attacker created. If that
  write fails the alert still goes out and says so.
- **Runs once, no retries:** Scheduler invokes the Lambda asynchronously, so Lambda's
  async retries would apply (by default 2 more attempts after an error or timeout) and
  a retry could send a second alert. The report Lambda's event invoke config sets
  `maximum_retry_attempts = 0`; a failed run trips the `cloudtripwire-report-errors`
  alarm (email) instead. Scheduler's own `RetryPolicy` covers failed deliveries (the
  invoke call itself failing), not function errors.

Facts checked 2026-11-22: LookupEvents rate limit, 50 per page, 90 days, management
events ([API_LookupEvents](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html));
`AccessKeyId` attribute key ([API_LookupAttribute](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupAttribute.html));
`Target.RoleArn` required, `Input` up to 256 KB ([API_Target](https://docs.aws.amazon.com/scheduler/latest/APIReference/API_Target.html));
`at(yyyy-mm-ddThh:mm:ss)` and `ActionAfterCompletion` `NONE | DELETE`
([API_CreateSchedule](https://docs.aws.amazon.com/scheduler/latest/APIReference/API_CreateSchedule.html),
[deleting schedules](https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-schedule-delete.html));
IAM/STS events recorded in us-east-1 ([CloudTrail concepts](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html)).
Checked 2026-11-23: "EventBridge Scheduler invokes your Lambda function asynchronously"
([Lambda with Scheduler](https://docs.aws.amazon.com/lambda/latest/dg/with-eventbridge-scheduler.html));
async retries default to 2, configurable 0–2
([async error handling](https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-error-handling.html),
[async configuration](https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-configuring.html)).
Scheduler's `RetryPolicy` defaults aren't stated in the API reference (only ranges 0–185
attempts, 60–86,400 s; the live defaults are below), and its retry page didn't render,
so "delivery failures only" is from the at-least-once wording in [What is Scheduler](https://docs.aws.amazon.com/scheduler/latest/UserGuide/what-is-scheduler.html), not a quoted rule.
Not stated in the docs, confirmed live on 2026-11-24 (test account): a duplicate
schedule name returns `ConflictException` (it is also in the botocore service model and
moto raises it); a schedule created with no `RetryPolicy` gets `MaximumRetryAttempts`
185 and `MaximumEventAgeInSeconds` 86400; with `ActionAfterCompletion = DELETE` the
schedule is gone after it runs. Fixture: `tests/fixtures/cloudtrail_lookup_events.json`.

**GuardDuty sample findings are alert only, in every mode.** Findings with
`detail.service.additionalInfo.sample = true` (from `aws guardduty
create-sample-findings` or the console's "Generate sample findings") send one
"sample finding received, no action taken" alert and log `{"event": "sample_finding"}`.
The check runs before any AWS call: no key lookup, no `UpdateAccessKey`, no
`StopInstances`, no action log. Sample findings name fake resources, but a recently
launched instance of yours would otherwise be stopped by the lookback rule. This makes
`create-sample-findings` a safe way to test the event routing. Fixture:
`tests/fixtures/guardduty_sample.json`.

## Trying it safely

Use a throwaway IAM user with no permissions (`tripwire-canary` below) and a key you
create for it. In PowerShell:

```powershell
# 1. Copy the sample event and put your canary key ID in affectedEntities[0].entityValue.
Copy-Item tests/fixtures/health_credentials_exposed.json my-event.json   # then edit it
# 2. Invoke the kill switch with it (us-east-1 path is bypassed; this calls the Lambda directly).
$env:AWS_MAX_ATTEMPTS = "1"
aws lambda invoke --function-name cloudtripwire-killswitch --cli-binary-format raw-in-base64-out `
  --payload fileb://my-event.json --log-type Tail --cli-read-timeout 310 out.json
# 3. Check: the key is Inactive.
aws iam list-access-keys --user-name tripwire-canary
```

In `enforce` mode this **also stops every instance launched in the last
`killswitch_lookback_minutes` in every region**. Run it when nothing you need was just
launched, or set `killswitch_mode = "observe"` first. Undo with the commands in the
alert. Don't commit `my-event.json` (it holds a real key ID).

Not handled in v1: the instance named in a CryptoCurrency finding is only stopped if it
falls inside the lookback window; repeat GuardDuty findings (default every 6 hours)
re-run the steps and re-alert (already-inactive keys and stopped instances are no-ops).

## Trigger events (checked 2026-11-19)

The parser (`src/tripwire/killswitch/events.py`) reduces every event to a `KillTarget`:
`source`, `finding_type`, `account_id`, `region`, `access_key_id`, `user_name`,
`user_type`, `instance_id`, `sample`. Unknown, unhandled
or malformed events return `None` and log `killswitch_event_skipped` with a reason
(the key ID is never logged). Sample events: `tests/fixtures/`.

### AWS Health: `AWS_RISK_CREDENTIALS_EXPOSED`

| Field | Path |
|---|---|
| match | `source = aws.health`, `detail-type = AWS Health Event`, `detail.eventTypeCode = AWS_RISK_CREDENTIALS_EXPOSED` (`detail.service = RISK`, category `issue`) |
| access key ID | `detail.affectedEntities[].entityValue` (first non-empty) |
| IAM user | **not in the event**. The handler must look it up from the key. |
| region | `region` is where the event was delivered (us-east-1 for this event); `detail.eventRegion` is the affected region |

AWS also restricts some API calls for the exposed key when it raises this event.

Sources:
- Envelope and fields: https://docs.aws.amazon.com/health/latest/ug/aws-health-events-eventbridge-schema.html
- The AWS docs don't show this event type. Its shape is from AWS's own sample:
  https://github.com/aws/aws-health-tools/tree/master/automated-actions/AWS_RISK_CREDENTIALS_EXPOSED
  (README test event; its Lambda reads `detail.affectedEntities[0].entityValue` and finds
  the user with `iam:GetAccessKeyLastUsed`).

### GuardDuty findings

**Needs GuardDuty enabled** (a paid service after its 30-day trial). GuardDuty isn't
available on the AWS **Free account plan**: `create-detector` fails with
`SubscriptionRequiredException` (seen 2026-11-20 in a Free plan account; check yours
with `aws freetier get-account-plan-state`). Without GuardDuty this trigger never
fires. The AWS Health trigger above needs nothing enabled and works on any plan.

Envelope: `source = aws.guardduty`, `detail-type = GuardDuty Finding`, `detail` is the
finding. Handled types: prefix `CryptoCurrency:EC2/` and
`UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration` (`.InsideAWS`, `.OutsideAWS`).

| Field | Path |
|---|---|
| finding type | `detail.type` |
| account / region | `detail.accountId`, `detail.region` (fall back to the envelope) |
| access key | `detail.resource.accessKeyDetails.accessKeyId`, `.userName`, `.userType` |
| instance | `detail.resource.instanceDetails.instanceId` |

- **CryptoCurrency:EC2/** findings have resource type `Instance`: an instance ID, **no
  access key**. The finding says which instance is mining, not which key launched it.
- **InstanceCredentialExfiltration** findings have resource type `AccessKey`, but the key
  is an EC2 instance role's **temporary** credential (`ASIA...`); `userName` is the role
  name. `iam:UpdateAccessKey` only works on IAM user keys (`AKIA...`), so the handler
  can't deactivate these. Revoking role sessions needs a deny policy on the role, which
  is an IAM write outside the current spec.

Sources:
- https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html
- https://docs.aws.amazon.com/guardduty/latest/APIReference/API_Finding.html
- https://docs.aws.amazon.com/guardduty/latest/APIReference/API_Resource.html
- https://docs.aws.amazon.com/guardduty/latest/APIReference/API_AccessKeyDetails.html
- https://docs.aws.amazon.com/guardduty/latest/APIReference/API_InstanceDetails.html
- https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-ec2.html
- https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html
- https://docs.aws.amazon.com/guardduty/latest/ug/compromised-creds.html (AKIA = long-term
  user/root key, ASIA = temporary STS credential)

Not confirmed by the docs: the exact `userType` values (the fixture uses `AssumedRole`)
and the `iamInstanceProfile` sub-fields in the crypto fixture.
