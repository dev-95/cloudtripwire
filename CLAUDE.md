# CloudTripwire — Project Spec & Working Guide

> This file is the single source of truth for the project. Claude Code: read this whole file before doing anything, follow the **Working rules** section strictly, and update the **Status** section at the end of every working session.

---

## 1. What we are building

**CloudTripwire** is an open-source safety net that a person installs into **their own AWS account**. It catches the two mistakes that most often turn into large, unexpected AWS bills:

1. **Forgotten resources ("zombies")** still billing after someone thought they cleaned up (unattached EBS volumes, idle Elastic IPs, NAT gateways, empty load balancers, old snapshots, stopped instances still paying for storage).
2. **Leaked access keys** pushed to GitHub, which bots find within minutes and use to launch crypto-mining instances.

It **finds** the problem, **estimates what it costs**, **alerts** the user (Telegram / Slack / email), and, when the user allows it, **acts** (stops resources, deactivates leaked keys). It never deletes anything by default.

### One-line pitch
"Install in 2 minutes, stop surprise AWS bills: zombie cleanup, self-destruct timers, and a leaked-key kill switch, running entirely in your own account."

### Who it is for
- People learning AWS (certification students, bootcamp and college students)
- Solo developers and side projects
- Small teams with no dedicated FinOps or security person

### Why it exists (evidence)
- Reddit and AWS re:Post are full of learners getting surprise bills from orphaned EBS volumes, forgotten EC2, and NAT gateways.
- Leaked keys are exploited within ~5–10 minutes of a public push.
- Existing scanners mostly **report only** and ask users to trust third-party code or a SaaS with account access. Reddit feedback on one such tool: users won't run something with access to their account, and "pro" reporting is something anyone can cron themselves.

### Our differentiators
1. **Runs inside the user's account.** No SaaS, no data leaves the account, the author never sees credentials.
2. **Acts, not just reports**: TTL enforcement and a key kill switch.
3. **Safe by default**: observe mode first, stop-never-delete, opt-out tag, every IAM permission documented.
4. **One install** covers cost cleanup + TTL timers + leak response.

---

## 2. Maintainer and goals

- **Maintainer:** GitHub `dev-95`.

### Project goals (in priority order)
1. **Real users.** Ship something people actually install. Track installs, GitHub stars, and cost flagged.
2. **Clean, readable code** a new contributor can skim in 5 minutes.

---

## 3. Non-negotiable principles

These override convenience. If a feature conflicts with them, the principle wins.

1. **Stop, never delete** (v1). The tool may stop EC2/RDS and deactivate keys. It never terminates, deletes, or releases anything. Deletion is the user's decision, shown as a suggested CLI command in the alert.
2. **Observe mode is the default.** In `observe` mode the tool only reports what it *would* do. The user switches to `enforce` explicitly. One exception: the kill switch defaults to `enforce` (ADR 0002), because leaked keys are exploited in minutes and its actions are reversible.
3. **Opt-out tag always respected.** Any resource tagged `tripwire=ignore` is never acted on and never flagged.
4. **Least privilege.** Each Lambda gets its own IAM role with only the actions it needs. Every permission is listed with its reason in `docs/permissions.md`.
5. **Zero runtime dependencies.** Lambdas use only the Python standard library + boto3 (bundled in the Lambda runtime). HTTP alerts use `urllib.request`. No `requests`, no layers.
6. **No secrets in the repo, ever.** Bot tokens and webhooks live in SSM Parameter Store (SecureString). The repo runs gitleaks in pre-commit and CI.
7. **Near-zero running cost** for the user: stays within Lambda / EventBridge / DynamoDB free tiers at normal scale. Document any service with a real cost (GuardDuty).
8. **Every action is logged and reversible**: written to DynamoDB, included in the alert, with the command to undo it.

---

## 4. Architecture

```
                     ┌──────────────────────── User's AWS account ────────────────────────┐
                     │                                                                     │
 EventBridge         │   ┌───────────────┐   reads all regions    ┌───────────────────┐    │
 schedule (daily) ───┼──►│ sweep Lambda  │───────────────────────►│ EC2 / ELBv2 / RDS │    │
                     │   └──────┬────────┘                        │ CloudWatch metrics│    │
                     │          │ first-seen + findings           └───────────────────┘    │
 EventBridge         │          ▼                                                          │
 schedule (hourly) ──┼──►┌───────────────┐   stop (enforce mode)                           │
                     │   │  ttl Lambda   │──────────────────────► EC2 / RDS                │
                     │   └──────┬────────┘                                                 │
                     │          ▼                                                          │
                     │   ┌───────────────┐                                                 │
                     │   │  DynamoDB     │  state: first_seen, findings, actions log       │
                     │   └───────────────┘                                                 │
                     │                                                                     │
 aws.health event    │   ┌──────────────────┐  deactivate key, stop recent instances      │
 (exposed key) ──────┼──►│ killswitch Lambda│──────────────────────► IAM / EC2            │
 GuardDuty finding ──┼──►└──────┬───────────┘                                             │
                     │          │                                                          │
                     │          ▼                                                          │
                     │   notify module ──► Telegram / Slack webhook / SNS email            │
                     │   (secrets from SSM Parameter Store)                                │
                     └─────────────────────────────────────────────────────────────────────┘

 Developer side (separate, in the user's repos):  pre-commit hook + GitHub Action running gitleaks
```

### Components

| Component | Trigger | Job |
|---|---|---|
| `sweep` Lambda | EventBridge schedule, daily (default 13:00 UTC) | Scan all enabled regions for zombies, estimate cost, record first-seen, send digest |
| `ttl` Lambda | EventBridge schedule, hourly | Enforce `ttl` tags and lab-mode rules; stop expired resources in `enforce` mode |
| `killswitch` Lambda | EventBridge rules on AWS Health exposed-credential events and selected GuardDuty findings | Deactivate the leaked key, stop instances launched recently, alert immediately |
| `notify` (shared module) | Called by all Lambdas | Format and send messages to configured channels |
| DynamoDB table `cloudtripwire-state` | — | First-seen timestamps, finding history, action log (on-demand billing) |
| SSM parameters `/cloudtripwire/*` | — | Telegram bot token + chat id, Slack webhook URL |
| SNS topic `cloudtripwire-alerts` | — | Email delivery |
| Dev guardrails | git commit / push | Block secrets before they reach GitHub |

---

## 5. Repository layout

```
cloudtripwire/
├── CLAUDE.md                     # this file
├── README.md                     # user-facing: pitch, alert screenshots, one-click + Terraform install, safety, comparison, FAQ (rewritten 2026-12-04)
├── CONTRIBUTING.md / SECURITY.md / CODE_OF_CONDUCT.md   # community files (2026-12-04)
├── LICENSE                       # MIT
├── .pre-commit-config.yaml       # gitleaks + ruff
├── .gitleaks.toml
├── .gitignore                    # *.tfstate*, .terraform/, *.zip, .env, __pycache__/
├── pyproject.toml                # ruff + pytest config, dev deps only
├── requirements-dev.txt          # pytest, moto[all], ruff, boto3 (local only)
├── docs/
│   ├── architecture.md
│   ├── permissions.md            # every IAM action + why
│   ├── detectors.md              # each detector: rule, cost formula, suggested fix
│   └── decisions/                # short ADRs: 0001-stop-not-delete.md, etc.
├── src/tripwire/
│   ├── common/
│   │   ├── config.py             # read env vars, validate, defaults
│   │   ├── regions.py            # list enabled regions
│   │   ├── pricing.py            # fallback price table + monthly cost helpers
│   │   ├── state.py              # DynamoDB read/write helpers
│   │   ├── notify.py             # telegram / slack / sns senders + formatting
│   │   ├── tags.py               # tag parsing, ignore check, ttl parsing
│   │   └── models.py             # dataclasses: Finding, Action
│   ├── sweep/
│   │   ├── handler.py
│   │   └── detectors/
│   │       ├── ebs_unattached.py
│   │       ├── eip_unassociated.py
│   │       ├── nat_idle.py
│   │       ├── elb_no_targets.py
│   │       ├── snapshots_old.py
│   │       └── ec2_stopped_long.py
│   ├── ttl/
│   │   └── handler.py
│   └── killswitch/
│       └── handler.py
├── terraform/                    # the reusable module (root of module)
│   ├── main.tf
│   ├── variables.tf
│   ├── outputs.tf
│   ├── iam.tf
│   ├── lambda.tf
│   ├── eventbridge.tf
│   ├── dynamodb.tf
│   ├── sns.tf
│   ├── versions.tf
│   └── examples/basic/main.tf
├── cloudformation/               # v0.2 one-click install (ADR 0003: two stacks)
│   ├── cloudtripwire.yaml        # main stack, home region; mirrors terraform/
│   └── forwarder.yaml            # us-east-1 forward rules (only outside us-east-1)
├── infra/release/                # maintainer-only: 8 public artifact buckets + GitHub OIDC release role
├── guardrails/
│   ├── pre-commit-snippet.yaml   # for users to copy into their own repos
│   └── secret-scan.yml           # reusable GitHub Action workflow for users
├── scripts/
│   ├── seed_zombies.py           # create cheap test zombies in the TEST account only
│   └── cleanup_seed.py           # remove what seed_zombies created
├── tests/
│   ├── conftest.py               # moto fixtures, fake env vars
│   ├── unit/                     # one test file per detector / module
│   └── fixtures/                 # sample health + guardduty event JSON
└── .github/workflows/
    ├── ci.yml                    # ruff, pytest, terraform fmt/validate, gitleaks
    └── release.yml               # on tag: zip lambdas, attach to GitHub release
```

---

## 6. Feature specifications

### 6.1 Zombie sweep (`sweep` Lambda)

Runs daily. For each enabled region (`ec2.describe_regions` with opt-in status `opt-in-not-required` or `opted-in`, optionally limited by the `regions` config), run every detector. Each detector returns a list of `Finding` objects:

```python
@dataclass
class Finding:
    detector: str          # "ebs_unattached"
    resource_id: str       # "vol-0a1b..."
    region: str
    monthly_cost_usd: float
    age_days: int | None   # days since first seen by CloudTripwire (or creation time)
    reason: str            # human sentence
    fix_command: str       # suggested AWS CLI command the USER can run (never run by us)
```

Skip any resource tagged `tripwire=ignore`.

| Detector | Rule | Cost basis | Suggested fix |
|---|---|---|---|
| `ebs_unattached` | Volume state `available` | size_GB × per-GB-month price by volume type | `aws ec2 delete-volume` (after snapshot if needed) |
| `eip_unassociated` | Elastic IP with no `AssociationId` | hourly public IPv4 price × 730 | `aws ec2 release-address` |
| `nat_idle` | NAT gateway `available` with ~0 bytes (`BytesOutToDestination` sum < 1 MB) over the last 7 days | hourly NAT price × 730 (+ note data processing) | `aws ec2 delete-nat-gateway` |
| `elb_no_targets` | ALB/NLB where all target groups have zero registered targets | hourly LB price × 730 | `aws elbv2 delete-load-balancer` |
| `snapshots_old` | Snapshot owned by the account, older than 90 days (configurable), not referenced by any AMI | size_GB × snapshot price (estimate, real billed size can be smaller) | `aws ec2 delete-snapshot` |
| `ec2_stopped_long` | Instance `stopped` for more than 7 days (configurable) | sum of attached EBS volume costs | Snapshot + terminate, or delete volumes |

**Age tracking:** When a resource is first flagged, write `first_seen` to DynamoDB. Report "unattached for N days" from that. When a resource is no longer flagged, mark it resolved.

**Pricing:** v1 uses a **fallback price table** in `pricing.py` (us-east-1 list prices, clearly labelled "estimate"). Values must be verified against the AWS pricing pages before release. The approximate starting points to verify:
- gp3 / gp2 EBS ~ $0.08 / $0.10 per GB-month
- public IPv4 address ~ $0.005 per hour (~$3.65/month)
- NAT gateway ~ $0.045 per hour (~$32.85/month) + data processing
- ALB ~ $0.0225 per hour (+ LCU)
- EBS snapshot ~ $0.05 per GB-month

v2 can query the AWS Price List API (`pricing` client, `us-east-1` endpoint) per region.

**Digest message** (one per run, only if findings exist, or a weekly "all clear"):

```
🧟 CloudTripwire: 3 zombies found, about $41/month
• NAT gateway nat-0abc (us-east-1): $32.85/mo, no traffic in 7 days
• EBS vol-0a1b, 20 GB gp3 (us-east-1): $1.60/mo, unattached 12 days
• Elastic IP 3.84.x.x (ca-central-1): $3.65/mo, not attached
Fix commands: in the sweep Lambda's CloudWatch logs.
Mode: report only (the sweep never changes anything)
```

### 6.2 TTL enforcement (`ttl` Lambda)

Runs hourly. Supported resource types in v1: **EC2 instances, RDS DB instances**. Other resource types carrying a `ttl` tag are alert-only.

**Tag format** (key `ttl`, case-insensitive):
- Duration relative to creation time: `30m`, `4h`, `2d`, `1w`
- Absolute: `2026-10-20` or `2026-10-20T18:00Z` (UTC)
- Invalid values → alert once per resource ("ttl tag unreadable"), take no action.

**Creation time:** EC2 `LaunchTime`, RDS `InstanceCreateTime`.

**Behaviour when expired:**
- `observe` mode: alert "would stop X (ttl 4h expired 20 min ago)".
- `enforce` mode: stop the resource, tag it `tripwire:stopped-at=<ISO time>`, log to DynamoDB, alert with the undo command (`aws ec2 start-instances ...`).
- One-hour warning alert before expiry (only once per resource).

**Lab mode** (`lab_mode = true`, off by default): running EC2/RDS with **no** `ttl` tag and older than `lab_grace_hours` (default 24) are treated as expired. Intended for dedicated learning accounts.

**Never stopped, alert only (with the reason):** EC2 in an Auto Scaling group (`aws:autoscaling:groupName` tag), Spot Instances, Aurora cluster members, RDS read replicas and instances that have read replicas, Multi-AZ RDS for SQL Server.

**Note:** AWS automatically restarts stopped RDS instances after 7 days. The TTL Lambda will stop them again on its next run (documented in `docs/ttl.md`, which has the full rules).

### 6.3 Leaked-key kill switch (`killswitch` Lambda)

**Triggers (EventBridge rules):**
1. AWS Health events for exposed credentials: `source = aws.health`, `detail-type = AWS Health Event`, `detail.eventTypeCode = AWS_RISK_CREDENTIALS_EXPOSED`. These events are delivered in **us-east-1**, so this rule and the Lambda must exist there.
2. GuardDuty findings (only if GuardDuty is enabled): types starting with `CryptoCurrency:EC2/` and `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration`. GuardDuty findings are regional; v1 covers the deployment region + us-east-1, multi-region is v2.

> Claude Code: verify the exact event field names against current AWS documentation and save sample events in `tests/fixtures/` before writing the parser.

**Actions** (always in this order, each step logged; failures in one step must not stop the others):
1. Identify the access key ID and IAM user from the event.
2. `iam.update_access_key(Status="Inactive")` for that key. (Reversible; do not delete.)
3. In every enabled region, find instances launched in the last `killswitch_lookback_minutes` (default 60) and stop them, tagging `tripwire:quarantined=true`. Skip `tripwire=ignore`.
4. Alert immediately on all channels with: key ID (masked to last 4 chars), user, what was stopped, and the next manual steps (rotate key, check CloudTrail, check for new IAM users, contact AWS Support for billing).

**Mode:** controlled separately by `killswitch_mode` (`observe` | `enforce`). **Default `enforce`** (decided 2026-10-24, `docs/decisions/0002-killswitch-enforce-default.md`): leaked keys are exploited within minutes, faster than a human can read an alert, and every kill switch action is reversible (key set Inactive, instances stopped, nothing deleted). This is the one deliberate exception to "observe mode is the default"; users can set `observe`.

### 6.4 Notifications (`notify.py`)

- Channels enabled by config: `telegram`, `slack`, `email` (SNS). Any combination.
- Secrets read at runtime from SSM: `/cloudtripwire/telegram_bot_token`, `/cloudtripwire/telegram_chat_id`, `/cloudtripwire/slack_webhook_url`.
- Use `urllib.request` with a 15-second timeout (raised from 10 s on 2026-11-20 after a live send took ~10 s). A failing channel logs an error and does not block other channels.
- Messages under 4,000 characters (Telegram limit); truncate the finding list with "+N more".
- Never include full access keys, tokens, or account secrets in messages. Account ID may be shown.

### 6.5 Developer guardrails (for users' own repos)

- `guardrails/pre-commit-snippet.yaml`: gitleaks hook users paste into their `.pre-commit-config.yaml`.
- `guardrails/secret-scan.yml`: GitHub Actions workflow running gitleaks on push and PR.
- README section: "Stop leaks before they happen" with 3-step setup.

---

## 7. Configuration

All set through Terraform variables (mirrored as CloudFormation parameters from v0.2), passed to Lambdas as environment variables.

| Variable | Default | Meaning |
|---|---|---|
| `mode` | `observe` | `observe` or `enforce` for sweep + TTL actions |
| `killswitch_mode` | `enforce` | `observe` or `enforce` for the kill switch (see 6.3, ADR 0002) |
| `regions` | `[]` (all enabled) | Limit scanning to these regions |
| `sweep_schedule` | `cron(0 13 * * ? *)` | Daily digest time (UTC) |
| `ttl_schedule` | `rate(1 hour)` | TTL check frequency |
| `lab_mode` | `false` | Treat untagged running resources as expired after grace |
| `lab_grace_hours` | `24` | Grace period for lab mode |
| `snapshot_max_age_days` | `90` | Old snapshot threshold |
| `stopped_instance_days` | `7` | Stopped-too-long threshold |
| `nat_idle_days` | `7` | NAT traffic lookback |
| `killswitch_lookback_minutes` | `60` | Instances launched within this window get stopped |
| `report_delay_minutes` | `20` | Delay before the leaked-key activity report reads CloudTrail |
| `report_lookback_hours` | `24` | Activity report lookback, 1..2160 (90 days) |
| `channels` | `["telegram"]` | Alert channels |
| `alert_email` | `""` | SNS email subscription (user must confirm) |
| `tags` | `{}` | Tags applied to all CloudTripwire resources |

Terraform outputs: Lambda ARNs, DynamoDB table name, SNS topic ARN, the SSM parameter names the user must fill in.

---

## 8. IAM (least privilege)

One role per Lambda. All three get `logs:CreateLogStream`, `logs:PutLogEvents` on their own log group and `ssm:GetParameter` on `/cloudtripwire/*`, plus only the DynamoDB item actions each Lambda's code calls, on the state table only. No `kms:Decrypt`: the AWS managed `aws/ssm` key's policy already allows decryption through SSM (verified 2026-10-24).

| Lambda | Read actions | Write actions |
|---|---|---|
| sweep | `ec2:DescribeRegions`, `ec2:DescribeVolumes`, `ec2:DescribeAddresses`, `ec2:DescribeNatGateways`, `ec2:DescribeSnapshots`, `ec2:DescribeImages`, `ec2:DescribeInstances`, `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeTargetGroups`, `elasticloadbalancing:DescribeTargetHealth`, `elasticloadbalancing:DescribeTags`, `cloudwatch:GetMetricStatistics` | `dynamodb:UpdateItem`, `dynamodb:Scan` (state table), `sns:Publish` (own topic) |
| ttl | `ec2:DescribeRegions`, `ec2:DescribeInstances`, `rds:DescribeDBInstances` (its response includes `TagList`, so no `rds:ListTagsForResource`) | `ec2:StopInstances`, `ec2:CreateTags`, `rds:StopDBInstance`, `rds:AddTagsToResource`, `dynamodb:PutItem`, `sns:Publish` |
| killswitch | `ec2:DescribeRegions`, `ec2:DescribeInstances`, `iam:GetAccessKeyLastUsed` (finds the key's user; Health events don't name it; replaced `ListAccessKeys`, approved 2026-11-19) | `iam:UpdateAccessKey`, `ec2:StopInstances`, `ec2:CreateTags` (only `tripwire:quarantined`), `dynamodb:PutItem`, `sns:Publish` |
| killswitch forwarder (EventBridge role, only outside us-east-1) | — | `events:PutEvents` on the home region's default bus |

- Where possible, scope write actions with a condition that excludes resources tagged `tripwire=ignore`, in addition to the code check. Done for ttl: `StringNotEqualsIgnoreCase aws:ResourceTag/tripwire = ignore` on stop + tag actions, and its tag actions may only set `tripwire:stopped-at` (`aws:TagKeys`).
- **No** `Delete*`, `Terminate*`, `Release*`, or `iam:*` wildcards anywhere. CI should fail if a policy contains them (simple grep check in `ci.yml`).
- Keep `docs/permissions.md` in sync with `terraform/iam.tf`.

---

## 9. Testing strategy

- **Unit tests with moto** for every detector, the TTL parser, the TTL handler, the kill switch handler, and notify (HTTP mocked). No network and no real AWS in tests.
- Fixtures: sample AWS Health and GuardDuty event JSON in `tests/fixtures/`.
- Must-have test cases:
  - Each detector finds the zombie and ignores a healthy resource and a `tripwire=ignore` resource.
  - TTL parsing: every valid format, invalid values, timezone handling.
  - `observe` mode never calls stop / update APIs (assert with moto state or a spy).
  - Kill switch: key deactivated, recent instance stopped, old instance untouched, one failing step doesn't stop the others.
  - Notify: message truncation, one channel failing doesn't block others, no secrets in output.
- Target: full suite under 15 seconds.
- **Integration test (manual, test account only):** `scripts/seed_zombies.py` creates a 1 GB unattached gp3 volume, an unassociated EIP, and a t3.micro with `ttl=30m` (set `TRIPWIRE_TEST_ACCOUNT_ID` to the test account ID first; both scripts refuse to run without it). Deploy, run the Lambdas manually, confirm alerts, then `scripts/cleanup_seed.py`. NAT gateway testing is optional (it costs ~$1/day); delete it the same day.

---

## 10. CI/CD

`ci.yml` on every push and PR:
1. `ruff check` + `ruff format --check`
2. `pytest -q`
3. `terraform fmt -check -recursive` and `terraform validate` (in `terraform/` and `terraform/examples/basic`)
4. gitleaks scan
5. IAM wildcard/destructive-action check (grep for `Delete`, `Terminate`, `Release`, `"*"` actions in `terraform/iam.tf`; add `cloudformation/` when the template lands in v0.2)

A failing test blocks everything after it.

`release.yml` on tag `v*`: run ruff + pytest + cfn-lint, zip the Lambda package (one zip of `src/tripwire`; all four Lambdas use it), attach it with both templates and `SHA256SUMS` to the GitHub release, and (when the `RELEASE_ROLE_ARN` repository variable is set) upload the zip + templates via GitHub OIDC to `cloudtripwire-artifacts-<region>/releases/<tag>/` and `/latest/` in 8 regions. The released main template's `CodeKey` default is rewritten from `releases/0.0.0-dev/` to `releases/<tag>/`.

CloudFormation one-click link (README): `https://console.aws.amazon.com/cloudformation/home#/stacks/create/review?templateURL=<public S3 URL of the template>&stackName=cloudtripwire`. Hosting the template publicly requires a public S3 bucket owned by the maintainer. **Decided 2026-11-19:** v0.1.0 ships Terraform-only; the CloudFormation template and one-click link move to v0.2.

---

## 11. Coding conventions

- Python 3.12 (Lambda runtime `python3.12`). Type hints everywhere. Dataclasses for models.
- Each handler is thin: parse event → call pure functions → write state → notify. Business logic lives in pure, testable functions.
- boto3 clients created per region through a small helper; reuse within an invocation.
- Use paginators for every list/describe call.
- Structured logging: `logging` with JSON-ish messages (`{"event": "finding", "detector": ..., "resource": ...}`).
- Handle `ClientError` per region so one broken region doesn't kill the run.
- Terraform: `>= 1.5`, AWS provider pinned (`~> 5.0` or current major), `archive_file` to zip `src/`, variables with descriptions and validation blocks, no hard-coded account IDs or regions.
- Commit messages: imperative, short (`Add EIP detector with tests`).

---

## 12. Milestones

Each milestone ends with tests passing and something demoable.

### M1 — Foundation + sweep (week 1)
- [x] Repo scaffold, MIT license, `.gitignore`, pre-commit with gitleaks + ruff
- [x] `common/` modules: config, regions, tags, pricing (fallback table), models
- [x] Detectors: `ebs_unattached`, `eip_unassociated` with moto tests
- [x] Detectors: `nat_idle`, `elb_no_targets`, `snapshots_old`, `ec2_stopped_long` with tests
- [x] DynamoDB state (first_seen, resolved)
- [x] `notify` for Telegram + email, with tests
- [x] Sweep handler + digest formatting
- [x] Terraform module: DynamoDB, SNS, sweep Lambda, IAM, schedule; `examples/basic` (deployed to the test account 2026-10-23)
- [x] CI workflow green (run #3, commit `82c0ced`)
- **Demo:** seeded zombies in test account → Telegram digest arrives. **Passed 2026-10-23.**

### M2 — TTL + kill switch (week 2)
- [x] TTL parser + tests (`parse_ttl`, `is_expired`, `needs_warning` in `common/tags.py`)
- [x] TTL handler (observe + enforce), warnings, lab mode; deployed and verified on real AWS 2026-10-24 (EC2 stop path)
- [x] Kill switch handler + fixtures + tests (2026-11-19, moto; GuardDuty sample findings are alert only)
- [x] Terraform: ttl + killswitch Lambdas, IAM, EventBridge rules (us-east-1 forwards Health + GuardDuty to the home bus) (ttl applied 2026-10-24, killswitch applied 2026-11-19)
- [ ] ~~Slack channel~~ moved to v0.2 (decided 2026-11-19; config already rejects `slack`)
- [x] Guardrails: pre-commit snippet + GitHub Action for users (2026-11-19; README "Stop leaks before they happen" section is M3)
- [x] IAM destructive-action check in CI (`scripts/check_iam.py` + `iam-guard` job in `ci.yml`, tests in `tests/unit/test_check_iam.py`)
- **Demo:** t3.micro with `ttl=30m` gets stopped in enforce mode (**passed 2026-10-24**); simulated Health event deactivates a test key (**passed 2026-11-20**).

### M3 — Launch (week 3)
- [ ] ~~CloudFormation template mirroring the module~~ moved to v0.2 (decided 2026-11-19: v0.1.0 is Terraform-only)
- [x] `docs/` complete: architecture, permissions, detectors, ttl, killswitch, ADRs 0001 + 0002 (2026-11-20)
- [x] README: pitch, 2-minute install, config table, safety, cost, testing, FAQ, uninstall, lessons learned (2026-11-20). Alert screenshots (`docs/images/`) replace the demo GIF (2026-11-20).
- [x] Release workflow + `v0.1.0` tag (workflow written 2026-11-20; tagged and released by the maintainer 2026-11-20)
- [ ] Launch posts: r/AWSCertifications, r/aws, LinkedIn, dev.to write-up
- **Demo:** a stranger can install from the README without help.

### v0.2 plan

Every rule in sections 3 and 14 still applies unchanged: never git push, never apply to real AWS without approval in that moment, stop never delete.

**Scope:** (1) leaked-key activity report via CloudTrail, (2) Slack alerts, (3) one-click CloudFormation install.
**Out of scope:** Azure or other clouds, automatic deletion or cleanup, SaaS or telemetry.
**Build order:** activity report, then Slack, then CloudFormation.

**Feature 1: leaked-key activity report**
- After the kill switch handles a key, look up what that key did with CloudTrail `LookupEvents` (lookup attribute `AccessKeyId`) in every enabled region, and send a delayed follow-up alert. Events can take 5–15 min to appear, so the report runs later. The immediate kill switch alert stays as it is.
- Delay (decided 2026-11-22): a one-time EventBridge Scheduler schedule (`at(...)`, `ActionAfterCompletion=DELETE`, so AWS removes it after it runs) invoking a new `report` Lambda, `REPORT_DELAY_MINUTES` later (default 20).
- Lookback (decided 2026-11-22): `REPORT_LOOKBACK_HOURS`, default 24, validated 1..2160 (90 days, the `LookupEvents` limit).
- ASIA (temporary) keys are included in the report (decided 2026-11-22); the kill switch still can't deactivate them.
- IAM (approved 2026-11-22): the kill switch role gets `scheduler:CreateSchedule` on `schedule/cloudtripwire/cloudtripwire-report-*` and `iam:PassRole` on the Scheduler role ARN only, with `iam:PassedToService = scheduler.amazonaws.com`. New `report` role (`cloudtrail:LookupEvents` + `ec2:DescribeRegions` on `*`, `dynamodb:PutItem`, SSM, SNS, own logs) and `scheduler` role (`lambda:InvokeFunction` on the report Lambda only).
- Message: grouped by region and event name, high-risk actions first (`RunInstances`, `CreateUser`, `CreateAccessKey`, `AttachUserPolicy`, `PutBucketPolicy` and similar), capped length (`notify.fit_message`), key IDs masked to the last 4.
- Store the report in the DynamoDB action log.
- `LookupEvents` needs Resource `"*"`, so the CI IAM guard checks resources too: any statement on `"*"` may only use actions in `RESOURCE_STAR_ALLOWLIST` (read-only actions AWS requires on `"*"`, each commented with why; approved 2026-11-22).
- `LookupEvents` is limited to 2 requests/s per account per region: backoff plus a time budget.
- GuardDuty sample findings stay alert-only, with no report.

**Feature 2: Slack**
- Incoming webhook in SSM SecureString `/cloudtripwire/slack_webhook_url`, Slack sender in `notify.py`, config switch (lift the current Slack rejection).
- Same safeguards as Telegram: trim values, skip `REPLACE_ME`, scrubbed error logging, a failing channel never blocks the others.

**Feature 3: one-click CloudFormation install**
- `cloudformation/cloudtripwire.yaml` matching the Terraform module, including the report Lambda.
- A small us-east-1 forwarder template (or StackSet; open decision).
- Code zips and templates in a public S3 bucket, uploaded by `release.yml` on tag.
- Parameters for region, email and modes; secrets stay in user-created SSM params.
- `cfn-lint` in CI; add the template to the IAM guard's files.

**Decided 2026-12-04 (session 5):** two stacks, not a StackSet (ADR 0003). Lambda code must be in the stack's region, so releases go to one public bucket per region: 8 regions (us-east-1, us-east-2, us-west-2, ca-central-1, eu-west-1, eu-central-1, ap-south-1, ap-southeast-1), hosted in the test account (maintainer's choice). CloudFormation can't create SecureString parameters, so the stack creates none; its outputs give the `put-parameter` lines. One-click `Channels` default is `email` (Terraform's is `telegram`).

### M4 — v0.2 (7 sessions)
- [x] Session 1: v0.2 plan + Feature 1 design (2026-11-22)
- [x] Session 2: build Feature 1 + tests + IAM guard allowlist (2026-11-22; code + docs, no Terraform)
- [x] Session 3: Feature 1 Terraform + approved apply + live canary test + cleanup (2026-11-23/24: denied calls in ca-central-1, us-west-2 and IAM listed under their error codes).
- [x] Session 4: Slack (2026-12-04; code, tests, Terraform, docs; live send passed 2026-12-04)
- [x] Session 5: CloudFormation main template + cfn-lint (2026-12-04)
- [x] Session 6: us-east-1 forwarder + S3 hosting + `release.yml` (2026-12-04; `infra/release/` applied 2026-12-04: 35 added, 8 buckets + OIDC provider + `cloudtripwire-release` role; `RELEASE_ROLE_ARN` repo variable set by the maintainer)
- [x] Session 7: one-click install test, teardown check, README and docs, tag `v0.2.0` (2026-12-04; see Live test record)
- **M4 complete 2026-12-04: v0.2.0 released.**
- **Demo:** simulated leaked key → immediate alert, then the activity report about 20 min later; Slack receives both; a fresh account installs from the one-click link.

### Out of scope for v1
Deleting resources, Azure/GCP, a web dashboard, AWS Organizations multi-account scanning, Price List API, auto-remediation of GuardDuty findings beyond the kill switch. Azure and other clouds are deliberately out of scope.

---

## 13. Success metrics (track in README badge/section)

- GitHub stars and forks
- Install count (ask users to star or open a "Show your install" discussion; no telemetry, ever)
- Cost flagged: users can opt to share digest totals in a discussion thread
- Issues opened by real users (a good sign)

---

## 14. Working rules for Claude Code

1. **Never touch real AWS without explicit approval.** Do not run `terraform apply`, `terraform destroy`, or any mutating `aws` CLI command unless the maintainer says so in that moment. Read-only commands (`aws sts get-caller-identity`, `terraform plan`) are fine.
2. **Use the test account only.** AWS CLI profile `tripwire-test`. Refuse to run against any other profile. Confirm with `aws sts get-caller-identity --profile tripwire-test` before any approved apply.
3. **Never commit secrets.** No tokens, keys, chat IDs, or webhook URLs in code, tests, fixtures, or docs. Use obvious fakes in tests (`AKIAEXAMPLE0000TEST`).
4. **Tests first or alongside.** Every new detector/handler ships with tests in the same change. Run `pytest -q` and `ruff check` before saying a task is done.
5. **Respect the principles in section 3.** If a requested change would delete resources, widen IAM, or add a dependency, stop and flag it.
6. **Small steps.** One milestone checkbox per change where possible. Explain what changed in 2–4 lines.
7. **Verify AWS facts.** Event formats, API names, and prices change. When unsure, check current AWS docs and note the source in a code comment or `docs/`.
8. **Keep docs in sync.** IAM change → update `docs/permissions.md`. New detector → update `docs/detectors.md` and the README table.
9. **Windows-friendly.** The project supports Windows development: give commands that work in PowerShell or note when Git Bash/WSL is needed, and prefer cross-platform Python scripts over bash where practical.
10. **Update the Status section below** at the end of each session.
11. **File changes use Edit/Write only.** Shell is for running commands (pytest, ruff, git), never for writing files.
12. Never run git push. The maintainer pushes manually.

---

## 15. Status

- **Current milestone:** M4 (v0.2) **complete 2026-12-04**: Slack, one-click CloudFormation (main + us-east-1 forwarder, 8 regional artifact buckets), `v0.2.0` tagged and released (Release #3 re-run green), one-click install + teardown verified live, Terraform test deployment restored. Next: M3 carry-over (launch posts; a stranger's fresh-account install) and the known gaps below.
- **2026-12-04 README rewrite (after v0.2.0):** researched strong READMEs (awesome-readme, makeareadme, Infracost, Prowler, Gitleaks, Komiser, bore). New README order: centered logo + pitch + 4 badges + links bar → "What it looks like" (kill switch email + Slack report) → who it's for → quick start (one-click table first, Terraform collapsible) → what it catches (prices from `pricing.py`) → safe by design → how it works (`docs/images/architecture-{light,dark}.svg` via `<picture>`, replaces Mermaid) → how it compares (AWS Budgets, Trusted Advisor, aws-nuke, Komiser; Trusted Advisor free-plan subset verified in AWS docs) → cost → FAQ → roadmap (AWS only; Azure dropped) → contributing → short story → docs → license. Channel order everywhere: Slack, email, then Telegram (maintainer's choice); Terraform `channels` default is still `["telegram"]` (changing it is a v0.3 decision). Full story in `docs/journey.md`. New: `CONTRIBUTING.md`, `SECURITY.md` (GitHub private vulnerability reporting), `CODE_OF_CONDUCT.md` (adopts Contributor Covenant 2.1 by reference), `.github/ISSUE_TEMPLATE/{bug_report,config}.yml`, `.github/pull_request_template.md`, `docs/images/{logo.svg,social-preview.png,report-slack.png,report-telegram.png}`. Maintainer to enable Discussions + private vulnerability reporting and upload the social preview.
- **2026-12-04 session (sessions 4–6, done from a Claude chat on the maintainer's machine, not Claude Code):** Slack sender (`notify._send_slack`: webhook from SSM `/cloudtripwire/slack_webhook_url`, trimmed, `REPLACE_ME` → `SlackNotConfigured`, only `https://hooks.slack.com` / `hooks.slack-gov.com` hosts accepted, `&<>` escaped, failures log status + Slack's short error code, never the URL); config accepts `slack`; Terraform `slack_webhook_url` placeholder param + `ssm_setup_commands` line, kill switch/report `ReadSecrets` now `local.notify_secrets` (3 params). Test fake webhook kept short so gitleaks' slack-webhook rule doesn't fire. `check_iam.py` now also rejects actions outside any `{...}` statement (block-style YAML) except `sts:AssumeRole`; CI guard covers both templates and `infra/release/*.tf`. New `tests/unit/test_cloudformation.py` (YAML-parsed statements all seen by the guard; CFN action set == Terraform's; Lambda env var names, handlers, schedule group and event patterns match Terraform). cfn-lint 1.61.0 clean. 331 tests, 15.4 s. `terraform fmt`/`validate` could not run in that session (HashiCorp downloads blocked): run them locally before committing. Changes left uncommitted for the maintainer (the pre-commit hook needs the Windows venv + gitleaks). M3 carry-over still open: fresh install test, launch posts (the rewritten history and `v0.1.0` were already on GitHub; CI #16 green on `9376ec6`). M1 complete 2026-10-24, M2 complete 2026-11-20 (Slack moved to v0.2). M3 done: docs, README, `release.yml`; `v0.1.0` tagged and released by the maintainer (release published 2026-11-20 04:32Z, assets `cloudtripwire-lambda-v0.1.0.zip` + `SHA256SUMS`).
- **History rewritten 2026-11-20** (`git filter-repo --replace-text`) to replace the test account ID with `****4522****` in every commit (it had been public since 2026-10-23). 58 commits kept, current files unchanged, no object contains the ID. Every commit from `bd168c7` (2026-10-23) on has a new SHA; SHAs quoted in this file were remapped. `v0.1.0` moved from `e6856b8` to the rewritten commit (differs only by the mask in `CLAUDE.md` and `scripts/seed_zombies.py`). Backup bundle of the old history: in the session scratchpad, not in the repo. **Published:** the rewritten `main` and `v0.1.0` were already on GitHub; the 2026-11-22 pushes were fast-forwards and CI #16 is green on `9376ec6` (confirmed by the maintainer 2026-11-23). GitHub can keep old commits reachable by SHA until it garbage-collects; a full purge needs a GitHub Support request.
- **Last session:** 2026-11-23 (M4 session 3; live test ran 01:22–01:46Z on 2026-11-24). Terraform for the report: `cloudtripwire-report` Lambda (600 s) + log group + `report-errors` alarm (5 min) + event invoke config `maximum_retry_attempts = 0` (Scheduler invokes Lambda async, so Lambda's 2 default retries could send duplicate alerts; source URLs in `lambda.tf` and docs/killswitch.md); `aws_scheduler_schedule_group.cloudtripwire`; `report` and `scheduler` roles; kill switch `ScheduleReport` + `PassSchedulerRole` statements and env vars; variables `report_delay_minutes` / `report_lookback_hours`. Approved apply: 9 added, 4 changed, 0 destroyed. Before that: 2026-11-22 (M4 sessions 1 + 2). Session 1: v0.2 plan + M4 checklist. Session 2: decisions recorded; AWS facts checked (docs/killswitch.md "Activity report"); `check_iam.py` Resource `"*"` check + `RESOURCE_STAR_ALLOWLIST`; config `REPORT_DELAY_MINUTES` / `REPORT_LOOKBACK_HOURS` / `REPORT_FUNCTION_ARN` / `SCHEDULER_ROLE_ARN`; `state.log_report`; kill switch `schedule_report` step; `src/tripwire/report/` (handler + cloudtrail); tests + fixture; docs. Previous: 2026-11-19/20. Kill switch built (parser, handler, Terraform), deployed and demoed; forwarding proven; user guardrails, ADR 0001; notify timeout 15 s; launch docs + README + release workflow.
- **Deployed (test account, ca-central-1 + us-east-1 forward rules):** all four Lambdas (sweep, ttl, killswitch, report) run the M4 session 3 code (`CodeSha256` `ynTegxyi...`, applied 2026-11-24 ~01:15Z; a follow-up plan showed no changes). `main` differs only by a docstring in `killswitch/handler.py` (ConflictException "confirmed live"), so the next plan shows 4 in-place `source_code_hash` changes; `mode` and `killswitch_mode` are `enforce`.
- **Next steps:**
  1. ~~Force-push the rewritten history~~ Already on GitHub; CI #16 green on `9376ec6` (2026-11-23).
  2. ~~Re-verify `pricing.py`~~ Done 2026-11-20: all 15 prices unchanged (comment-only edit to `pricing.py`), deployed.
  3. ~~Demo GIF~~ Replaced by two real alert screenshots under "What it looks like" (`9a953c9`). The digest screenshot shows the old sweep mode line ("Mode: observe (nothing was changed)"), from before `11a657f`; fine since it's captioned as the first test deploy.
  4. ~~Tag `v0.1.0`~~ Done by the maintainer; release published 2026-11-20 with the zip + `SHA256SUMS`. After the tag force-push, check the release still shows the assets and the README's `?ref=v0.1.0` resolves.
  5. M3 demo: install from the README alone in a fresh account. Then launch posts.
  6. ~~M4 session 3~~ Done (see Live test record 2026-11-24). The README has no config table (it links `docs/configuration.md`), so only section 7 and `docs/configuration.md` list the two report variables.
  7. ~~M4 session 4: Slack~~ Code done 2026-12-04. The report reuses `send_alert`, so Slack covers it too.
  8. M4 session 7 (live, each AWS step approved in the moment): `terraform fmt -check -recursive` + validate locally; apply `deploy/test` with `slack` in channels, store the webhook, invoke the sweep → Slack message; `terraform -chdir=infra/release apply -var="cli_profile=tripwire-test"` (8 buckets + OIDC provider + `cloudtripwire-release` role; fails if account-level S3 Block Public Access is on); set repo variable `RELEASE_ROLE_ARN`; push `main` + tag `v0.2.0` together (README links `?ref=v0.2.0` and the one-click URLs need both); check the 8 buckets have `latest/` files; one-click install needs a region without the Terraform deployment (same resource names): destroy `deploy/test` first or test in another account.
- **Test account:** on the AWS **Free plan** (until 2027-02-10), so GuardDuty can't be enabled. No seed or canary resources left: the canary key, user `tripwire-canary` and `i-04c5959ed7b6e0b41` were removed by the maintainer on 2026-11-20; the second canary (user `tripwire-canary`, key `****4W5Q`) was deleted on 2026-11-24 (`get-user` → `NoSuchEntity`). The test's action log items (2 `deactivate_key`, 1 `activity_report`) stay until the table TTL expires them.
- **Known gaps:**
  - RDS stop path (`rds:StopDBInstance`, `rds:AddTagsToResource` with the IAM conditions) tested in moto only; a live test needs a db.t3.micro (costs money; approval).
  - No real `aws.health` / `aws.guardduty` event seen end to end. Forwarding was proven with a custom source; `aws.*` sources can't be sent by hand.
  - Crash alarms reach email only (SNS), not Telegram. Terraform warns when `alert_email` is empty.
  - **To verify:** `terraform/ssm.tf` (and docs) say real secrets never enter Terraform state. Likely false: the AWS provider reads the decrypted SecureString value into state on refresh/import; `ignore_changes = [value]` only stops overwrites. State is local and gitignored, so no exposure today, but the claim may be wrong. Check `terraform state show` (value is `sensitive`, still stored) and either fix the wording or stop managing the params in Terraform.
- **Live test record (test account `****4522****`):**
  - 2026-10-23 sweep: seeded 1 GB gp3 volume + EIP → digest on Telegram + email.
  - 2026-10-24 TTL: `i-0ed467fd560cf3759` (`ttl=30m`) warned, then stopped by the scheduled run (16:44Z), tagged, action logged; terminated after. Confirms the TTL IAM conditions for EC2.
  - 2026-11-20 kill switch (direct invoke, simulated Health event): instance `i-04c5959ed7b6e0b41` stopped + tagged `tripwire:quarantined=true`, canary access key set Inactive, 2 action items with undo commands, Telegram + email, 17 regions, 19.3 s. Confirms `GetAccessKeyLastUsed`, `UpdateAccessKey` and the stop/tag conditions.
  - 2026-11-20 forwarding: temporary rules (`cloudtripwire-fwdtest*`, source `cloudtripwire.test`) → us-east-1 to ca-central-1 default bus via the forwarder role; Lambda logged the original source within 15 s. Temporary rules + permission deleted (verified).
  - 2026-11-24 activity report (maintainer ran each command; canary user with no policies, key `****4W5Q`): at 01:22Z the key made `sts get-caller-identity` (ca-central-1), `ec2 describe-instances` in ca-central-1 + us-west-2 (`UnauthorizedOperation`) and `iam list-users` (`AccessDenied`). Kill switch direct invoke with the simulated Health event (01:25Z): 200, key Inactive, 17 regions, 13.96 s, alert line "Activity report ... in about 20 min". Second invoke right away: alert "already scheduled for this key", log step without `at` (**`ConflictException` confirmed live**). One schedule in group `cloudtripwire`: `at(2026-11-24T01:45:26)` UTC, `DELETE`, window `OFF`, target the report Lambda via `cloudtripwire-scheduler`; default `RetryPolicy` 185 attempts / 86400 s. Report at 01:45:40Z: 4 calls in 3 of 17 regions, `ca-central-1 DescribeInstances ×1 failed (Client.UnauthorizedOperation)`, `ca-central-1 GetCallerIdentity ×1`, `us-east-1 ListUsers ×1 failed (AccessDenied)`, `us-west-2 DescribeInstances ×1 failed (Client.UnauthorizedOperation)`; 12.55 s, `saved: true`, DynamoDB `activity_report` item matches; schedule gone afterwards (0 in group); `report-errors` alarm `OK`. Telegram + email. Canary deleted after. Confirms `CreateSchedule`, `PassRole` (with `iam:PassedToService`), the scheduler trust conditions, `LookupEvents` and the report's `PutItem`.
  - 2026-12-04 Slack (maintainer ran each step): approved apply of `deploy/test` with `slack` in channels: 1 added (`slack_webhook_url` placeholder), 6 changed (4 Lambdas, kill switch + report policies; the plan's 7th, the scheduler policy, was a known-after-apply no-op), 0 destroyed. Webhook stored with the `ssm_setup_commands` line (a first webhook pasted into chat was deleted in Slack and replaced). Sweep invoke: 200, 17 regions, 0 findings, no message (all-clear only on Mondays). Report direct invoke with fake key `AKIAEXAMPLE0000TEST`: report delivered on Telegram, Slack (`#all-cloudtripwire-alerts`, workspace "CloudTripwire Alerts") and email. Confirms the Slack sender, the 3-param `ReadSecrets` on the report role, and that the report reaches Slack.
  - 2026-12-04 release v0.2.0 #3 failed at OIDC: `AccessDenied` on `AssumeRoleWithWebIdentity`. CloudTrail (us-east-1) showed GitHub's ID-based subject `repo:dev-95@115134720/cloudtripwire@1431444934:ref:refs/tags/v0.2.0`; the trust policy only allowed `repo:dev-95/cloudtripwire:...`. Fixed by allowing both forms (`github_repo_with_ids` in `infra/release/main.tf`). Nothing was uploaded or released by the failed run. Trust fix applied (1 changed), then Release #3 re-run: **success** (1m 56s); public `latest/cloudtripwire.yaml` in ca-central-1 fetched without credentials, `CodeKey` default = `releases/v0.2.0/cloudtripwire-lambda.zip`.
  - 2026-12-04 one-click install (maintainer ran each step): `deploy/test` destroyed first (45 destroyed; the 3 SSM secrets were `terraform state rm`-ed beforehand so they stayed in AWS). Main stack from the public `latest/cloudtripwire.yaml` in ca-central-1 (Channels `telegram,slack,email`, Mode `observe`, CodeKey `releases/v0.2.0/...`): CREATE_COMPLETE in ~2.5 min, 0 failures. Forwarder from `latest/forwarder.yaml` in us-east-1 (`param_HomeRegion=ca-central-1` prefilled from the link): CREATE_COMPLETE. Report direct invoke (fake key): delivered to Slack + Telegram (+ email sent), 12.7 s, `saved: true`; it read the pre-existing SSM secrets. Teardown: both stacks deleted (`wait stack-delete-complete` ok); leftovers check found only `cloudtripwire-release` (role, intended) and the 3 user SSM params; no `cloudtripwire*` log groups, table, Lambdas or us-east-1 rules. Restore: 3 SSM params `terraform import`-ed back, plan 45 add / 0 change / 0 destroy, applied.
  - 2026-11-19 GuardDuty test blocked: `SubscriptionRequiredException` (Free plan). Nothing created.
- **Notes:**
  - **Working with the test deployment** (`deploy/test/main.tf`, gitignored): both providers (default ca-central-1 + `us_east_1` alias) have profile `tripwire-test` and `allowed_account_ids` set to the test account (`****4522****`; masked here; the real ID is only in that gitignored file and in the `TRIPWIRE_TEST_ACCOUNT_ID` env var, which `scripts/seed_zombies.py` and `cleanup_seed.py` require and check against STS before any AWS change). Before any approved apply, compare `aws sts get-caller-identity --profile tripwire-test` with that `allowed_account_ids` value; `mode` + `killswitch_mode` `enforce`, channels telegram + email, `cli_profile = "tripwire-test"`. Simulated kill switch event: `deploy/test/health_event.json` (holds the real canary key ID; never commit).
    - Plan/apply: `terraform -chdir=deploy/test plan "-out=reviewed.tfplan"` (quote `-out=` in PowerShell 5.1), then `apply reviewed.tfplan`. All three Lambdas share one zip of `src/`, so any `src/` change shows as 3 in-place `source_code_hash` changes.
    - `aws login` sessions expire ("login session has expired"): `aws login --profile tripwire-test`. boto3 scripts need `botocore[crt]` for these credentials (in `requirements-dev.txt`).
    - Sync `aws lambda invoke`: `--cli-read-timeout 310` and `AWS_MAX_ATTEMPTS=1`, or a run over 60 s is retried (double invoke). `--log-type Tail` returns the last 4 KB of logs; CloudWatch lags ~30 s.
    - EventBridge `rate(1 hour)` fires right after the rule is created, then hourly from that time (TTL runs at :44), not on the clock hour.
    - Telegram troubleshooting: SSM values are read on every send (nothing caches them); notify logs Telegram's `description` (token scrubbed) and "Telegram not configured" for `REPLACE_ME`. Quoted values break it; `ssm_setup_commands` trims them.
  - Suite: 308 tests, 19.7 s locally on 2026-11-22. Over the 15 s target, but the pre-session commit (252 tests) took 15.3 s on the same machine that day, so most of it is local noise; the report + kill switch + guard files take ~7.8 s together. It has been 8.5–13 s at earlier sizes; the biggest single cost is moto's first EC2 call (~1.5–2 s). Revisit if CI is consistently over 15 s.
  - Report tests: moto has no CloudTrail `LookupEvents`, so `tests/unit/test_report.py` uses botocore `Stubber` with `tests/fixtures/cloudtrail_lookup_events.json`. Stubbed clients need explicit fake credentials or each test spends ~2 s looking for some. Stubber bypasses botocore retries, so the adaptive retry config is asserted on the client (`total_max_attempts` 10) rather than exercised. moto's scheduler needs the schedule group to exist (Terraform creates it); tests create it.
  - `killswitch.handler.error_code` and `send_alert` are public (were `_error_code` / `_send`) because the report reuses them. `deactivate_key` now returns the key's user (for the report input).
  - TTL handler: one message per run (`⏰ CloudTripwire TTL: N updates`), lines ordered stopped → would stop → won't stop → warnings → unreadable; failure warnings are deduped once per UTC day per (region, error code) via `should_alert(..., keep_for=2 days)` (markers `ALERT#<region>` / `ttl_check_failed#<code>#<date>`); every failure is still logged. `checks_failed` in the summary counts all, `failures_reported` the ones alerted. Alert-once keys include the expiry/value, so a changed tag re-alerts. In enforce mode a stop is always alerted; a tagging or action-log failure after a successful stop is logged at ERROR in the `stopped` event but doesn't hide the stop.
  - TTL tests: `ttl` fixture spies on `stop_instances`, `create_tags`, `stop_db_instance`, `add_tags_to_resource` (passing through to moto); the enforce test asserts the spy sees all four so `calls == []` in other tests is meaningful. Clock is set from the moto `LaunchTime`/`InstanceCreateTime`. moto supports Spot lifecycle, `aws:` tags on instances, Aurora members and read replicas.
  - `notify.fit_message(header, lines, footer)` is the shared under-4,000-chars truncation (digest + TTL). `tests/helpers.create_state_table()` builds the moto table.
  - ADRs: 0001 stop-not-delete (2026-11-19), 0002 kill switch enforce default.
  - Guardrails (2026-11-19): `pre-commit-snippet.yaml` uses upstream `gitleaks/gitleaks` hook id `gitleaks` at `v8.30.1` (checked in its `.pre-commit-hooks.yaml`), with the local-hook alternative for Smart App Control. `secret-scan.yml` is a copy-in workflow (push, PR, `workflow_call`) mirroring the `secrets` job in `ci.yml`, same version + SHA-256 (re-verified against the downloaded tarball). Bump both together with `ci.yml`.
  - `test_check_iam.py::test_ci_file_holds_every_lambda_policy` fails if any role's actions move out of `terraform/iam.tf` (the only file CI's IAM guard reads).
  - Windows Application Control blocks `.venv\Scripts\pytest.exe`; run `.\.venv\Scripts\python.exe -m pytest` instead. `zip` isn't installed in Git Bash here; `release.yml`'s zip step was checked by building the same layout with Python and importing all three handlers from it.
  - This repo's gitleaks pre-commit hook is a local hook using gitleaks on PATH (`winget install Gitleaks.Gitleaks`); Smart App Control blocks the binary pre-commit builds. Ruff excludes `*.md`.
  - Kill switch: the parser never raises (unknown/malformed → `None` + `killswitch_event_skipped`); sample findings return early before any AWS call; IAM errors contain the key ID, so only error codes are logged; the action log keeps the full key ID (logs/alerts mask it). Handler tests spy on `update_access_key`, `stop_instances`, `create_tags`.
  - State table layout is in `docs/architecture.md`. Terraform must set the table's TTL attribute to `expires_at`. `resolve_missing` takes the (region, detector) pairs that succeeded; a failed pair never resolves its findings, other detectors in that region still do.
  - Sweep handler: regions run sequentially; `duration_s` is in the logged `sweep_summary`. Messages: findings → digest; failures → always sent with "Warning: N checks failed" (⚠️ header if nothing found); otherwise all-clear only on Mondays UTC. Each finding is logged with its `fix_command` (the digest footer points there).
  - Pre-flight failures (config, `describe_regions`, DynamoDB) make the Lambda error. Covered by the `cloudtripwire-sweep-errors` alarm (Errors ≥ 1/day → SNS). **That alarm only reaches email**, not Telegram: a Telegram-only user won't hear about a crashed sweep. Terraform now warns (a `check` block, never fails) when `alert_email` is empty. A Telegram forwarder for the alarm is a possible later fix.
  - Terraform: AWS provider `~> 6.0` (6.70.0 latest on 2026-10-23), archive `~> 2.8`. `data.aws_region.current.region` (v6 name). Module zips `../src` with `archive_file` (so it must be sourced from the full repo, e.g. `github.com/dev-95/cloudtripwire//terraform`). It requires `configuration_aliases = [aws.us_east_1]`; forward rules + role have `count`/`for_each` off when the home region is us-east-1.
  - Terraform creates the Telegram SSM params with `REPLACE_ME` + `ignore_changes = [value]`; the user sets real values with the `ssm_setup_commands` output. Only created when `telegram` is in `channels`.
  - No PITR on the state table (costs money; data is rebuildable). `.terraform.lock.hcl` and `.build/` are gitignored (module consumers own their lock file).
  - `kms:Decrypt` removed 2026-10-24: the `aws/ssm` key policy covers SSM decryption (verified in the test account). A customer managed key would need it back (noted in `docs/permissions.md`).
  - `format_digest(..., checks_failed)` puts the failure warning in the footer, so truncation never drops it.
  - Handler tests monkeypatch `regions.get_client`, `handler._region_clients`, `handler._dynamodb`, `handler._now`, and `notify.send`. `conftest.py` keeps its own reference to `get_client` for `cache_clear()`.
  - A finding resolved and later flagged again gets a new `first_seen` (new episode), not the original one.
  - `notify.py` pins the `botocore` logger to INFO: at DEBUG botocore logs response bodies, including decrypted SSM tokens (the caplog test caught this). Failures log the error type and status/code only, never `str(e)`.
  - Digest footer: "Fix commands: in the sweep Lambda's CloudWatch logs." (spec 6.1 updated). Slack is accepted since 2026-12-04 (v0.2); `notify.send` returns False for any unknown channel.
  - Notify uses `ssm:GetParameter` (one call per secret, matching section 8 IAM) and `sns:Publish`.
  - Prices in `pricing.py` re-verified 2026-11-20 (first 2026-10-19), us-east-1. IPv4 and ELB: public offer files (`offers/v1.0/aws/AmazonVPC|AWSELB/current/us-east-1/index.json`, published 2026-11-19). EBS, snapshot, NAT: Price List Query API (`aws pricing get-products --service-code AmazonEC2`, read-only, works on the Free plan), because the `meteredUnitMaps` files were last modified 2024-10. Pricing pages only show examples.
  - `Config` includes `sweep_schedule`, `ttl_schedule`, `tags` for completeness; only Terraform actually uses them.
  - `Config.state_table` / `alert_topic_arn` come from `STATE_TABLE` / `ALERT_TOPIC_ARN`, set by Terraform (not user variables, no validation).
  - Tests use the shared `aws` fixture in `tests/conftest.py` (fake creds + `mock_aws`, yields the mock; default AMIs off for speed; use any fake AMI id). Use `tests/helpers.py` `client()` / `clients()` / `dynamodb()`: they cache boto3 clients per process because building one costs ~0.25–0.4s. `test_helpers.py` proves each mock still starts empty. Nested `mock_aws()` shares state with the outer mock; don't rely on nesting for isolation. pytest-xdist was tried and removed (per-worker warm-up made it slower).
  - moto writes `StateTransitionReason` with "UTC"; real AWS writes "GMT". `ec2_stopped_long.parse_stop_time` accepts both. The unparseable-reason test uses botocore `Stubber` since moto can't produce one.
  - `snapshots_old` skips AWS Backup snapshots by `aws:backup:` tag-key prefix; moto accepts `aws:` tags in tests.
  - `describe_addresses` has no paginator (single call returns all).
  - Fix commands chained with `&&` don't run in Windows PowerShell 5.1; noted in `docs/detectors.md`.
  - `get_client` cache lives for the warm Lambda container (not one invocation); tests call `get_client.cache_clear()`.
  - CI (`ci.yml`) first went green on GitHub at run #3 (commit `82c0ced`). Pins (checked 2026-10-23): checkout v7.0.1, setup-python v7.0.0 (skipped v7.1.0, released the day before), setup-terraform v4.0.1, gitleaks 8.30.1 binary with SHA-256 verified in the job. Terraform job tests 1.5.x (the floor in `versions.tf`) and latest 1.x.
  - `scripts/check_iam.py` is stricter than section 10's grep: it rejects any `*` in an action (e.g. `ec2:Describe*` too), Delete/Terminate/Release (case-insensitive), and fails if a file has no actions (parser miss). Reads HCL `actions`/`not_actions` and JSON/jsonencode/YAML-flow `Action`/`NotAction`. CI runs it on `terraform/iam.tf`, both `cloudformation/` templates and `infra/release/*.tf`. Template IAM statements must be YAML flow mappings (`- { Sid: ..., Action: [...], Resource: ... }`); block style fails the guard.
- **Open decisions (v0.2):** none. Closed 2026-12-04: two stacks (ADR 0003); 8 artifact regions; buckets in the test account. Closed 2026-11-22 (details in section 12, v0.2 plan): report delay = EventBridge Scheduler one-time `at(...)` + `ActionAfterCompletion=DELETE`, `REPORT_DELAY_MINUTES` default 20; lookback = `REPORT_LOOKBACK_HOURS` default 24, 1..2160; ASIA keys included in the report; kill switch/report/scheduler IAM additions approved as designed; `check_iam.py` resource `"*"` check + `RESOURCE_STAR_ALLOWLIST` approved. Closed 2026-11-19: v0.1.0 is Terraform-only; CloudFormation one-click and Slack move to v0.2.
- **Blockers:** none
