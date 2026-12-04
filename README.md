<div align="center">

<img src="docs/images/logo.svg" width="120" alt="CloudTripwire logo">

# CloudTripwire

**Stop surprise AWS bills before they happen.**<br>
Finds forgotten resources, stops your test instances when their timer runs out, and shuts down leaked access keys as soon as AWS reports them.<br>
It runs entirely in your own AWS account, and it never deletes anything.

[![CI](https://github.com/dev-95/cloudtripwire/actions/workflows/ci.yml/badge.svg)](https://github.com/dev-95/cloudtripwire/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dev-95/cloudtripwire)](https://github.com/dev-95/cloudtripwire/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Stars](https://img.shields.io/github/stars/dev-95/cloudtripwire?style=flat)](https://github.com/dev-95/cloudtripwire/stargazers)

[Quick start](#quick-start) · [What it catches](#what-it-catches) · [Safe by design](#safe-by-design) · [Docs](#docs) · [Discussions](https://github.com/dev-95/cloudtripwire/discussions) · [Contributing](CONTRIBUTING.md)

</div>

---

## What it looks like

When AWS reports one of your access keys as leaked, CloudTripwire deactivates the key and stops anything launched in the last hour right away. About 20 minutes later it sends a second message listing what the key did, read from CloudTrail.

<table>
<tr>
<td width="50%"><img src="docs/images/killswitch-email.jpg" alt="Kill switch alert by email: key deactivated, instance stopped, undo commands"></td>
<td width="50%"><img src="docs/images/report-slack.png" alt="Activity report in Slack: what the leaked key did, region by region"></td>
</tr>
<tr>
<td align="center"><sub>Right away, by email: what it did, and how to undo it</sub></td>
<td align="center"><sub>20 minutes later, in Slack: what the key did</sub></td>
</tr>
</table>

Alerts go to Slack and email, and to Telegram if you prefer it. More examples: [kill switch alert in Telegram](docs/images/killswitch-alert.png), [daily digest and TTL alerts](docs/images/sweep-and-ttl.png), [report in Telegram](docs/images/report-telegram.png).

## Who it's for

- **People learning AWS:** you followed a tutorial, cleaned up, and a NAT gateway is still billing $32 a month.
- **Solo developers and side projects:** no time to check 17 regions for leftovers.
- **Small teams with no FinOps or security person:** you want a safety net, not another dashboard to watch.

## Quick start

### Option A: one-click install (recommended)

No Terraform, no code. Pick your region, click **Launch**, type your email, and create the stack.

| Your region | |
|---|---|
| us-east-1 (N. Virginia) | [Launch](https://console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-us-east-1.s3.us-east-1.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| us-east-2 (Ohio) | [Launch](https://console.aws.amazon.com/cloudformation/home?region=us-east-2#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-us-east-2.s3.us-east-2.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| us-west-2 (Oregon) | [Launch](https://console.aws.amazon.com/cloudformation/home?region=us-west-2#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-us-west-2.s3.us-west-2.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| ca-central-1 (Canada) | [Launch](https://console.aws.amazon.com/cloudformation/home?region=ca-central-1#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-ca-central-1.s3.ca-central-1.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| eu-west-1 (Ireland) | [Launch](https://console.aws.amazon.com/cloudformation/home?region=eu-west-1#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-eu-west-1.s3.eu-west-1.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| eu-central-1 (Frankfurt) | [Launch](https://console.aws.amazon.com/cloudformation/home?region=eu-central-1#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-eu-central-1.s3.eu-central-1.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| ap-south-1 (Mumbai) | [Launch](https://console.aws.amazon.com/cloudformation/home?region=ap-south-1#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-ap-south-1.s3.ap-south-1.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| ap-southeast-1 (Singapore) | [Launch](https://console.aws.amazon.com/cloudformation/home?region=ap-southeast-1#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-ap-southeast-1.s3.ap-southeast-1.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |

If your region isn't us-east-1, also launch the small [forwarder stack](docs/cloudformation.md#2-forwarder-stack-us-east-1-only-if-your-home-region-isnt-us-east-1) in us-east-1: AWS only sends leaked-key alerts there. Full walkthrough, other regions and uninstall: [docs/cloudformation.md](docs/cloudformation.md).

### Option B: Terraform

<details>
<summary>Terraform module (Terraform 1.5+, AWS provider 6.x)</summary>

```hcl
provider "aws" {
  region = "ca-central-1" # your home region
}

provider "aws" {
  alias  = "us_east_1" # where AWS sends leaked-key events
  region = "us-east-1"
}

module "cloudtripwire" {
  source = "github.com/dev-95/cloudtripwire//terraform?ref=v0.2.0"
  providers = {
    aws           = aws
    aws.us_east_1 = aws.us_east_1
  }

  channels    = ["slack", "email"] # any of slack, email, telegram
  alert_email = "you@example.com"
}

output "ssm_setup_commands" {
  value = module.cloudtripwire.ssm_setup_commands
}
```

Run `terraform init` and `terraform apply`, confirm the subscription email, then run the `ssm_setup_commands` output to store your Slack webhook (or Telegram bot token) in SSM. Every variable and how to uninstall: [docs/configuration.md](docs/configuration.md).

</details>

### Then try it

```
aws lambda invoke --function-name cloudtripwire-sweep --cli-read-timeout 310 out.json
```

You get a digest of anything still billing for nothing. If there's nothing to report, you get an all-clear on Mondays.

## What it catches

**The daily sweep** checks every enabled region. It only reports and never changes anything.

| Forgotten resource | What it typically costs | What you get |
|---|---|---|
| Idle NAT gateway (no traffic in 7 days) | ~$32.85 a month each | Cost estimate + the delete command to run yourself |
| Unattached Elastic IP | ~$3.65 a month each | Same |
| Load balancer with no targets | ~$16.43 a month each | Same |
| Unattached EBS volume | $0.08 per GB-month (gp3) | Same |
| Snapshot older than 90 days, used by no AMI | $0.05 per GB-month | Same |
| Instance stopped for over 7 days | its EBS volumes keep billing | Same |

<sub>us-east-1 list prices, re-verified 2026-11-20. Detection rules and cost formulas: [docs/detectors.md](docs/detectors.md).</sub>

**TTL timers:** tag an EC2 or RDS instance `ttl=4h` (or `30m`, `2d`, or a date). You get a warning an hour before it expires. When time is up it reports "would stop" by default, or stops the instance once you turn on `enforce`. [Rules](docs/ttl.md).

**Leaked-key kill switch:** reacts to AWS's own "your key was exposed" alert. It sets the key inactive, stops instances launched in the last hour, alerts you with undo commands, and follows up with a CloudTrail report of what the key did. [Details](docs/killswitch.md).

**Stop leaks at the source:** [`guardrails/`](guardrails/) has a gitleaks pre-commit hook and a GitHub Actions workflow to copy into your own repos.

## Safe by design

Something with access to your AWS account has to earn your trust. These rules don't bend:

- **It stops, never deletes.** It stops instances and deactivates keys, both reversible with one command. Deleting is always your call. ([ADR 0001](docs/decisions/0001-stop-not-delete.md))
- **It starts in observe mode.** TTL only reports "would stop" until you switch it to `enforce`. The kill switch is the one exception and acts by default, because a leaked key gets abused faster than anyone reads an alert. ([ADR 0002](docs/decisions/0002-killswitch-enforce-default.md))
- **Opting out is one tag.** Tag anything `tripwire=ignore` and it's never flagged or touched. The IAM policies enforce this too, so even a bug can't stop it.
- **Least privilege, written down.** One role per Lambda, no wildcard actions, and CI fails if a `Delete`, `Terminate` or `Release` permission ever appears. Every permission and its reason: [docs/permissions.md](docs/permissions.md).
- **Your account only.** No SaaS and no telemetry. Nothing leaves your account except the alerts you configure.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <img src="docs/images/architecture-light.svg" alt="How CloudTripwire works. Every day the sweep checks every region and reports zombie resources with their monthly cost and the fix command. Every hour the TTL timer warns, then stops expired EC2 and RDS instances in enforce mode. When AWS Health reports an exposed key, the kill switch sets the key inactive and stops new instances, and 20 minutes later an activity report shows what the key did, from CloudTrail. All alerts go to Slack, email or Telegram, each with a one-line undo command.">
</picture>

Four small Python Lambdas (standard library and boto3 only) and a DynamoDB table for state and the action log. AWS only sends leaked-key alerts to us-east-1, so two small forwarding rules there pass them to your home region. Architecture and state layout: [docs/architecture.md](docs/architecture.md).

## How it compares

| | Finds the resource | Acts on it | Leaked-key response | Where it runs | Cost |
|---|---|---|---|---|---|
| **AWS Budgets** | No: alerts on total spend | No | No | AWS | Free for basic alerts |
| **AWS Trusted Advisor** | Yes, but free plans get only a subset of checks | No | No | AWS | Full checks need a paid support plan |
| **aws-nuke** | n/a | **Deletes everything** in an account | No | Your machine | Free |
| **Komiser** | Yes: multi-cloud inventory dashboard | No | No | You host it | Free (Elastic License 2.0) |
| **CloudTripwire** | Yes, with a cost estimate | Stops or deactivates (reversible) | Yes: deactivate, stop, report | Your account | Free tier |

These tools fit together. Keep AWS Budgets on as a backstop, and use aws-nuke when you really do want to wipe a sandbox. CloudTripwire covers the gap in between: finding the cause early and acting safely. *Comparison as of December 2026; corrections welcome in [Discussions](https://github.com/dev-95/cloudtripwire/discussions).*

## Cost to run

It fits inside the AWS free tier at normal scale: about 10 minutes of Lambda time a day, a handful of DynamoDB writes, and a few alarms. The only paid piece is GuardDuty, which is optional. Without it, the kill switch still reacts to AWS Health's leaked-key alerts, which every account gets. [Breakdown](docs/configuration.md#cost).

## FAQ

<details>
<summary><b>Will it delete my resources?</b></summary>

No. Nothing in CloudTripwire can delete, terminate or release anything, and CI checks every IAM policy for it. The sweep only suggests a delete command for you to run.
</details>

<details>
<summary><b>Does it work on the AWS Free plan?</b></summary>

Yes. The sweep, TTL timers and the leaked-key kill switch all work. Only the optional GuardDuty trigger needs a paid plan.
</details>

<details>
<summary><b>Can it see my data?</b></summary>

It reads resource metadata only: sizes, tags, states and traffic totals. It never reads the contents of volumes, snapshots or databases, and nothing is sent anywhere except your own alerts.
</details>

<details>
<summary><b>Can I use it in a work account?</b></summary>

Yes, it's MIT licensed. Read [docs/permissions.md](docs/permissions.md) first, start with `mode = observe`, and tag anything critical `tripwire=ignore`.
</details>

<details>
<summary><b>How do I remove it?</b></summary>

Delete the stack(s) or run `terraform destroy`. Everything it created goes away; stopped instances stay stopped until you start them. [Uninstall steps](docs/cloudformation.md#uninstall).
</details>

## Roadmap

- **Next:** crash alarms in Slack and Telegram too (today they only go to email).
- **Ideas, open for discussion:** more detectors (idle RDS, unused network interfaces), GuardDuty findings from every region, and AWS Organizations support for scanning many accounts.

Have an idea or a cost trap that bit you? Open a [Discussion](https://github.com/dev-95/cloudtripwire/discussions). The best detectors come from real surprise bills.

## Contributing

Contributions of every size are welcome: a new detector, a docs fix, a better alert message, or a bug report. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and look for issues labelled [`good first issue`](https://github.com/dev-95/cloudtripwire/labels/good%20first%20issue). The test suite (331 tests, with AWS mocked by [moto](https://github.com/getmoto/moto)) runs in about 15 seconds, so you can work on it without an AWS account.

Found a security problem? Please don't open a public issue. See [SECURITY.md](SECURITY.md).

## The story

While studying for AWS certs I kept seeing the same two stories on r/aws and r/AWSCertifications. Someone deletes the EC2 instance at the end of a tutorial and forgets the NAT gateway, and it bills until the invoice shows up. Or someone pushes an access key to GitHub, and within minutes there are crypto miners running in regions they've never opened. AWS Budgets tells you after the money is spent. I wanted something that finds the cause, deals with it safely, and runs in my own account.

Building it taught me a lot. The first deploy failed to send a single Telegram message, four different ways. The release pipeline was refused by AWS because GitHub's sign-in token named my repo by its numeric IDs, not its name, and only CloudTrail could show me that. And every feature here was tested on a real AWS account before it shipped. The full story, including what broke: [docs/journey.md](docs/journey.md).

I built this with Claude Code as a pair programmer. The design decisions, the approval for every change to AWS, and all the live testing were mine. [CLAUDE.md](CLAUDE.md) is the spec and working log.

## Docs

[One-click install](docs/cloudformation.md) · [Configuration](docs/configuration.md) · [Architecture](docs/architecture.md) · [Permissions](docs/permissions.md) · [Detectors](docs/detectors.md) · [TTL rules](docs/ttl.md) · [Kill switch](docs/killswitch.md) · [Decisions](docs/decisions/)

## License

[MIT](LICENSE). If you install it, a star or a hello in [Discussions](https://github.com/dev-95/cloudtripwire/discussions) tells me someone's using it. There is no telemetry, ever.
