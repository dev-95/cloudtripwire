# One-click install (CloudFormation)

No Terraform needed: everything is created from the AWS console. Back to the
[README](../README.md). The Terraform install is in [configuration.md](configuration.md);
both create the same resources, so use one or the other, not both.

## 1. Main stack (your home region)

Pick the region you want CloudTripwire to live in. It still scans every enabled region.

| Home region | Launch |
|---|---|
| us-east-1 (N. Virginia) | [Launch stack](https://console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-us-east-1.s3.us-east-1.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| us-east-2 (Ohio) | [Launch stack](https://console.aws.amazon.com/cloudformation/home?region=us-east-2#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-us-east-2.s3.us-east-2.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| us-west-2 (Oregon) | [Launch stack](https://console.aws.amazon.com/cloudformation/home?region=us-west-2#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-us-west-2.s3.us-west-2.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| ca-central-1 (Canada) | [Launch stack](https://console.aws.amazon.com/cloudformation/home?region=ca-central-1#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-ca-central-1.s3.ca-central-1.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| eu-west-1 (Ireland) | [Launch stack](https://console.aws.amazon.com/cloudformation/home?region=eu-west-1#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-eu-west-1.s3.eu-west-1.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| eu-central-1 (Frankfurt) | [Launch stack](https://console.aws.amazon.com/cloudformation/home?region=eu-central-1#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-eu-central-1.s3.eu-central-1.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| ap-south-1 (Mumbai) | [Launch stack](https://console.aws.amazon.com/cloudformation/home?region=ap-south-1#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-ap-south-1.s3.ap-south-1.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |
| ap-southeast-1 (Singapore) | [Launch stack](https://console.aws.amazon.com/cloudformation/home?region=ap-southeast-1#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-ap-southeast-1.s3.ap-southeast-1.amazonaws.com/latest/cloudtripwire.yaml&stackName=cloudtripwire) |

On the review page:

- **Channels**: `email` by default. Add `slack` (and `telegram`, if you use it), comma
  separated, for example `slack,email`.
- **AlertEmail**: your address. Recommended even with Slack or Telegram, because crash
  alarms only go to email.
- **Mode** stays `observe` until you trust it. The kill switch is `enforce` by default
  (ADR 0002); every action it takes is reversible.
- Tick **I acknowledge that AWS CloudFormation might create IAM resources with custom
  names** (the roles are named `cloudtripwire-*` so they're easy to audit) and create.

It takes about two minutes. Then confirm the subscription email AWS sends you.

## 2. Forwarder stack (us-east-1, only if your home region isn't us-east-1)

AWS Health sends exposed-key events to us-east-1 only. This small stack forwards them
(and us-east-1 GuardDuty findings) to your home region. Without it, the kill switch
never hears about a leaked key.

[Launch the forwarder in us-east-1](https://console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/create/review?templateURL=https://cloudtripwire-artifacts-us-east-1.s3.us-east-1.amazonaws.com/latest/forwarder.yaml&stackName=cloudtripwire-forwarder)
and set **HomeRegion** to the region of your main stack.

Why two stacks and not one: see [ADR 0003](decisions/0003-cloudformation-two-stacks.md).

## 3. Slack or Telegram secrets (optional)

CloudFormation can't create SecureString parameters, so you store the secrets yourself.
The main stack's **Outputs** tab has ready PowerShell lines (`TelegramTokenSetup`,
`TelegramChatSetup`, `SlackSetup`); each asks for the value, so it never lands in your
shell history. How to get a Telegram token and chat ID or a Slack webhook:
[configuration.md](configuration.md#install-terraform-about-2-minutes), step 3.

## 4. Try it

```
aws lambda invoke --function-name cloudtripwire-sweep --cli-read-timeout 310 out.json
```

## Other regions

The one-click links cover the regions above because Lambda code has to come from a bucket
in the same region. Anywhere else: download `cloudtripwire-lambda-<version>.zip` and
`cloudtripwire.yaml` from the [latest release](https://github.com/dev-95/cloudtripwire/releases/latest),
upload the zip to a bucket of yours in that region, create the stack from the template,
and set **CodeBucket** to your bucket and **CodeKey** to the zip's key.

## Updating

Open the stack, **Update** > **Replace current template**, and paste the new release's
template URL (`.../latest/cloudtripwire.yaml`). Your parameters are kept.

## Uninstall

Delete the `cloudtripwire` stack (and `cloudtripwire-forwarder` in us-east-1, if you
created it), then the SSM parameters you added:

```
aws ssm delete-parameters --names /cloudtripwire/telegram_bot_token /cloudtripwire/telegram_chat_id /cloudtripwire/slack_webhook_url
```

Deleting the stack removes the Lambdas, roles, schedules, the state table and the log
groups. Instances the tool stopped stay stopped, and keys it deactivated stay inactive;
the undo commands are in the alerts.
