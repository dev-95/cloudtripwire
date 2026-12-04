# The journey

How CloudTripwire came to be, and what broke along the way. Back to the
[README](../README.md).

## Why I built this

While studying for AWS certs I kept running into the same two stories on r/aws and r/AWSCertifications.

Someone follows a tutorial, deletes the EC2 instance at the end, and forgets the NAT gateway. It bills $32 a month until the invoice shows up. Or someone pushes an access key to GitHub by accident, and within minutes there are crypto miners running in regions they have never opened.

AWS Budgets tells you about this after the money is already spent. I wanted something that finds the cause, deals with it, and runs in my own account so nobody else ever gets my credentials. It also had to be something I'd trust enough to leave switched on.

## v0.1: the sweep, TTL timers and the kill switch

The first deploy failed to send a single Telegram message, four different ways. Two of them came from the same thing: pasting the bot token and chat ID into PowerShell kept the quotes around them, and SSM stored them as part of the value. The setup commands now strip them, and failed sends log Telegram's actual error so the next problem is obvious.

My first IAM policy included `kms:Decrypt` for the SSM secrets. I took it out and tested again on real AWS. It still worked, because the AWS-managed SSM key already allows decryption through SSM. That's one less permission to explain.

I planned to test the kill switch's cross-region routing with GuardDuty sample findings. My test account is on the AWS Free plan, which doesn't allow GuardDuty. So I proved the path with a temporary custom event sent from us-east-1, watched it arrive in ca-central-1 with its source intact, and deleted the test rules afterwards. Planning the GuardDuty test also made me add a guard so GuardDuty sample findings can never trigger the kill switch, since they'd otherwise stop any recently launched instance.

During the live kill switch test, the Telegram send took about 10 seconds, right at the 10-second timeout. I raised it to 15.

## v0.2: the activity report, Slack and one-click install

**The activity report.** Deactivating a leaked key is only half the job; you also need to know what it did. CloudTrail events can take up to 15 minutes to appear, so the report can't run straight away. The kill switch creates a one-time EventBridge Scheduler schedule that runs the report 20 minutes later and then deletes itself. Scheduler invokes Lambda asynchronously, and Lambda retries failed async calls twice by default, which could have sent the same report three times. I turned retries off and let a CloudWatch alarm report failures instead.

**My secret scanner caught my own test.** The Slack tests use an obviously fake webhook URL. It was still realistic enough to match gitleaks' Slack-webhook rule, and my own pre-commit hook blocked the commit. I shortened the fake value instead of adding an exception, and left a comment explaining why.

**A webhook in the wrong place.** While setting up Slack, I pasted my real webhook URL into a chat window. It could only post to my test workspace, but it was now sitting in a history I don't control. I deleted it in Slack and made a new one. That took 30 seconds, and it's exactly the habit this project is meant to teach.

**One-click install needed eight buckets.** CloudFormation can only load Lambda code from an S3 bucket in the same region as the stack. So a single public bucket wasn't enough: every release now uploads the code and templates to a bucket in each of 8 regions. CloudFormation also can't create encrypted SSM parameters, so the stack reads the ones you create from its own output commands.

**The release that AWS refused.** The release pipeline signs in to AWS with GitHub's OIDC tokens, with no stored keys. The first release failed with `Not authorized to perform sts:AssumeRoleWithWebIdentity`. My trust policy expected the token's subject to be `repo:dev-95/cloudtripwire:...`. CloudTrail showed that GitHub actually sent `repo:dev-95@<owner id>/cloudtripwire@<repo id>:...`, a format that names the repo by its numeric IDs. I added that form to the trust policy. It's the safer one anyway: if the repo were ever deleted and recreated under the same name, the IDs wouldn't match.

**Testing the install like a stranger.** To test one-click properly, I destroyed my own Terraform deployment and launched the public template from the console, exactly as a new user would. Both stacks came up clean, a test alert reached Slack, Telegram and email, and deleting the stacks left nothing behind except my own secrets and the release role. Then I restored the Terraform deployment from state.

## How I built it

I wrote this with Claude Code as a pair programmer. The design decisions, the approval for every change to AWS, and all the live testing were mine. [CLAUDE.md](../CLAUDE.md) is the spec and working log we built from, including a record of every live test.
