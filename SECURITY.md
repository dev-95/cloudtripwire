# Security policy

CloudTripwire runs inside people's AWS accounts with permission to stop instances and
deactivate access keys, so security reports get priority.

## Reporting a vulnerability

**Please don't open a public issue.** Report it privately through GitHub:
[Report a vulnerability](https://github.com/dev-95/cloudtripwire/security/advisories/new)
(the **Security** tab → **Report a vulnerability**).

Include what you found, how to reproduce it, and what an attacker could do with it.
Leave out real account IDs, keys and webhook URLs; fakes are fine.

You can expect an acknowledgement within 7 days and a fix or a plan within 30 days.
Reporters are credited in the release notes unless they'd rather not be.

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | Yes |
| < 0.2 | No: please upgrade |

## In scope

- An IAM permission broader than documented, or any path to delete, terminate or release a resource
- A way for an event or input to make CloudTripwire act on something it shouldn't
  (for example, a crafted event that deactivates the wrong key)
- Secrets (tokens, webhook URLs, full key IDs) leaking into logs, alerts or the repository
- Weaknesses in the release pipeline, such as the GitHub OIDC trust or the artifact buckets

## Out of scope

- Findings that need someone who already has admin access to the account
- The documented, intentional behaviour of the kill switch's `enforce` default ([ADR 0002](docs/decisions/0002-killswitch-enforce-default.md))
- Issues in AWS services themselves (report those to AWS)
