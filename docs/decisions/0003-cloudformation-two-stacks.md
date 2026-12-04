# 0003: One-click install uses two stacks, not a StackSet

- **Status:** accepted
- **Date:** 2026-12-04

## Context

The kill switch needs resources in two regions: everything in the home region, plus
two EventBridge rules in us-east-1, because AWS Health delivers exposed-key events
there only. Terraform handles this with a second provider. A CloudFormation stack
lives in one region, so the one-click install needs either two stacks or a StackSet.

## Decision

Two stacks: `cloudformation/cloudtripwire.yaml` in the home region and
`cloudformation/forwarder.yaml` in us-east-1 (skipped when the home region is
us-east-1). Each has its own Launch link.

The Lambda code also has to be in an S3 bucket in the stack's region, so releases
are uploaded to one public bucket per supported region (`cloudtripwire-artifacts-<region>`,
8 regions; `infra/release/`). Other regions point `CodeBucket` at their own bucket.

## Why

- A self-managed StackSet needs an administration role and an execution role created
  first; a service-managed one needs AWS Organizations. Both are too much for the
  people this is for (learners, solo developers) and break the 2-minute install.
- The forwarder is tiny (one role, two rules) and only needed outside us-east-1, so a
  second link costs the user one more click.
- Both templates fail fast with a clear message if launched in the wrong place
  (`Rules` in `forwarder.yaml`).

## Consequences

- The README shows two steps. Forgetting step 2 means the kill switch never hears
  about a leaked key; the docs say so plainly.
- 8 public buckets in the maintainer's account (pennies per month). They hold only the
  release zip and templates; the release role can write but not delete.
