## What changed and why

<!-- 2–4 lines. Link the issue: Fixes #123 -->

## Checklist

- [ ] `python -m pytest`, `ruff check` and `ruff format --check` pass
- [ ] Tests added or updated for the change
- [ ] **IAM changed?** Updated `terraform/iam.tf`, `cloudformation/cloudtripwire.yaml` and `docs/permissions.md` together
- [ ] Docs updated (`docs/`, README table for a new detector)
- [ ] No secrets, account IDs or real key IDs anywhere (fakes like `AKIAEXAMPLE0000TEST` only)
- [ ] Nothing deletes, terminates or releases resources; new actions default to observe mode
