# Contributing to CloudTripwire

Thanks for helping. Every contribution counts: a new detector, a clearer alert, a docs
fix, a bug report, or a story about a surprise bill that we should catch.

## Ways to help

- **Report a bug:** open an issue with what you expected, what happened, and the
  relevant CloudWatch log lines. Remove account IDs, key IDs and anything secret first.
- **Suggest a detector:** start a [Discussion](https://github.com/dev-95/cloudtripwire/discussions)
  describing the resource, why it bills, and how you'd recognise it.
- **Pick up an issue:** issues labelled
  [`good first issue`](https://github.com/dev-95/cloudtripwire/labels/good%20first%20issue)
  are scoped for a first PR. Comment on one before you start, so two people don't do the same work.
- **Security problems:** never in a public issue. See [SECURITY.md](SECURITY.md).

## The rules that don't bend

These come from [CLAUDE.md, section 3](CLAUDE.md#3-non-negotiable-principles). A PR that
breaks one of them won't be merged, however good it is otherwise.

1. **Stop, never delete.** No code path and no IAM permission may delete, terminate or
   release a resource. CI (`scripts/check_iam.py`) fails if one appears.
2. **Observe mode by default.** New actions must report "would do X" until the user opts in.
3. **`tripwire=ignore` is always respected,** in the code and, where AWS allows it, in IAM conditions.
4. **Least privilege.** Add only the permissions your code calls, and document each one
   in [docs/permissions.md](docs/permissions.md).
5. **No runtime dependencies.** Lambdas use the Python standard library and boto3 only.
6. **No secrets, ever.** Use obvious fakes in tests (`AKIAEXAMPLE0000TEST`). Keep fake
   webhook URLs short so gitleaks doesn't flag them.

## Development setup

You don't need an AWS account: every test mocks AWS with [moto](https://github.com/getmoto/moto).

```bash
git clone https://github.com/dev-95/cloudtripwire.git
cd cloudtripwire
python -m venv .venv
# macOS / Linux
source .venv/bin/activate && pip install -r requirements-dev.txt
# Windows (PowerShell)
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

Python 3.12 is required (the Lambda runtime).

### Checks to run before you open a PR

| Check | Command |
|---|---|
| Tests (~15 s) | `python -m pytest` |
| Lint and format | `ruff check` and `ruff format --check` |
| CloudFormation | `cfn-lint cloudformation/*.yaml` |
| IAM guard | `python scripts/check_iam.py terraform/iam.tf cloudformation/cloudtripwire.yaml cloudformation/forwarder.yaml` |
| Terraform (if you changed it) | `terraform fmt -check -recursive terraform` |

On Windows, if Application Control blocks `pytest.exe`, use `.\.venv\Scripts\python.exe -m pytest`.

Optional but recommended: `pre-commit install` runs gitleaks and ruff on every commit.
The gitleaks hook expects `gitleaks` on your PATH (`winget install Gitleaks.Gitleaks`,
`brew install gitleaks`).

## Adding a detector

1. Add `src/tripwire/sweep/detectors/<name>.py` with a read-only `detect(clients, region, config, now)`
   returning `Finding` objects, and register it in `DETECTORS` in `detectors/__init__.py`.
   Add its price to `common/pricing.py` (with the source and date you checked it) and a
   label to `LABELS` in `common/notify.py`.
2. Skip anything tagged `tripwire=ignore`. Use paginators. Handle `ClientError` per region.
3. Add tests in `tests/unit/`: it finds the zombie, ignores a healthy resource, and ignores a `tripwire=ignore` resource.
4. Add any read permission to **both** `terraform/iam.tf` and `cloudformation/cloudtripwire.yaml`
   (the tests fail if they differ), and document it in `docs/permissions.md`.
5. Document the rule, cost formula and suggested fix in `docs/detectors.md`, and add a row to the README table.

## Pull requests

- Keep them small and focused: one detector or one fix per PR.
- Write commit messages in the imperative: `Add idle RDS detector with tests`.
- Explain what changed and why in 2–4 lines, and link the issue.
- If you changed IAM, say so at the top of the PR. Those changes get extra review.
- Never run anything against a real AWS account from tests or CI.

## Code of conduct

Be kind and patient, especially with people who are new to AWS. That's who this project
is for. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
