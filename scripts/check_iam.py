"""Fail if an IAM policy grants destructive or wildcard actions.

Usage: python scripts/check_iam.py [FILE ...]   (default: terraform/iam.tf)

Reads IAM actions from Terraform `actions` / `not_actions` lists and from
jsonencode/JSON/CloudFormation YAML `Action` / `NotAction` values, then rejects:
  - Delete*, Terminate*, Release* actions (CloudTripwire stops, never deletes)
  - any wildcard: a bare "*", "<service>:*", or a partial one like "ec2:Describe*"
  - a statement on Resource "*" (or with not_resources / NotResource) using any action
    outside RESOURCE_STAR_ALLOWLIST, or using not_actions / NotAction at all
  - an action outside any {...} statement (a block-style YAML statement), since the
    Resource "*" check reads statements by their braces
Also fails if a file has no actions at all, so a parsing miss can't pass silently.
"""

import re
import sys
from pathlib import Path

DEFAULT_FILES = [Path("terraform/iam.tf")]

# Read-only actions that AWS only allows on Resource "*" (no resource-level permissions).
# Anything else on "*" fails the guard. Adding an entry needs a reason and the
# maintainer's approval (CLAUDE.md section 8); never add a write action here.
RESOURCE_STAR_ALLOWLIST = frozenset(
    {
        # EC2 Describe* calls don't support resource-level permissions.
        "ec2:DescribeRegions",  # every Lambda: list enabled regions
        "ec2:DescribeVolumes",  # sweep: ebs_unattached, ec2_stopped_long
        "ec2:DescribeAddresses",  # sweep: eip_unassociated
        "ec2:DescribeNatGateways",  # sweep: nat_idle
        "ec2:DescribeSnapshots",  # sweep: snapshots_old
        "ec2:DescribeImages",  # sweep: snapshots_old (AMI references)
        "ec2:DescribeInstances",  # sweep, ttl, killswitch
        # ELBv2 Describe* calls don't support resource-level permissions.
        "elasticloadbalancing:DescribeLoadBalancers",  # sweep: elb_no_targets
        "elasticloadbalancing:DescribeTargetGroups",  # sweep: elb_no_targets
        "elasticloadbalancing:DescribeTargetHealth",  # sweep: elb_no_targets
        "elasticloadbalancing:DescribeTags",  # sweep: elb_no_targets (ignore tag)
        "cloudwatch:GetMetricStatistics",  # sweep: nat_idle traffic; no resource-level perms
        "rds:DescribeDBInstances",  # ttl: list every DB instance (the list call needs "*")
        "cloudtrail:LookupEvents",  # report: Event history has no resource-level permissions
    }
)

# actions = ["a", "b"]  /  not_actions = [...]  (HCL, possibly multi-line)
_HCL_LIST = re.compile(r"\b(?:not_)?actions\s*=\s*\[(.*?)\]", re.DOTALL)
# "Action": "a"  /  Action = ["a", "b"]  (JSON or jsonencode)
_JSON_ACTION = re.compile(r"\"?\b(?:Not)?Action\"?\s*[:=]\s*(\[.*?\]|\"[^\"]*\")", re.DOTALL)
_STRING = re.compile(r"\"([^\"]*)\"")
_DESTRUCTIVE = re.compile(r"^[a-z0-9-]+:(delete|terminate|release)", re.IGNORECASE)


def _strip_comments(text: str) -> str:
    return re.sub(r"(?m)(#|//).*$", "", text)


def extract_actions(text: str) -> list[str]:
    text = _strip_comments(text)
    actions = []
    for pattern in (_HCL_LIST, _JSON_ACTION):
        for block in pattern.findall(text):
            actions.extend(_STRING.findall(block))
    return actions


def violations(action: str) -> list[str]:
    problems = []
    if "*" in action:
        problems.append("wildcard action")
    if _DESTRUCTIVE.match(action):
        problems.append("destructive action (Delete/Terminate/Release)")
    return problems


_ACTION_KEY = re.compile(
    r"\"?\b(actions|not_actions|Action|NotAction)\"?\s*[:=]\s*(\[.*?\]|\"[^\"]*\")", re.DOTALL
)
_RESOURCE_KEY = re.compile(
    r"\"?\b(resources|not_resources|Resource|NotResource)\"?\s*[:=]\s*(\[.*?\]|\"[^\"]*\")",
    re.DOTALL,
)


def _blocks(text: str) -> tuple[list[str], str]:
    """(own text of every {...} block that lists actions, text outside any block)."""
    text = _strip_comments(text)
    found, stack = [], [[]]  # stack of own-text buffers; [0] is top level
    for ch in text:
        if ch == "{":
            stack.append([])
        elif ch == "}" and len(stack) > 1:
            own = "".join(stack.pop())
            if _ACTION_KEY.search(own):
                found.append(own)
        else:
            stack[-1].append(ch)
    return found, "".join(stack[0])


def statements(text: str) -> list[str]:
    """The own text (nested blocks cut out) of every {...} block that lists actions.

    That is an HCL `statement { }`, a JSON/jsonencode statement object or a YAML flow
    mapping; their `condition { }` / `Condition: {}` children are cut out, so keys never
    leak upward. Interpolations like "${local.x}" become harmless tiny blocks.
    """
    return _blocks(text)[0]


def unbraced_actions(text: str) -> list[str]:
    """Actions listed outside any {...} statement, where the Resource "*" check can't see them.

    In CloudFormation YAML a block-style statement has no braces, so statements must be
    written as flow mappings. A trust policy's lone "sts:AssumeRole" is the one exception.
    """
    top = _blocks(text)[1]
    return [
        action
        for _, value in _ACTION_KEY.findall(top)
        for action in _STRING.findall(value)
        if action != "sts:AssumeRole"
    ]


def star_violations(statement: str) -> list[str]:
    """Problems with a statement that applies to Resource "*" (or uses NotResource)."""
    broad = any(
        key.startswith(("not_", "Not")) or "*" in _STRING.findall(value)
        for key, value in _RESOURCE_KEY.findall(statement)
    )
    if not broad:
        return []
    problems = []
    for key, value in _ACTION_KEY.findall(statement):
        for action in _STRING.findall(value):
            if key.startswith(("not_", "Not")):
                problems.append(f'{action!r}: not_actions/NotAction on Resource "*"')
            elif action not in RESOURCE_STAR_ALLOWLIST:
                problems.append(f'{action!r}: on Resource "*" but not in RESOURCE_STAR_ALLOWLIST')
    return problems


def check_file(path: Path) -> list[str]:
    """Return human-readable errors for one file (empty list = OK)."""
    text = path.read_text(encoding="utf-8")
    actions = extract_actions(text)
    if not actions:
        return [f"{path}: no IAM actions found (parser miss or wrong file?)"]
    errors = [
        f"{path}: {action!r}: {problem}" for action in actions for problem in violations(action)
    ]
    errors += [
        f"{path}: {action!r}: outside a {{...}} statement (write it as a flow mapping)"
        for action in unbraced_actions(text)
    ]
    return errors + [f"{path}: {p}" for s in statements(text) for p in star_violations(s)]


def main(argv: list[str]) -> int:
    files = [Path(a) for a in argv] or DEFAULT_FILES
    errors = [e for f in files for e in check_file(f)]
    for e in errors:
        print(e)
    if errors:
        print(f"IAM guard: {len(errors)} problem(s) found")
        return 1
    print(f"IAM guard: OK ({', '.join(str(f) for f in files)})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
