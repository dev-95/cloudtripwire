import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("check_iam", ROOT / "scripts" / "check_iam.py")
check_iam = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_iam)


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "iam.tf"
    path.write_text(text, encoding="utf-8")
    return path


def test_real_iam_tf_passes(capsys):
    assert check_iam.main([str(ROOT / "terraform" / "iam.tf")]) == 0
    assert "IAM guard: OK" in capsys.readouterr().out


def test_ci_file_holds_every_lambda_policy():
    """CI checks terraform/iam.tf only, so every role's actions must live there."""
    actions = set(check_iam.extract_actions((ROOT / "terraform" / "iam.tf").read_text()))
    for action in (
        "ec2:DescribeVolumes",  # sweep
        "rds:StopDBInstance",  # ttl
        "iam:UpdateAccessKey",  # killswitch
        "iam:GetAccessKeyLastUsed",
        "events:PutEvents",  # killswitch forwarder
        "scheduler:CreateSchedule",  # killswitch: report schedule
        "cloudtrail:LookupEvents",  # report
        "lambda:InvokeFunction",  # scheduler role
    ):
        assert action in actions
    others = [p.name for p in (ROOT / "terraform").glob("*.tf") if p.name != "iam.tf"]
    for name in others:  # no IAM policy documents hiding in another file
        assert "aws_iam_policy_document" not in (ROOT / "terraform" / name).read_text(), name


def test_extracts_multiline_hcl_lists_and_skips_comments():
    text = """
    statement {
      actions = [
        "ec2:DescribeVolumes", # "ec2:DeleteVolume" in a comment is ignored
        "ec2:DescribeAddresses",
      ]
    }
    statement {
      actions = ["sns:Publish"]
    }
    """
    assert check_iam.extract_actions(text) == [
        "ec2:DescribeVolumes",
        "ec2:DescribeAddresses",
        "sns:Publish",
    ]


BAD_POLICY = """
data "aws_iam_policy_document" "bad" {
  statement {
    actions   = ["ec2:DescribeVolumes", "ec2:DeleteVolume", "ec2:TerminateInstances"]
    resources = ["*"]
  }
  statement {
    not_actions = ["ec2:ReleaseAddress"]
    resources   = ["*"]
  }
  statement {
    actions   = ["iam:*", "*", "s3:Get*"]
    resources = ["*"]
  }
}
"""


def test_bad_policy_fails_with_every_problem(tmp_path, capsys):
    path = write(tmp_path, BAD_POLICY)

    assert check_iam.main([str(path)]) == 1

    out = capsys.readouterr().out
    for action in (
        "ec2:DeleteVolume",
        "ec2:TerminateInstances",
        "ec2:ReleaseAddress",
        "iam:*",
        "'*'",
        "s3:Get*",
    ):
        assert action in out
    assert "ec2:DescribeVolumes" not in out
    # 6 action problems + 6 Resource "*" problems (every non-allowlisted action on "*")
    assert "12 problem(s)" in out


@pytest.mark.parametrize(
    "text",
    [
        'policy = jsonencode({ Statement = [{ Action = "ec2:DeleteSnapshot" }] })',
        'policy = jsonencode({ Statement = [{ Action = ["sns:Publish", "dynamodb:*"] }] })',
        '{"Statement": [{"Effect": "Allow", "NotAction": "*", "Resource": "*"}]}',
    ],
)
def test_json_and_jsonencode_policies_are_checked(tmp_path, text):
    assert check_iam.check_file(write(tmp_path, text)) != []


@pytest.mark.parametrize(
    "action",
    ["ec2:deletevolume", "rds:DeleteDBInstance", "ec2:ReleaseHosts", "ec2:terminateinstances"],
)
def test_destructive_is_case_insensitive(action):
    assert check_iam.violations(action)


@pytest.mark.parametrize("action", ["ec2:StopInstances", "iam:UpdateAccessKey", "sns:Publish"])
def test_allowed_actions(action):
    assert check_iam.violations(action) == []


def test_file_without_actions_fails(tmp_path):
    [error] = check_iam.check_file(write(tmp_path, 'resource "aws_iam_role" "x" {}'))
    assert "no IAM actions found" in error


# --- Resource "*" allowlist ------------------------------------------------


def star(actions: str, extra: str = "", resources: str = 'resources = ["*"]') -> str:
    return f"""
    data "aws_iam_policy_document" "x" {{
      statement {{
        actions   = [{actions}]
        {resources}
        {extra}
      }}
    }}
    """


def test_allowlisted_read_actions_on_star_pass(tmp_path):
    text = star('"ec2:DescribeRegions", "cloudtrail:LookupEvents"')
    assert check_iam.check_file(write(tmp_path, text)) == []


@pytest.mark.parametrize("action", ["sns:Publish", "ec2:StopInstances", "s3:ListAllMyBuckets"])
def test_unlisted_action_on_star_fails(tmp_path, action):
    [error] = check_iam.check_file(write(tmp_path, star(f'"{action}"')))
    assert action in error and "RESOURCE_STAR_ALLOWLIST" in error


def test_scoped_resource_is_not_checked_against_allowlist(tmp_path):
    text = star('"sns:Publish"', resources="resources = [aws_sns_topic.alerts.arn]")
    assert check_iam.check_file(write(tmp_path, text)) == []


def test_nested_condition_and_interpolation_do_not_hide_star(tmp_path):
    condition = """condition {
          test     = "StringEquals"
          variable = "aws:ResourceTag/x"
          values   = ["${local.account_id}"]
        }"""
    [error] = check_iam.check_file(write(tmp_path, star('"ec2:StopInstances"', condition)))
    assert "ec2:StopInstances" in error


def test_not_resources_and_not_actions_are_broad(tmp_path):
    text = star('"ec2:DescribeRegions"', resources='not_resources = ["arn:aws:s3:::x"]')
    assert check_iam.check_file(write(tmp_path, text)) == []  # allowlisted, still fine
    text = star('"sns:Publish"', resources='not_resources = ["arn:aws:s3:::x"]')
    assert check_iam.check_file(write(tmp_path, text)) != []
    text = 'statement {\n not_actions = ["ec2:DescribeRegions"]\n resources = ["*"]\n}'
    [error] = check_iam.check_file(write(tmp_path, text))
    assert "not_actions" in error


def test_jsonencode_statement_on_star_is_checked(tmp_path):
    text = 'policy = jsonencode({ Statement = [{ Action = "sns:Publish", Resource = "*" }] })'
    [error] = check_iam.check_file(write(tmp_path, text))
    assert "sns:Publish" in error


def test_allowlist_is_read_only():
    for action in check_iam.RESOURCE_STAR_ALLOWLIST:
        verb = action.split(":", 1)[1]
        assert verb.startswith(("Describe", "Get", "List", "Lookup")), action


def test_real_iam_tf_star_statements_are_found():
    """Parser sanity: the real file's Resource "*" statements are seen (sweep, ttl, killswitch)."""
    text = (ROOT / "terraform" / "iam.tf").read_text(encoding="utf-8")
    on_star = [s for s in check_iam.statements(text) if '"*"' in s]
    assert len(on_star) >= 3
    assert any("ec2:DescribeVolumes" in s for s in on_star)
