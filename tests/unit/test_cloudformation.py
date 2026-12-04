"""CloudFormation templates: IAM guard coverage and parity with the Terraform module.

cfn-lint (CI) checks the templates are valid; these tests check they match terraform/
and that scripts/check_iam.py really sees every statement in them.
"""

import importlib.util
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
MAIN = ROOT / "cloudformation" / "cloudtripwire.yaml"
FORWARDER = ROOT / "cloudformation" / "forwarder.yaml"
TEMPLATES = (MAIN, FORWARDER)

_spec = importlib.util.spec_from_file_location("check_iam", ROOT / "scripts" / "check_iam.py")
check_iam = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_iam)


class _CfnLoader(yaml.SafeLoader):
    """SafeLoader that keeps short-form intrinsics (!Sub, !Ref, ...) as plain values."""


def _intrinsic(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return {suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {suffix: loader.construct_sequence(node, deep=True)}
    return {suffix: loader.construct_mapping(node, deep=True)}


_CfnLoader.add_multi_constructor("!", _intrinsic)


def load(path: Path) -> dict:
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_CfnLoader)  # noqa: S506


def as_list(value) -> list:
    return value if isinstance(value, list) else [value]


def permission_statements(path: Path) -> list[dict]:
    """Every statement of every role's inline policies (trust policies excluded)."""
    found = []
    for res in load(path)["Resources"].values():
        if res["Type"] == "AWS::IAM::Role":
            for policy in res["Properties"].get("Policies", []):
                found.extend(policy["PolicyDocument"]["Statement"])
    return found


def test_guard_passes_on_the_templates(capsys):
    assert check_iam.main([str(p) for p in TEMPLATES]) == 0
    assert "IAM guard: OK" in capsys.readouterr().out


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: p.name)
def test_guard_sees_every_permission_statement(path):
    """Each statement parsed by a real YAML loader is one the guard's brace parser found."""
    seen = [
        frozenset(check_iam._STRING.findall(value))
        for s in check_iam.statements(path.read_text(encoding="utf-8"))
        for key, value in check_iam._ACTION_KEY.findall(s)
        if key == "Action"
    ]
    statements = permission_statements(path)
    assert statements
    for st in statements:
        assert frozenset(as_list(st["Action"])) in seen, st.get("Sid")


def test_guard_rejects_bad_actions_in_the_template(tmp_path):
    text = MAIN.read_text(encoding="utf-8")
    bad = tmp_path / "bad.yaml"
    bad.write_text(text.replace('"ec2:DescribeVolumes"', '"ec2:DeleteVolume"'), encoding="utf-8")
    errors = check_iam.check_file(bad)
    assert any("ec2:DeleteVolume" in e and "destructive" in e for e in errors)
    assert any("ec2:DeleteVolume" in e and "RESOURCE_STAR_ALLOWLIST" in e for e in errors)


def test_guard_rejects_block_style_statements(tmp_path):
    bad = tmp_path / "block.yaml"
    bad.write_text(
        'Statement:\n  - Effect: Allow\n    Action: ["sns:Publish"]\n    Resource: "*"\n',
        encoding="utf-8",
    )
    [error] = check_iam.check_file(bad)
    assert "sns:Publish" in error and "outside a {...} statement" in error


def test_trust_policy_assume_role_may_be_block_style(tmp_path):
    ok = tmp_path / "trust.yaml"
    ok.write_text(
        'Statement:\n  - Effect: Allow\n    Action: "sts:AssumeRole"\n'
        '  - { Sid: X, Effect: Allow, Action: ["sns:Publish"], Resource: !Ref T }\n',
        encoding="utf-8",
    )
    assert check_iam.check_file(ok) == []


def test_same_actions_as_terraform():
    tf = set(check_iam.extract_actions((ROOT / "terraform" / "iam.tf").read_text()))
    cfn = {a for p in TEMPLATES for st in permission_statements(p) for a in as_list(st["Action"])}
    assert cfn == tf - {"sts:AssumeRole"}


def _tf_env_keys() -> dict[str, set[str]]:
    """Lambda name -> environment variable names, from terraform/lambda.tf."""
    text = (ROOT / "terraform" / "lambda.tf").read_text(encoding="utf-8")
    keys = {}
    for name, body in re.findall(
        r'resource "aws_lambda_function" "(\w+)" \{(.*?)\n\}', text, re.DOTALL
    ):
        block = re.search(r"variables = \{(.*?)\}", body, re.DOTALL).group(1)
        keys[name] = set(re.findall(r"^\s*([A-Z_]+)\s*=", block, re.MULTILINE))
    return keys


def test_lambdas_match_terraform():
    resources = load(MAIN)["Resources"]
    functions = {
        r["Properties"]["FunctionName"].removeprefix("cloudtripwire-"): r["Properties"]
        for r in resources.values()
        if r["Type"] == "AWS::Lambda::Function"
    }
    tf_env = _tf_env_keys()
    assert set(functions) == set(tf_env) == {"sweep", "ttl", "killswitch", "report"}
    for name, props in functions.items():
        assert set(props["Environment"]["Variables"]) == tf_env[name], name
        assert props["Handler"] == f"tripwire.{name}.handler.handler"
        assert props["Runtime"] == "python3.12"


def test_schedule_group_name_matches_the_kill_switch():
    from tripwire.killswitch import handler

    groups = [
        r["Properties"]["Name"]
        for r in load(MAIN)["Resources"].values()
        if r["Type"] == "AWS::Scheduler::ScheduleGroup"
    ]
    assert groups == [handler.REPORT_SCHEDULE_GROUP]


def test_event_patterns_match_terraform():
    """Kill switch patterns are identical in the main stack, the forwarder and Terraform."""
    tf = (ROOT / "terraform" / "eventbridge.tf").read_text(encoding="utf-8")
    patterns = [
        r["Properties"]["EventPattern"]
        for p in TEMPLATES
        for r in load(p)["Resources"].values()
        if r["Type"] == "AWS::Events::Rule" and "EventPattern" in r["Properties"]
    ]
    assert len(patterns) == 4
    for pattern in patterns:
        assert pattern["source"][0] in ("aws.health", "aws.guardduty")
        if pattern["source"] == ["aws.health"]:
            assert pattern["detail"] == {"eventTypeCode": ["AWS_RISK_CREDENTIALS_EXPOSED"]}
            assert "AWS_RISK_CREDENTIALS_EXPOSED" in tf
        else:
            prefixes = [t["prefix"] for t in pattern["detail"]["type"]]
            assert prefixes == [
                "CryptoCurrency:EC2/",
                "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration",
            ]
            for prefix in prefixes:
                assert f'prefix = "{prefix}"' in tf


def test_code_key_placeholder_is_replaced_by_the_release_workflow():
    params = load(MAIN)["Parameters"]
    assert "0.0.0-dev" in params["CodeKey"]["Default"]
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "0.0.0-dev" in release
