"""yaadgaar #1497 (ADR-1918 option B, ADR-0975 parity with iam).

TWO RULES, BOTH ON `tls.clientAuth`:

1. WITH `tls.enabled` TRUE, task refuses a `tls.clientAuth` other than
   `"required"` while `networkPolicy.enabled` is false. `"off"` and
   `"optional"` let a caller with no client certificate through the handshake,
   and with the NetworkPolicy off nothing else limits who may reach the port.
   The render refuses the pair and names both knobs.

2. WITH `tls.enabled` FALSE, task ignores `tls.clientAuth`: the chart does not
   validate it and renders LISTEN_TLS_CLIENT_AUTH as the constant "off", as
   iam does (ADR-0975). The binary refuses any other mode beside a cleartext
   listener (lifecycle `ClientAuthWithoutTls`, ADR-0854), so the constant is
   what lets the D80 all-off render, which merges `chart/ci/values.yaml` and
   then sets every `enabled` key false, boot.

Run: python3 -m pytest scripts/tests/test_client_auth_network_policy.py -q
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from test_values_schema import CHART, CI_VALUES, VALUES, deployment_env, helm

REFUSAL = "while `networkPolicy.enabled` is false"


def overlay(tmp_path: Path, body: dict) -> Path:
    path = tmp_path / "overlay.yaml"
    path.write_text(yaml.safe_dump(body))
    return path


def render(tmp_path: Path, body: dict):
    return helm("template", "x", str(CHART), "-f", str(CI_VALUES), "-f", str(overlay(tmp_path, body)))


@pytest.mark.parametrize("mode", ["off", "optional"])
def test_a_mode_other_than_required_with_policy_off_is_refused_naming_both_knobs(tmp_path, mode):
    result = render(tmp_path, {"tls": {"clientAuth": mode}, "networkPolicy": {"enabled": False}})
    assert result.returncode != 0, result.stdout
    assert f"task: `tls.clientAuth: {mode}` is refused {REFUSAL}" in result.stderr, result.stderr
    assert "`tls.clientAuth`" in result.stderr and "`networkPolicy.enabled`" in result.stderr


@pytest.mark.parametrize("mode", ["off", "optional"])
def test_a_mode_other_than_required_with_policy_unset_is_refused(tmp_path, mode):
    """`values.yaml` ships `networkPolicy.enabled: false`, so the default is refused too."""
    result = render(tmp_path, {"tls": {"clientAuth": mode}})
    assert result.returncode != 0, result.stdout
    assert REFUSAL in result.stderr, result.stderr


@pytest.mark.parametrize("policy", [True, False])
def test_required_renders_with_the_policy_on_or_off(tmp_path, policy):
    result = render(tmp_path, {"tls": {"clientAuth": "required"}, "networkPolicy": {"enabled": policy}})
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("mode", ["off", "optional"])
def test_a_mode_other_than_required_with_policy_on_renders(tmp_path, mode):
    result = render(tmp_path, {"tls": {"clientAuth": mode}, "networkPolicy": {"enabled": True}})
    assert result.returncode == 0, result.stderr
    assert deployment_env(result.stdout)["LISTEN_TLS_CLIENT_AUTH"] == mode


@pytest.mark.parametrize("mode", ["off", "optional", "required", "bogus"])
def test_tls_off_ignores_client_auth_and_renders_the_constant_off(tmp_path, mode):
    result = render(
        tmp_path,
        {"tls": {"enabled": False, "clientAuth": mode}, "networkPolicy": {"enabled": False}},
    )
    assert result.returncode == 0, result.stderr
    env = deployment_env(result.stdout)
    assert env["LISTEN_TLS_CLIENT_AUTH"] == "off", env
    assert "LISTEN_TLS_CLIENT_CA_FILE" not in env


def flip_enabled(node):
    """Set every boolean key named `enabled`, at any depth, to false (D80)."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "enabled" and isinstance(value, bool):
                node[key] = False
            else:
                flip_enabled(value)
    elif isinstance(node, list):
        for item in node:
            flip_enabled(item)


def merge(base: dict, over: dict) -> dict:
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            merge(base[key], value)
        else:
            base[key] = value
    return base


def test_the_d80_all_off_render_of_the_ci_values_renders_the_constant_off(tmp_path):
    """THE GATE THAT BLOCKED #1497: the CI file's `required` plus a client CA,
    merged over `values.yaml`, with every `enabled` key then set false —
    `tls.enabled` and `networkPolicy.enabled` included — must render."""
    values = merge(yaml.safe_load(VALUES.read_text()), yaml.safe_load(CI_VALUES.read_text()))
    assert values["tls"]["clientAuth"] == "required"
    flip_enabled(values)
    assert values["tls"]["enabled"] is False and values["networkPolicy"]["enabled"] is False
    path = tmp_path / "all-off.yaml"
    path.write_text(yaml.safe_dump(values))
    result = helm("template", "x", str(CHART), "-f", str(path))
    assert result.returncode == 0, result.stderr
    env = deployment_env(result.stdout)
    assert env["LISTEN_TLS_CLIENT_AUTH"] == "off", env
    assert "LISTEN_TLS_CLIENT_CA_FILE" not in env
