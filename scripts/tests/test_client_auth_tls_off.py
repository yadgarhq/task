"""yaadgaar #1497 (ADR-1918 option B, ADR-0975 parity with iam).

WITH `tls.enabled` FALSE, task ignores `tls.clientAuth`: the chart does not
validate it and renders LISTEN_TLS_CLIENT_AUTH as the constant "off", as iam
does (ADR-0975). The binary refuses any other mode beside a cleartext listener
(lifecycle `ClientAuthWithoutTls`, ADR-0854), so the constant is what lets the
D80 all-off render, which merges `chart/ci/values.yaml` (`required`) and then
sets every `enabled` key false, boot.

The #1497 refusal of a non-`required` mode with TLS on and the NetworkPolicy
off lands in a later change, after the parent chart's fixture moves (K-8 order).

Run: python3 -m pytest scripts/tests/test_client_auth_tls_off.py -q
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from test_values_schema import CHART, CI_VALUES, VALUES, deployment_env, helm


def overlay(tmp_path: Path, body: dict) -> Path:
    path = tmp_path / "overlay.yaml"
    path.write_text(yaml.safe_dump(body))
    return path


def render(tmp_path: Path, body: dict):
    return helm("template", "x", str(CHART), "-f", str(CI_VALUES), "-f", str(overlay(tmp_path, body)))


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
