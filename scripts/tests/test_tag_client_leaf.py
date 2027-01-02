"""The tag hop's client leaf (yaadgaar #1581 step (b), ADR-1851 step 2).

tag serves `clientAuth: "required"` in the estate, so task must present a leaf
on its tag dial. The binary reads `TAG_TLS_CLIENT_CERT_FILE` and
`TAG_TLS_CLIENT_KEY_FILE` (`upstream::UpstreamTls::from_lookup`). The chart
renders them, and the `tag-client-cert` directory mount they name, only when
`tag.host` is set, `tag.tls.enabled` is true and `tag.tls.clientCertSecret` is
named: the same two levers as `taskDb.tls` (encrypt first, present second).

Run: python3 -m pytest scripts/tests/test_tag_client_leaf.py -q
"""

from __future__ import annotations

from pathlib import Path

import yaml

from test_values_schema import render, values_file

HOP = {
    "tag": {
        "host": "tag",
        "port": 50052,
        "tls": {"enabled": True, "caSecret": "tag-tls", "caSecretKey": "ca.crt"},
    }
}
LEAF = {"clientCertSecret": "task-client-tls", "clientCertSecretKey": "tls.crt", "clientKeySecretKey": "tls.key"}


def with_tls(**tls) -> dict:
    body = {"tag": {**HOP["tag"], "tls": {**HOP["tag"]["tls"], **tls}}}
    return body


def deployment(tmp_path: Path, name: str, body: dict) -> dict:
    result = render("-f", values_file(tmp_path, name, body))
    assert result.returncode == 0, result.stderr
    documents = [d for d in yaml.safe_load_all(result.stdout) if d]
    return next(d for d in documents if d["kind"] == "Deployment")


def env_of(document: dict) -> dict:
    container = document["spec"]["template"]["spec"]["containers"][0]
    return {e["name"]: e.get("value") for e in container.get("env", [])}


def volume(document: dict, name: str):
    volumes = document["spec"]["template"]["spec"].get("volumes") or []
    return next((v for v in volumes if v["name"] == name), None)


def mount(document: dict, name: str):
    container = document["spec"]["template"]["spec"]["containers"][0]
    return next((m for m in container.get("volumeMounts") or [] if m["name"] == name), None)


def test_a_named_leaf_renders_both_paths_and_a_directory_mount(tmp_path: Path) -> None:
    document = deployment(tmp_path, "leaf", with_tls(**LEAF))
    env = env_of(document)
    assert env["TAG_TLS_CLIENT_CERT_FILE"] == "/var/run/secrets/tag-client-cert/client.crt"
    assert env["TAG_TLS_CLIENT_KEY_FILE"] == "/var/run/secrets/tag-client-cert/client.key"
    assert mount(document, "tag-client-cert") == {
        "name": "tag-client-cert",
        "mountPath": "/var/run/secrets/tag-client-cert",
        "readOnly": True,
    }
    secret = volume(document, "tag-client-cert")["secret"]
    assert secret["secretName"] == "task-client-tls"
    assert secret["optional"] is True
    assert secret["items"] == [{"key": "tls.crt", "path": "client.crt"}, {"key": "tls.key", "path": "client.key"}]


def test_no_named_leaf_presents_nothing(tmp_path: Path) -> None:
    document = deployment(tmp_path, "no-leaf", with_tls())
    env = env_of(document)
    assert "TAG_TLS_CLIENT_CERT_FILE" not in env and "TAG_TLS_CLIENT_KEY_FILE" not in env
    assert volume(document, "tag-client-cert") is None
    assert mount(document, "tag-client-cert") is None


def test_a_named_leaf_with_tls_off_presents_nothing(tmp_path: Path) -> None:
    document = deployment(tmp_path, "leaf-tls-off", with_tls(enabled=False, **LEAF))
    env = env_of(document)
    assert env["TAG_TLS_ENABLED"] == "0"
    assert "TAG_TLS_CLIENT_CERT_FILE" not in env
    assert volume(document, "tag-client-cert") is None


def test_a_named_leaf_with_no_host_renders_no_tag_variable(tmp_path: Path) -> None:
    body = {"tag": {"tls": {"enabled": True, **LEAF}}}
    document = deployment(tmp_path, "leaf-no-host", body)
    assert not [name for name in env_of(document) if name.startswith("TAG_")]
    assert volume(document, "tag-client-cert") is None


def test_the_leaf_does_not_share_task_dbs_mount(tmp_path: Path) -> None:
    body = with_tls(**LEAF)
    body["taskDb"] = {
        "tls": {"clientCertSecret": "task-client-tls", "clientCertSecretKey": "tls.crt", "clientKeySecretKey": "tls.key"}
    }
    document = deployment(tmp_path, "both-leaves", body)
    assert mount(document, "client-cert")["mountPath"] != mount(document, "tag-client-cert")["mountPath"]


def test_a_named_leaf_without_its_certificate_key_refuses_by_name(tmp_path: Path) -> None:
    result = render("-f", values_file(tmp_path, "no-cert-key", with_tls(clientCertSecret="task-client-tls", clientKeySecretKey="tls.key")))
    assert result.returncode != 0, result.stdout
    assert "tag.tls.clientCertSecretKey" in result.stderr, result.stderr


def test_a_named_leaf_without_its_private_key_refuses_by_name(tmp_path: Path) -> None:
    result = render("-f", values_file(tmp_path, "no-key-key", with_tls(clientCertSecret="task-client-tls", clientCertSecretKey="tls.crt")))
    assert result.returncode != 0, result.stdout
    assert "tag.tls.clientKeySecretKey" in result.stderr, result.stderr
