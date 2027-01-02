//! The chart's `tag` hop is ADR-1851 step 1 (yaadgaar #1097 stage 3): declared,
//! optional, and rendered only when `tag.host` is set.
//!
//! The render itself is asserted by hand in the PR (helm is not on the Rust
//! test path); these cases hold the three properties a later edit could break
//! without any render failing: no key is `required` yet, nothing the parent
//! must set ships a default, and no `TAG_*` variable escapes the `tag.host`
//! guard (an unguarded TAG_TLS_ENABLED would be read by a binary with no
//! TAG_HOST and mean nothing, and an unguarded TAG_HOST would dial a callee the
//! parent does not deploy).

use std::path::PathBuf;

use serde_json::Value;

fn read(relative: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|why| panic!("{} must be readable: {why}", path.display()))
}

const GUARD: &str = r#"{{- if (and (kindIs "map" .Values.tag) .Values.tag.host) }}"#;

#[test]
fn the_schema_declares_the_tag_block_closed_and_requires_nothing_in_it() {
    let schema: Value = serde_json::from_str(&read("chart/values.schema.json")).unwrap();
    let tag = &schema["properties"]["tag"];
    assert_eq!(tag["additionalProperties"], false);
    assert!(
        tag.get("required").is_none(),
        "ADR-1851 step 1: nothing required"
    );
    let tls = &tag["properties"]["tls"];
    assert_eq!(tls["additionalProperties"], false);
    assert!(
        tls.get("required").is_none(),
        "ADR-1851 step 1: nothing required"
    );
    for key in ["host", "port", "requestTimeoutSeconds"] {
        assert!(
            tag["properties"].get(key).is_some(),
            "tag.{key} is not declared"
        );
    }
    let root_required = schema["required"].as_array().cloned().unwrap_or_default();
    assert!(
        !root_required.iter().any(|k| k == "tag"),
        "`tag` must stay optional"
    );
}

#[test]
fn the_deployment_renders_every_tag_variable_inside_the_host_guard() {
    let deployment = read("chart/templates/deployment.yaml");
    let lines: Vec<&str> = deployment.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.trim() == GUARD)
        .expect("deployment.yaml must guard the TAG_* block on tag.host");

    let mut depth = 0usize;
    let mut inside = Vec::new();
    for line in &lines[start..] {
        let trimmed = line.trim();
        if trimmed.starts_with("{{- if") {
            depth += 1;
        } else if trimmed.starts_with("{{- end") {
            depth -= 1;
            if depth == 0 {
                break;
            }
        } else if let Some(name) = trimmed.strip_prefix("- name: TAG_") {
            inside.push(name.to_string());
        }
    }
    let everywhere: Vec<String> = lines
        .iter()
        .filter_map(|l| l.trim().strip_prefix("- name: TAG_").map(str::to_string))
        .collect();
    assert_eq!(
        inside, everywhere,
        "a TAG_* variable renders outside the guard"
    );
    for name in ["HOST", "PORT", "REQUEST_TIMEOUT_SECONDS", "TLS_ENABLED"] {
        assert!(
            inside.iter().any(|n| n == name),
            "TAG_{name} is not rendered"
        );
    }
}

/// The client leaf (yaadgaar #1581 step (b)): the parent gathers
/// `task.tag.tls.clientCertSecret` (chart#212), so the chart declares the three
/// keys, and the two `TAG_TLS_CLIENT_*` paths render inside the host guard and
/// only with a named Secret.
#[test]
fn the_tag_hop_declares_its_client_leaf_keys() {
    let schema: Value = serde_json::from_str(&read("chart/values.schema.json")).unwrap();
    let tls = &schema["properties"]["tag"]["properties"]["tls"]["properties"];
    for key in [
        "clientCertSecret",
        "clientCertSecretKey",
        "clientKeySecretKey",
    ] {
        assert!(tls.get(key).is_some(), "tag.tls.{key} is not declared");
    }
    let deployment = read("chart/templates/deployment.yaml");
    for name in ["TAG_TLS_CLIENT_CERT_FILE", "TAG_TLS_CLIENT_KEY_FILE"] {
        assert!(
            deployment.contains(&format!("- name: {name}")),
            "{name} is not rendered"
        );
    }
}

#[test]
fn the_tag_hop_defaults_only_its_ceiling() {
    let values = read("chart/values.yaml");
    let block: String = values
        .split("\ntag:\n")
        .nth(1)
        .expect("values.yaml declares `tag:`")
        .lines()
        .take_while(|l| l.is_empty() || l.starts_with(' '))
        .filter(|l| !l.trim_start().starts_with('#') && l.contains(':'))
        .map(|l| format!("{}\n", l.trim()))
        .collect();
    assert_eq!(
        block,
        "host: null\nport: null\nrequestTimeoutSeconds: 15\ntls:\nenabled: null\n\
         caSecret: null\ncaSecretKey: null\ndomain: null\nclientCertSecret: null\n\
         clientCertSecretKey: null\nclientKeySecretKey: null\n"
    );
}
