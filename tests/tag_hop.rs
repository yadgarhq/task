//! The `tag` hop's configuration (yaadgaar #1097 stage 3, ADR-1851 step 1):
//! optional while `TAG_HOST` is unset, and every other `TAG_*` value required
//! with no default once it is set (ADR-0569, ADR-0845).

use std::time::Duration;

use yadgar_task::tag_hop::TagHop;
use yadgar_task::upstream::{TlsConfigError, UpstreamTls, TAG};

fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let vars: Vec<(String, String)> = vars
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |key| vars.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

const SET: [(&str, &str); 4] = [
    ("TAG_HOST", "tag"),
    ("TAG_PORT", "50052"),
    ("TAG_REQUEST_TIMEOUT_SECONDS", "15"),
    ("TAG_TLS_ENABLED", "0"),
];

fn without(name: &str) -> Vec<(&'static str, &'static str)> {
    SET.iter().copied().filter(|(k, _)| *k != name).collect()
}

fn with(name: &'static str, value: &'static str) -> Vec<(&'static str, &'static str)> {
    let mut vars = without(name);
    vars.push((name, value));
    vars
}

#[test]
fn no_tag_host_is_no_hop() {
    assert_eq!(TagHop::from_lookup(lookup(&[])), Ok(None));
}

#[test]
fn a_set_host_reads_every_value() {
    let hop = TagHop::from_lookup(lookup(&SET))
        .expect("a complete hop")
        .expect("TAG_HOST is set");
    assert_eq!(hop.host(), "tag");
    assert_eq!(hop.port(), 50052);
    assert_eq!(hop.ceiling(), Duration::from_secs(15));
    assert!(hop.tls().is_none(), "TAG_TLS_ENABLED=0 is cleartext");
}

#[test]
fn an_empty_host_is_refused_not_read_as_unset() {
    let error = TagHop::from_lookup(lookup(&with("TAG_HOST", ""))).unwrap_err();
    assert!(error.contains("TAG_HOST"), "{error}");
    assert!(error.contains("tag.host"), "{error}");
}

#[test]
fn once_the_host_is_set_each_other_value_is_required() {
    for (name, chart_key) in [
        ("TAG_PORT", "tag.port"),
        ("TAG_REQUEST_TIMEOUT_SECONDS", "tag.requestTimeoutSeconds"),
        ("TAG_TLS_ENABLED", "tag.tls.enabled"),
    ] {
        let error = TagHop::from_lookup(lookup(&without(name))).unwrap_err();
        assert!(error.contains(name), "{name}: {error}");
        assert!(error.contains(chart_key), "{name}: {error}");
    }
}

#[test]
fn a_port_that_is_not_a_port_is_refused() {
    let error = TagHop::from_lookup(lookup(&with("TAG_PORT", "tag"))).unwrap_err();
    assert!(error.contains("TAG_PORT"), "{error}");
}

#[test]
fn a_ceiling_outside_the_dial_bounds_is_refused() {
    let error = TagHop::from_lookup(lookup(&with("TAG_REQUEST_TIMEOUT_SECONDS", "3"))).unwrap_err();
    assert!(error.contains("TAG_REQUEST_TIMEOUT_SECONDS"), "{error}");
}

/// The TLS refusal names the TAG chart key, not `taskDb.tls.enabled`.
#[test]
fn the_tls_refusal_names_the_tag_chart_key() {
    let error = UpstreamTls::from_lookup(TAG, lookup(&[])).unwrap_err();
    assert!(matches!(error, TlsConfigError::EnabledNotBoolean(TAG, _)));
    let message = error.to_string();
    // No message in the assertion text: CodeQL reads the refusal as carrying
    // configuration values (rust/cleartext-logging).
    assert!(message.contains("tag.tls.enabled"));
    assert!(!message.contains("taskDb"));
}

/// With TLS on, the hop carries the CA path the chart mounts.
#[test]
fn a_tls_hop_reads_its_ca_path() {
    let hop = TagHop::from_lookup(lookup(&[
        ("TAG_HOST", "tag"),
        ("TAG_PORT", "50052"),
        ("TAG_REQUEST_TIMEOUT_SECONDS", "15"),
        ("TAG_TLS_ENABLED", "1"),
        ("TAG_TLS_CA_FILE", "/var/run/config/tag-ca/ca.pem"),
    ]))
    .unwrap()
    .unwrap();
    assert_eq!(
        hop.tls().map(|t| t.ca_file().display().to_string()),
        Some("/var/run/config/tag-ca/ca.pem".to_string())
    );
}
