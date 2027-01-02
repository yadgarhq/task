//! The `tag` hop's configuration (D51; yaadgaar #1097 stage 3).
//!
//! **OPTIONAL UNTIL `tag.host` IS SET (ADR-1851 step 1).** The chart renders
//! the `TAG_*` block only when `tag.host` is set, and the parent chart sets it
//! in a later step. With `TAG_HOST` unset, task boots with no tag hop: a
//! create with tag names and a find with `require_tags` answer UNAVAILABLE,
//! and a read with tag ids fails open with its warning (see
//! `service::tags`). A later release makes the key required (ADR-1851 step 3).
//!
//! **SET, EVERYTHING ELSE IS REQUIRED WITH NO DEFAULT** (ADR-0569, ADR-0845):
//! `TAG_PORT`, `TAG_REQUEST_TIMEOUT_SECONDS` and `TAG_TLS_ENABLED`, and the TLS
//! files when TLS is on. A set-but-empty `TAG_HOST` is refused, not read as
//! unset: Helm renders a nulled value as `""`, and guessing "no hop" from it
//! would hide a deployment mistake.

use std::time::Duration;

use tonic::transport::Channel;
use yadgar_dial::BalanceError;

use crate::service::Task;
use crate::upstream::{self, UpstreamTls, TAG};

/// The `tag` hop's values, read before the watch set and the dial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagHop {
    host: String,
    port: u16,
    tls: Option<UpstreamTls>,
    ceiling: Duration,
}

impl TagHop {
    /// `Ok(None)`: `TAG_HOST` is unset, so there is no tag hop.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let host = match lookup("TAG_HOST") {
            None => return Ok(None),
            Some(host) if host.trim().is_empty() => {
                return Err(
                    "TAG_HOST is set but EMPTY. Unset `tag.host` to run with no tag \
                     hop (ADR-1851 step 1), or set it to the tag Service's name."
                        .to_string(),
                )
            }
            Some(host) => host.trim().to_string(),
        };
        let port = match lookup("TAG_PORT").map(|p| p.trim().to_string()) {
            None => {
                return Err(
                    "TAG_PORT is NOT SET, and TAG_HOST is. Once `tag.host` is set, \
                     `tag.port` is required with no default (ADR-0569)."
                        .to_string(),
                )
            }
            Some(port) => port
                .parse::<u16>()
                .map_err(|e| format!("TAG_PORT is not a port number ({port:?}): {e}"))?,
        };
        let tls = UpstreamTls::from_lookup(TAG, &lookup).map_err(|e| e.to_string())?;
        let ceiling =
            upstream::tag_request_timeout_from_lookup(&lookup).map_err(|e| e.to_string())?;
        Ok(Some(Self {
            host,
            port,
            tls,
            ceiling,
        }))
    }

    /// [`Self::from_lookup`] over the process environment, with a warning when
    /// there is no hop, so the boot log says why tag calls answer UNAVAILABLE.
    pub fn from_env() -> Result<Option<Self>, String> {
        let hop = Self::from_lookup(|key| std::env::var(key).ok())?;
        if hop.is_none() {
            tracing::warn!(
                chart_key = "tag.host",
                "no tag hop is configured: a create with tag names and a find with require_tags \
                 answer UNAVAILABLE, and reads carry TAG_NAMES_UNAVAILABLE, until it is \
                 (ADR-1851 step 1)"
            );
        }
        Ok(hop)
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The hop's TLS material; `None` is the explicit cleartext `"0"`.
    pub fn tls(&self) -> Option<&UpstreamTls> {
        self.tls.as_ref()
    }

    /// The ceiling on each tag call (ADR-1019).
    pub fn ceiling(&self) -> Duration {
        self.ceiling
    }

    /// Dial `tag` (lazily, ADR-0532): a tag that has not appeared yet fails
    /// calls, not the boot.
    pub async fn connect(&self) -> Result<Channel, BalanceError> {
        upstream::connect(&self.host, self.port, self.tls.as_ref(), self.ceiling).await
    }

    /// `task` with the hop dialled, or `task` unchanged when there is none.
    pub async fn attach(hop: Option<Self>, task: Task) -> Result<Task, BalanceError> {
        let Some(hop) = hop else {
            return Ok(task);
        };
        let channel = hop.connect().await?;
        tracing::info!(
            tag_tls = hop.tls.is_some(),
            tag_ceiling_secs = hop.ceiling.as_secs(),
            "connected to tag"
        );
        Ok(task.with_tag(channel, hop.ceiling))
    }
}
