//! The tag flow (D51, ADR-1796, ADR-1799; yaadgaar #1097 stage 3).
//!
//! **A CREATE RESOLVES, THEN STORES IDS.** A create with tag names calls
//! `ResolveTags` with the names, `reject_unknown = false` and the key
//! `task:<key>` (ADR-1643). task-db receives the answered ids, distinct, in
//! first-occurrence order, in `Task.tag_ids`; the names are not stored. Names
//! with an empty key are refused INVALID_ARGUMENT before any call. When
//! ResolveTags fails, the create answers its status and task-db is not called
//! (ADR-1644). No names: no tag call.
//!
//! **A READ NAMES, AND FAILS OPEN.** A read takes the distinct ids of every
//! task in its answer and sends them to `BatchGetTags` in chunks of at most
//! [`TAG_MAX_IDS`], one call at a time. tag answers each ALIAS row's target
//! itself (`tag/v1` BatchGetTagsResponse), so task adds no ids. When a call
//! fails with any status, the read still answers OK with the ids, no rows
//! (earlier chunks' rows are dropped) and `TAG_NAMES_UNAVAILABLE: <code>`.
//!
//! **A FILTER EXPANDS.** `FindTasksRequest.require_tags` goes to ONE
//! `ExpandTags`; each expansion becomes one `TagIdSet` for task-db. An unknown
//! name expands to no ids, and task-db matches nothing for an empty set, so
//! the page is empty. A refusal by tag passes through; any other failure is
//! UNAVAILABLE.
//!
//! **NO `tag.host` (ADR-1851 step 1).** A create with names and a filter
//! answer UNAVAILABLE. A read fails open with `TAG_NAMES_UNAVAILABLE:
//! UNAVAILABLE`, because the proto documents reads as failing open and no read
//! refusal for it (ADR-1621).
//!
//! **ONE DEADLINE.** Each tag call is bounded by the lesser of the tag ceiling
//! and what the caller has left (ADR-1019), as every `-db` call is.

use std::collections::HashSet;
use std::time::Duration;

use tonic::transport::Channel;
use tonic::{Code, Status};
use yadgar_dial::Deadline;
use yadgar_telemetry::grpc::status_name;

use super::Task;
use crate::pb::yadgar::common::v1::{Idempotency, Scope};
use crate::pb::yadgar::tag::v1::{Tag, TagIdSet};
use crate::pb::yadgar::tagapi::v1 as api;
use crate::pb::yadgar::tagapi::v1::tag_service_client::TagServiceClient;

/// The prefix task puts before the caller's key on a `ResolveTags`
/// (ADR-1643): the two modules' keys stay apart in one tag-db claim table.
pub const TAG_KEY_PREFIX: &str = "task:";

/// The warning a read carries when its tag names could not be fetched.
pub const TAG_NAMES_UNAVAILABLE: &str = "TAG_NAMES_UNAVAILABLE";

/// The most ids one `BatchGetTags` takes: `tag.proto` says "1-500 ids".
pub const TAG_MAX_IDS: usize = 500; // ADR-0569-EXCEPTION(CB): contract bound, not a knob — tag.proto states it.

/// The most names one `FindTasksRequest.require_tags` carries: taskapi.proto
/// says "More than 32 names is refused with INVALID_ARGUMENT".
pub const MAX_FILTER_NAMES: usize = 32; // ADR-0569-EXCEPTION(CB): contract bound, not a knob — taskapi.proto states it.

/// The `tag` hop: a client and the ceiling on each call.
#[derive(Clone)]
pub(super) struct TagHop {
    client: TagServiceClient<Channel>,
    ceiling: Duration,
}

impl TagHop {
    pub(super) fn new(channel: Channel, ceiling: Duration) -> Self {
        Self {
            client: TagServiceClient::new(channel),
            ceiling,
        }
    }
}

/// What a read returns beside its tasks.
#[derive(Debug, Default)]
pub(super) struct Named {
    pub tag_rows: Vec<Tag>,
    pub warnings: Vec<String>,
}

/// `ids` without repeats, in first-occurrence order.
pub(super) fn distinct<'a>(ids: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    let mut seen: HashSet<&'a str> = HashSet::new();
    ids.into_iter()
        .filter(|id| seen.insert(id.as_str()))
        .cloned()
        .collect()
}

/// `TAG_NAMES_UNAVAILABLE: <code>`, the code as gRPC names it.
fn unavailable_warning(code: &Status) -> String {
    format!("{TAG_NAMES_UNAVAILABLE}: {}", status_name(code))
}

/// No `tag.host`: the refusal of a call that needs tag.
fn no_tag_hop(what: &str) -> Status {
    Status::unavailable(format!(
        "{what} needs the tag service, and this deployment sets no `tag.host` (ADR-1851 step 1)"
    ))
}

/// tag's status, code and message, without its metadata or details.
fn forwarded(status: Status, rpc: &'static str) -> Status {
    tracing::warn!(
        rpc,
        code = ?status.code(),
        upstream_message = status.message(),
        "tag returned an error"
    );
    Status::new(status.code(), status.message())
}

/// A status tag answered and meant: it said no to this request. Anything else
/// is tag failing to answer.
fn is_refusal(code: Code) -> bool {
    matches!(
        code,
        Code::InvalidArgument
            | Code::ResourceExhausted
            | Code::FailedPrecondition
            | Code::NotFound
            | Code::PermissionDenied
            | Code::OutOfRange
            | Code::AlreadyExists
    )
}

impl Task {
    /// Resolve a create's tag names to the ids task-db stores. No names, no
    /// call.
    pub(super) async fn resolve(
        &self,
        deadline: Deadline,
        scope: Option<Scope>,
        idempotency: Option<&Idempotency>,
        names: Vec<String>,
    ) -> Result<Vec<String>, Status> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let key = idempotency.map(|i| i.key.as_str()).unwrap_or_default();
        if key.is_empty() {
            return Err(Status::invalid_argument(
                "a create with tags needs an idempotency key: tags are resolved by a writing \
                 ResolveTags call, which needs one (ADR-1643)",
            ));
        }
        let hop = self
            .tag
            .as_ref()
            .ok_or_else(|| no_tag_hop("a create with tags"))?;
        let request = api::ResolveTagsRequest {
            idempotency: Some(Idempotency {
                key: format!("{TAG_KEY_PREFIX}{key}"),
            }),
            scope,
            tags: names,
            reject_unknown: false,
        };
        let answer = deadline
            .call(hop.ceiling, tonic::Request::new(request), |r| {
                let mut client = hop.client.clone();
                async move { client.resolve_tags(r).await }
            })
            .await
            .map_err(|e| forwarded(e, "ResolveTags"))?
            .into_inner();
        // No rows for a non-empty list, or a row with no id, would store the
        // task without its tags: the silent drop ADR-1644 forbids.
        if answer.tags.is_empty() || answer.tags.iter().any(|t| t.id.is_empty()) {
            tracing::error!(
                rows = answer.tags.len(),
                "tag answered ResolveTags without ids"
            );
            return Err(Status::internal(
                "the tag service answered a tagged create without tag ids; nothing was stored",
            ));
        }
        Ok(distinct(answer.tags.iter().map(|t| &t.id)))
    }

    /// Name a read's stored ids, failing open (ADR-1799). No ids, no call.
    pub(super) async fn name(
        &self,
        deadline: Deadline,
        scope: Option<Scope>,
        ids: Vec<String>,
    ) -> Named {
        if ids.is_empty() {
            return Named::default();
        }
        let Some(hop) = self.tag.as_ref() else {
            return Named {
                tag_rows: Vec::new(),
                warnings: vec![unavailable_warning(&Status::unavailable(""))],
            };
        };
        let mut tag_rows = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(TAG_MAX_IDS) {
            let request = api::BatchGetTagsRequest {
                scope: scope.clone(),
                ids: chunk.to_vec(),
            };
            match deadline
                .call(hop.ceiling, tonic::Request::new(request), |r| {
                    let mut client = hop.client.clone();
                    async move { client.batch_get_tags(r).await }
                })
                .await
            {
                Ok(answer) => tag_rows.extend(answer.into_inner().tags),
                Err(status) => {
                    let status = forwarded(status, "BatchGetTags");
                    return Named {
                        tag_rows: Vec::new(),
                        warnings: vec![unavailable_warning(&status)],
                    };
                }
            }
        }
        Named {
            tag_rows,
            warnings: Vec::new(),
        }
    }

    /// Expand a filter's names to the id sets task-db filters by. No names,
    /// no call and no filter.
    pub(super) async fn expand(
        &self,
        deadline: Deadline,
        scope: Option<Scope>,
        names: Vec<String>,
    ) -> Result<Vec<TagIdSet>, Status> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        if names.len() > MAX_FILTER_NAMES {
            return Err(Status::invalid_argument(format!(
                "require_tags holds {} names; at most {MAX_FILTER_NAMES} are allowed",
                names.len()
            )));
        }
        let hop = self
            .tag
            .as_ref()
            .ok_or_else(|| no_tag_hop("require_tags"))?;
        let request = api::ExpandTagsRequest { scope, tags: names };
        let answer = deadline
            .call(hop.ceiling, tonic::Request::new(request), |r| {
                let mut client = hop.client.clone();
                async move { client.expand_tags(r).await }
            })
            .await
            .map_err(|e| {
                let status = forwarded(e, "ExpandTags");
                if is_refusal(status.code()) {
                    status
                } else {
                    Status::unavailable("the tag service could not expand require_tags — retry")
                }
            })?
            .into_inner();
        // No expansions would send no filter: an unfiltered page that looks
        // like an answer.
        if answer.expansions.is_empty() {
            tracing::error!("tag answered ExpandTags with no expansions");
            return Err(Status::internal(
                "the tag service answered require_tags with no expansions",
            ));
        }
        Ok(answer
            .expansions
            .into_iter()
            .map(|e| e.ids.unwrap_or_default())
            .collect())
    }
}
