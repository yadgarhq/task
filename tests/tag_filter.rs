//! The tag flow on FindTasks (yaadgaar #1097 stage 3, ADR-1799 OR9): names in
//! `require_tags` expand through ONE ExpandTags into the id sets task-db
//! filters by, and the page's ids are named with BatchGetTags in chunks of
//! 500, failing open.

mod tag_rig;

use tag_rig::{row, scope, stored, tag_id, wire, MockDb, MockTag};
use tonic::{Code, Request};
use yadgar_task::pb::yadgar::tag::v1 as tag;
use yadgar_task::pb::yadgar::tagapi::v1 as tagapi;
use yadgar_task::pb::yadgar::task::v1 as db;
use yadgar_task::pb::yadgar::taskapi::v1 as api;
use yadgar_task::pb::yadgar::taskapi::v1::task_service_server::TaskService;

fn find(names: &[&str]) -> api::FindTasksRequest {
    api::FindTasksRequest {
        scope: scope(),
        require_tags: names.iter().map(|n| n.to_string()).collect(),
        page_size: 7,
        ..Default::default()
    }
}

fn expansion(name: &str, ids: Vec<String>) -> tag::TagExpansion {
    tag::TagExpansion {
        name: name.into(),
        canonical_id: ids.first().cloned().unwrap_or_default(),
        ids: Some(tag::TagIdSet { ids }),
    }
}

fn a_page(tasks: Vec<db::Task>) -> MockDb {
    MockDb {
        list: Some(Ok(db::ListTasksResponse {
            tasks,
            next_page_token: String::new(),
        })),
        ..Default::default()
    }
}

/// One ExpandTags with the names as sent; one TagIdSet per expansion, in
/// order, to task-db. An unknown name's empty set goes too: task-db matches
/// nothing for it, so the page is empty.
#[tokio::test]
async fn a_find_by_names_sends_one_id_set_per_name() {
    let db = a_page(vec![]);
    let db_seen = db.seen.clone();
    let tag = MockTag {
        expand: Some(Ok(tagapi::ExpandTagsResponse {
            expansions: vec![
                expansion("infra", vec![tag_id(2), tag_id(3)]),
                tag::TagExpansion {
                    name: "never-seen".into(),
                    canonical_id: String::new(),
                    ids: None,
                },
            ],
        })),
        ..Default::default()
    };
    let tag_seen = tag.seen.clone();
    let svc = wire(db, Some(tag)).await;

    svc.find_tasks(Request::new(find(&["Infra", "never-seen"])))
        .await
        .expect("a filtered page");

    let expand = tag_seen.lock().unwrap().expand.clone();
    assert_eq!(expand.len(), 1, "one ExpandTags per find");
    assert_eq!(expand[0].tags, vec!["Infra", "never-seen"]);
    assert_eq!(expand[0].scope, scope());

    let sent = db_seen.lock().unwrap().list[0].clone();
    assert_eq!(
        sent.require_tags,
        vec![
            tag::TagIdSet {
                ids: vec![tag_id(2), tag_id(3)]
            },
            tag::TagIdSet { ids: vec![] },
        ]
    );
    assert_eq!(sent.page_size, 7);
}

/// More than 32 names is refused before any call.
#[tokio::test]
async fn a_find_with_more_than_32_names_is_refused_before_any_call() {
    let db = MockDb::default();
    let db_seen = db.seen.clone();
    let tag = MockTag::default();
    let tag_seen = tag.seen.clone();
    let svc = wire(db, Some(tag)).await;

    let names: Vec<String> = (0..33).map(|n| format!("t{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let status = svc
        .find_tasks(Request::new(find(&names)))
        .await
        .expect_err("33 names");
    assert_eq!(status.code(), Code::InvalidArgument, "{status:?}");
    assert!(tag_seen.lock().unwrap().expand.is_empty());
    assert!(db_seen.lock().unwrap().list.is_empty());
}

/// No `tag.host`: a tag filter cannot be expanded, and an unfiltered page would
/// look like an answer, so UNAVAILABLE and no store call.
#[tokio::test]
async fn a_find_by_names_with_no_tag_host_is_unavailable() {
    let db = MockDb::default();
    let db_seen = db.seen.clone();
    let svc = wire(db, None).await;

    let status = svc
        .find_tasks(Request::new(find(&["infra"])))
        .await
        .expect_err("no tag hop");
    assert_eq!(status.code(), Code::Unavailable, "{status:?}");
    assert!(status.message().contains("tag.host"), "{status:?}");
    assert!(db_seen.lock().unwrap().list.is_empty());
}

/// An ExpandTags refusal passes through with its status and message; any
/// other failure is UNAVAILABLE. Neither reaches the store.
#[tokio::test]
async fn an_expand_refusal_passes_through_and_a_failure_is_unavailable() {
    let cases = [
        (
            Code::InvalidArgument,
            "tag \"A B\" is not valid",
            Code::InvalidArgument,
        ),
        (
            Code::ResourceExhausted,
            "tag \"big\" expands to 300 ids",
            Code::ResourceExhausted,
        ),
        (Code::Internal, "tag-db broke", Code::Unavailable),
        (Code::DeadlineExceeded, "too slow", Code::Unavailable),
    ];
    for (code, message, expected) in cases {
        let db = MockDb::default();
        let db_seen = db.seen.clone();
        let tag = MockTag {
            expand: Some(Err((code, message))),
            ..Default::default()
        };
        let svc = wire(db, Some(tag)).await;

        let status = svc
            .find_tasks(Request::new(find(&["infra"])))
            .await
            .expect_err("ExpandTags failed");
        assert_eq!(status.code(), expected, "{code:?}: {status:?}");
        if expected == code {
            assert_eq!(status.message(), message);
        }
        assert!(db_seen.lock().unwrap().list.is_empty(), "{code:?}");
    }
}

/// No expansions for a non-empty name list would send no filter, an
/// unfiltered page that looks like an answer: INTERNAL, no store call.
#[tokio::test]
async fn an_expand_answer_with_no_expansions_is_internal() {
    let db = MockDb::default();
    let db_seen = db.seen.clone();
    let tag = MockTag {
        expand: Some(Ok(tagapi::ExpandTagsResponse { expansions: vec![] })),
        ..Default::default()
    };
    let svc = wire(db, Some(tag)).await;

    let status = svc
        .find_tasks(Request::new(find(&["infra"])))
        .await
        .expect_err("tag answered nothing");
    assert_eq!(status.code(), Code::Internal, "{status:?}");
    assert!(db_seen.lock().unwrap().list.is_empty());
}

/// The page's distinct ids go to BatchGetTags 500 at a time, in order; the
/// rows of every chunk come back joined.
#[tokio::test]
async fn a_page_is_named_in_chunks_of_500_distinct_ids() {
    // 17 tasks of 32 ids, overlapping by one id each: 17 * 31 + 1 = 528.
    let tasks: Vec<db::Task> = (0..17u32)
        .map(|t| stored((t * 31..t * 31 + 32).map(tag_id).collect()))
        .collect();
    let distinct: Vec<String> = (0..528u32).map(tag_id).collect();
    let tag = MockTag {
        batch_get: Some(Ok(tagapi::BatchGetTagsResponse {
            tags: vec![row(&tag_id(0), "infra", tag::TagStatus::Canonical)],
            unknown_ids: vec![],
        })),
        ..Default::default()
    };
    let tag_seen = tag.seen.clone();
    let svc = wire(a_page(tasks), Some(tag)).await;

    let answer = svc
        .find_tasks(Request::new(find(&[])))
        .await
        .unwrap()
        .into_inner();

    let calls = tag_seen.lock().unwrap().batch_get.clone();
    assert!(
        tag_seen.lock().unwrap().expand.is_empty(),
        "no names, no ExpandTags"
    );
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].ids, distinct[..500].to_vec());
    assert_eq!(calls[1].ids, distinct[500..].to_vec());
    assert_eq!(answer.tag_rows.len(), 2, "one row per chunk's answer");
    assert!(answer.warnings.is_empty());
}

/// A failing BatchGetTags leaves the page whole, with no rows and the warning.
#[tokio::test]
async fn a_page_fails_open_when_tag_fails() {
    let tag = MockTag {
        batch_get: Some(Err((Code::Unavailable, "tag is down"))),
        ..Default::default()
    };
    let svc = wire(a_page(vec![stored(vec![tag_id(1)])]), Some(tag)).await;

    let answer = svc
        .find_tasks(Request::new(find(&[])))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(answer.tasks.len(), 1);
    assert!(answer.tag_rows.is_empty());
    assert_eq!(answer.warnings, vec!["TAG_NAMES_UNAVAILABLE: UNAVAILABLE"]);
}
