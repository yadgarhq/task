//! The tag flow on CreateTask and ReadTask (yaadgaar #1097 stage 3, ADR-1796,
//! ADR-1799): a create RESOLVES its names and stores ids, and a read NAMES its
//! ids and fails open.
//!
//! Each case asserts what reached task-db and tag as well as what the caller
//! got: a handler that answers correctly while sending names to the store, or
//! that calls tag when it had nothing to ask, fails here.

mod tag_rig;

use tag_rig::{key, row, scope, stored, tag_id, wire, MockDb, MockTag};
use tonic::{Code, Request};
use yadgar_task::pb::yadgar::common::v1 as common;
use yadgar_task::pb::yadgar::tag::v1 as tag;
use yadgar_task::pb::yadgar::tagapi::v1 as tagapi;
use yadgar_task::pb::yadgar::task::v1 as db;
use yadgar_task::pb::yadgar::taskapi::v1 as api;
use yadgar_task::pb::yadgar::taskapi::v1::task_service_server::TaskService;

fn created() -> db::CreateTaskResponse {
    db::CreateTaskResponse {
        meta: Some(common::Meta {
            id: "yadgar:task:0192f3c1-assigned-by-the-store".into(),
            version: 1,
            ..Default::default()
        }),
        number: 12,
    }
}

fn resolved(submitted: &str, id: &str) -> tag::ResolvedTag {
    tag::ResolvedTag {
        submitted: submitted.into(),
        canonical: submitted.to_lowercase(),
        status: tag::TagStatus::Proposed as i32,
        substituted: false,
        id: id.into(),
    }
}

fn create(tags: &[&str], k: &str) -> api::CreateTaskRequest {
    api::CreateTaskRequest {
        idempotency: if k.is_empty() { None } else { key(k) },
        scope: scope(),
        title: "a title".into(),
        body: "a body".into(),
        tags: tags.iter().map(|t| t.to_string()).collect(),
        links: vec![],
    }
}

/// The names go to ResolveTags as a writing call keyed `task:<key>`; the store
/// gets the answered ids, distinct, in order, and no name.
#[tokio::test]
async fn a_create_with_names_stores_the_ids_tag_answered_and_no_name() {
    let db = MockDb {
        create: Some(Ok(created())),
        ..Default::default()
    };
    let db_seen = db.seen.clone();
    // `Infra` and `infra` are one tag: tag answers both rows with one id.
    let tag = MockTag {
        resolve: Some(Ok(tagapi::ResolveTagsResponse {
            tags: vec![
                resolved("Infra", &tag_id(2)),
                resolved("infra", &tag_id(2)),
                resolved("ops", &tag_id(9)),
            ],
        })),
        ..Default::default()
    };
    let tag_seen = tag.seen.clone();
    let svc = wire(db, Some(tag)).await;

    let answer = svc
        .create_task(Request::new(create(&["Infra", "infra", "ops"], "k1")))
        .await
        .expect("tag and the store both answered")
        .into_inner();
    assert_eq!(answer.number, 12);

    let resolve = tag_seen.lock().unwrap().resolve.clone();
    assert_eq!(resolve.len(), 1, "one ResolveTags per create");
    assert_eq!(resolve[0].tags, vec!["Infra", "infra", "ops"]);
    assert!(!resolve[0].reject_unknown, "a create is a writing call");
    assert_eq!(resolve[0].idempotency, key("task:k1"));
    assert_eq!(resolve[0].scope, scope());

    let sent = db_seen.lock().unwrap().create[0].clone();
    let task = sent.task.expect("a create carries a task");
    assert_eq!(task.tag_ids, vec![tag_id(2), tag_id(9)]);
    assert!(
        task.tags.is_empty(),
        "a name reached the store: {:?}",
        task.tags
    );
    assert_eq!(
        sent.idempotency,
        key("k1"),
        "the store gets the caller's own key"
    );
}

/// A writing ResolveTags needs a key (ADR-1643), so names with no key are
/// refused before any call, whether or not tag is configured.
#[tokio::test]
async fn a_create_with_names_and_no_key_is_refused_before_any_call() {
    for configured in [true, false] {
        let db = MockDb::default();
        let db_seen = db.seen.clone();
        let tag = MockTag::default();
        let tag_seen = tag.seen.clone();
        let svc = wire(db, configured.then_some(tag)).await;

        let status = svc
            .create_task(Request::new(create(&["infra"], "")))
            .await
            .expect_err("names with no key");
        assert_eq!(status.code(), Code::InvalidArgument, "{status:?}");
        assert!(status.message().contains("idempotency key"), "{status:?}");
        assert!(tag_seen.lock().unwrap().resolve.is_empty());
        assert!(db_seen.lock().unwrap().create.is_empty());
    }
}

/// No `tag.host` (ADR-1851 step 1): a create that needs tag is UNAVAILABLE and
/// writes nothing.
#[tokio::test]
async fn a_create_with_names_and_no_tag_host_is_unavailable() {
    let db = MockDb::default();
    let db_seen = db.seen.clone();
    let svc = wire(db, None).await;

    let status = svc
        .create_task(Request::new(create(&["infra"], "k1")))
        .await
        .expect_err("no tag hop");
    assert_eq!(status.code(), Code::Unavailable, "{status:?}");
    assert!(status.message().contains("tag.host"), "{status:?}");
    assert!(db_seen.lock().unwrap().create.is_empty());
}

/// When ResolveTags fails, the create answers its status, message included
/// (the message names the bad tag), and the store is not called (ADR-1644).
#[tokio::test]
async fn a_refused_resolve_passes_through_and_writes_nothing() {
    let db = MockDb::default();
    let db_seen = db.seen.clone();
    let tag = MockTag {
        resolve: Some(Err((Code::InvalidArgument, "tag \"no way!\" is not valid"))),
        ..Default::default()
    };
    let svc = wire(db, Some(tag)).await;

    let status = svc
        .create_task(Request::new(create(&["no way!"], "k1")))
        .await
        .expect_err("tag refused");
    assert_eq!(status.code(), Code::InvalidArgument, "{status:?}");
    assert_eq!(status.message(), "tag \"no way!\" is not valid");
    assert!(db_seen.lock().unwrap().create.is_empty());
}

/// An answer with no rows for a tagged write would store the task without its
/// tags, the silent drop ADR-1644 forbids: INTERNAL, nothing stored.
#[tokio::test]
async fn an_empty_resolve_answer_is_internal_and_writes_nothing() {
    let db = MockDb::default();
    let db_seen = db.seen.clone();
    let tag = MockTag {
        resolve: Some(Ok(tagapi::ResolveTagsResponse { tags: vec![] })),
        ..Default::default()
    };
    let svc = wire(db, Some(tag)).await;

    let status = svc
        .create_task(Request::new(create(&["infra"], "k1")))
        .await
        .expect_err("tag answered nothing");
    assert_eq!(status.code(), Code::Internal, "{status:?}");
    assert!(db_seen.lock().unwrap().create.is_empty());
}

/// No names, no tag call, with or without a tag host.
#[tokio::test]
async fn a_create_with_no_names_makes_no_tag_call() {
    for configured in [true, false] {
        let db = MockDb {
            create: Some(Ok(created())),
            ..Default::default()
        };
        let db_seen = db.seen.clone();
        let tag = MockTag::default();
        let tag_seen = tag.seen.clone();
        let svc = wire(db, configured.then_some(tag)).await;

        svc.create_task(Request::new(create(&[], "")))
            .await
            .expect("a create with no tags needs no tag");
        assert!(tag_seen.lock().unwrap().resolve.is_empty());
        let task = db_seen.lock().unwrap().create[0].task.clone().unwrap();
        assert!(task.tag_ids.is_empty() && task.tags.is_empty());
    }
}

fn read() -> api::ReadTaskRequest {
    api::ReadTaskRequest {
        scope: scope(),
        key: Some(api::read_task_request::Key::Number(4711)),
    }
}

/// One BatchGetTags over the distinct ids; its rows come back beside the task.
#[tokio::test]
async fn a_read_names_its_ids_with_one_batch_get() {
    let db = MockDb {
        get: Some(Ok(db::GetTaskResponse {
            task: Some(stored(vec![tag_id(2), tag_id(9)])),
        })),
        ..Default::default()
    };
    let rows = vec![
        row(&tag_id(2), "infra", tag::TagStatus::Canonical),
        row(&tag_id(9), "ops", tag::TagStatus::Proposed),
    ];
    let tag = MockTag {
        batch_get: Some(Ok(tagapi::BatchGetTagsResponse {
            tags: rows.clone(),
            unknown_ids: vec![],
        })),
        ..Default::default()
    };
    let tag_seen = tag.seen.clone();
    let svc = wire(db, Some(tag)).await;

    let answer = svc
        .read_task(Request::new(read()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(answer.tag_rows, rows);
    assert!(answer.warnings.is_empty(), "{:?}", answer.warnings);
    let calls = tag_seen.lock().unwrap().batch_get.clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].ids, vec![tag_id(2), tag_id(9)]);
    assert_eq!(calls[0].scope, scope());
}

/// A failed BatchGetTags still answers the task, with the ids, no rows and the
/// warning naming the code (MO18, ADR-1799).
#[tokio::test]
async fn a_read_fails_open_when_tag_fails() {
    let db = MockDb {
        get: Some(Ok(db::GetTaskResponse {
            task: Some(stored(vec![tag_id(2)])),
        })),
        ..Default::default()
    };
    let tag = MockTag {
        batch_get: Some(Err((Code::Internal, "tag-db said no"))),
        ..Default::default()
    };
    let svc = wire(db, Some(tag)).await;

    let answer = svc
        .read_task(Request::new(read()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(answer.task.unwrap().tag_ids, vec![tag_id(2)]);
    assert!(answer.tag_rows.is_empty());
    assert_eq!(answer.warnings, vec!["TAG_NAMES_UNAVAILABLE: INTERNAL"]);
}

/// No `tag.host`: a read with ids fails open as if tag were unreachable, since
/// the proto documents no read refusal for it (ADR-1621).
#[tokio::test]
async fn a_read_with_ids_and_no_tag_host_fails_open() {
    let db = MockDb {
        get: Some(Ok(db::GetTaskResponse {
            task: Some(stored(vec![tag_id(2)])),
        })),
        ..Default::default()
    };
    let svc = wire(db, None).await;

    let answer = svc
        .read_task(Request::new(read()))
        .await
        .unwrap()
        .into_inner();
    assert!(answer.tag_rows.is_empty());
    assert_eq!(answer.warnings, vec!["TAG_NAMES_UNAVAILABLE: UNAVAILABLE"]);
}

/// No ids, no tag call, and no warning.
#[tokio::test]
async fn a_read_with_no_ids_makes_no_tag_call() {
    let db = MockDb {
        get: Some(Ok(db::GetTaskResponse {
            task: Some(stored(vec![])),
        })),
        ..Default::default()
    };
    let tag = MockTag::default();
    let tag_seen = tag.seen.clone();
    let svc = wire(db, Some(tag)).await;

    let answer = svc
        .read_task(Request::new(read()))
        .await
        .unwrap()
        .into_inner();
    assert!(answer.warnings.is_empty());
    assert!(tag_seen.lock().unwrap().batch_get.is_empty());
}
