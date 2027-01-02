//! The D51 contract, against the real tag logic tier (tag S7's
//! `yadgar_tag_contract::Stub`; yaadgaar #1097 stage 3).
//!
//! **NOT `assert_unknown_tag_proposed`, AND WHY.** That helper also asserts
//! that the WRITE'S RESPONSE carries the unknown tag as PROPOSED. task's
//! `CreateTaskResponse` has no tag field in proto v23.0.0 (only `meta` and
//! `number`), so that leg cannot pass honestly, and building the list from a
//! later read would be a test that certifies the gap. So this asserts the
//! other legs directly against the stub's call log:
//!
//! - ResolveTags received the unknown tag as a WRITING call
//!   (`reject_unknown = false`) keyed `task:<the create's key>` (ADR-1643);
//! - task-db received exactly the ids the stub answered, and no name
//!   (ADR-1796);
//! - reading the task back through task's own ReadTask names that id as
//!   PROPOSED (the stub's BatchGetTags).

mod tag_rig;

use tag_rig::{channel_to, key, scope, stored, wire_to, MockDb};
use tonic::Request;
use yadgar_tag_contract::{unknown_tag, Stub};
use yadgar_task::pb::yadgar::common::v1 as common;
use yadgar_task::pb::yadgar::tag::v1 as tag;
use yadgar_task::pb::yadgar::task::v1 as db;
use yadgar_task::pb::yadgar::taskapi::v1 as api;
use yadgar_task::pb::yadgar::taskapi::v1::task_service_server::TaskService;

#[tokio::test]
async fn a_create_with_an_unknown_tag_meets_the_d51_contract() {
    let stub = Stub::start().await.expect("the D51 stub starts");
    let unknown = unknown_tag();

    // THE WRITE, through task's own CreateTask.
    let db = MockDb {
        create: Some(Ok(db::CreateTaskResponse {
            meta: Some(common::Meta {
                id: "yadgar:task:0192f3c1-assigned-by-the-store".into(),
                version: 1,
                ..Default::default()
            }),
            number: 1,
        })),
        ..Default::default()
    };
    let db_seen = db.seen.clone();
    let svc = wire_to(db, Some(channel_to(&stub.endpoint()).await)).await;
    svc.create_task(Request::new(api::CreateTaskRequest {
        idempotency: key("k1"),
        scope: scope(),
        title: "a title".into(),
        tags: vec!["decision".into(), unknown.clone()],
        ..Default::default()
    }))
    .await
    .expect("the stub resolved the names and the store took the create");

    // ResolveTags: one writing call carrying the tag, keyed `task:k1`.
    let calls = stub.resolve_calls();
    assert_eq!(calls.len(), 1, "one ResolveTags per create");
    let call = &calls[0];
    assert!(call.request.tags.contains(&unknown));
    assert!(!call.request.reject_unknown, "a create is a writing call");
    assert_eq!(call.key(), "task:k1");
    let answered = call.answer.as_ref().expect("the stub answered");
    let id_of_unknown = answered
        .tags
        .iter()
        .find(|t| t.submitted == unknown)
        .map(|t| t.id.clone())
        .expect("the stub answered the unknown tag");
    assert_eq!(
        answered
            .tags
            .iter()
            .find(|t| t.submitted == unknown)
            .map(|t| t.status),
        Some(tag::TagStatus::Proposed as i32),
        "the stub proposes an unknown tag"
    );

    // The store: exactly the answered ids, in order, and no name.
    let sent = db_seen.lock().unwrap().create[0].task.clone().unwrap();
    let answered_ids: Vec<String> = answered.tags.iter().map(|t| t.id.clone()).collect();
    assert_eq!(sent.tag_ids, answered_ids);
    assert!(
        sent.tags.is_empty(),
        "a name reached the store: {:?}",
        sent.tags
    );

    // THE READ BACK, through task's own ReadTask over the stored ids.
    let db = MockDb {
        get: Some(Ok(db::GetTaskResponse {
            task: Some(stored(sent.tag_ids.clone())),
        })),
        ..Default::default()
    };
    let svc = wire_to(db, Some(channel_to(&stub.endpoint()).await)).await;
    let read = svc
        .read_task(Request::new(api::ReadTaskRequest {
            scope: scope(),
            key: Some(api::read_task_request::Key::Number(1)),
        }))
        .await
        .expect("a read")
        .into_inner();
    assert!(read.warnings.is_empty(), "{:?}", read.warnings);
    let named = read
        .tag_rows
        .iter()
        .find(|r| r.meta.as_ref().map(|m| m.id.as_str()) == Some(id_of_unknown.as_str()))
        .expect("the read names the unknown tag's id");
    assert_eq!(named.name, unknown);
    assert_eq!(named.status, tag::TagStatus::Proposed as i32);
}
