//! The rig the tag-flow tests share (yaadgaar #1097 stage 3): a scripted
//! `TaskDbService` and a scripted `TagService`, both served over loopback, and
//! a `Task` wired to them.
//!
//! **BOTH ARE REAL SERVERS**, for the reason `tests/service.rs` gives: what is
//! under test crosses the wire, and a status or a field that the codec drops is
//! exactly what a hand-over-by-value fake cannot see.
//!
//! The scripted `TagService` exists because the D51 contract stub
//! (`yadgar_tag_contract::Stub`) answers `ExpandTags` UNIMPLEMENTED, and
//! because a status chosen per RPC is what the failure tests need. The D51
//! contract test itself uses the real stub (`tests/tag_contract.rs`).

#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tonic::{Code, Request, Response, Status};
use yadgar_task::pb::yadgar::common::v1 as common;
use yadgar_task::pb::yadgar::tag::v1 as tag;
use yadgar_task::pb::yadgar::tagapi::v1 as tagapi;
use yadgar_task::pb::yadgar::tagapi::v1::tag_service_server::{TagService, TagServiceServer};
use yadgar_task::pb::yadgar::task::v1 as db;
use yadgar_task::pb::yadgar::task::v1::task_db_service_server::{
    TaskDbService, TaskDbServiceServer,
};
use yadgar_task::service::Task;

/// A canned outcome; the error side crosses the wire as `(code, message)`.
pub type Canned<T> = Result<T, (Code, &'static str)>;

fn answer<T: Clone>(canned: &Option<Canned<T>>, rpc: &str) -> Result<Response<T>, Status> {
    match canned {
        Some(Ok(value)) => Ok(Response::new(value.clone())),
        Some(Err((code, message))) => Err(Status::new(*code, *message)),
        None => Err(Status::unimplemented(format!("nothing scripted for {rpc}"))),
    }
}

/// Every request that reached the store.
#[derive(Default)]
pub struct DbSeen {
    pub create: Vec<db::CreateTaskRequest>,
    pub get: Vec<db::GetTaskRequest>,
    pub list: Vec<db::ListTasksRequest>,
}

/// The scripted store. Only the three RPCs the tag flow touches are scripted.
#[derive(Default)]
pub struct MockDb {
    pub create: Option<Canned<db::CreateTaskResponse>>,
    pub get: Option<Canned<db::GetTaskResponse>>,
    pub list: Option<Canned<db::ListTasksResponse>>,
    pub seen: Arc<Mutex<DbSeen>>,
}

#[tonic::async_trait]
impl TaskDbService for MockDb {
    async fn create_task(
        &self,
        request: Request<db::CreateTaskRequest>,
    ) -> Result<Response<db::CreateTaskResponse>, Status> {
        self.seen.lock().unwrap().create.push(request.into_inner());
        answer(&self.create, "CreateTask")
    }
    async fn update_task(
        &self,
        _: Request<db::UpdateTaskRequest>,
    ) -> Result<Response<db::UpdateTaskResponse>, Status> {
        Err(Status::unimplemented("UpdateTask is outside the tag rig"))
    }
    async fn get_task(
        &self,
        request: Request<db::GetTaskRequest>,
    ) -> Result<Response<db::GetTaskResponse>, Status> {
        self.seen.lock().unwrap().get.push(request.into_inner());
        answer(&self.get, "GetTask")
    }
    async fn list_tasks(
        &self,
        request: Request<db::ListTasksRequest>,
    ) -> Result<Response<db::ListTasksResponse>, Status> {
        self.seen.lock().unwrap().list.push(request.into_inner());
        answer(&self.list, "ListTasks")
    }
    async fn delete_task(
        &self,
        _: Request<db::DeleteTaskRequest>,
    ) -> Result<Response<db::DeleteTaskResponse>, Status> {
        Err(Status::unimplemented("DeleteTask is outside the tag rig"))
    }
    async fn lookup_write(
        &self,
        _: Request<db::LookupWriteRequest>,
    ) -> Result<Response<db::LookupWriteResponse>, Status> {
        Err(Status::unimplemented("LookupWrite is outside the tag rig"))
    }
}

/// Every request that reached tag.
#[derive(Default)]
pub struct TagSeen {
    pub resolve: Vec<tagapi::ResolveTagsRequest>,
    pub batch_get: Vec<tagapi::BatchGetTagsRequest>,
    pub expand: Vec<tagapi::ExpandTagsRequest>,
}

/// The scripted `TagService`. `batch_get` answers every call the same way.
#[derive(Default)]
pub struct MockTag {
    pub resolve: Option<Canned<tagapi::ResolveTagsResponse>>,
    pub batch_get: Option<Canned<tagapi::BatchGetTagsResponse>>,
    pub expand: Option<Canned<tagapi::ExpandTagsResponse>>,
    pub seen: Arc<Mutex<TagSeen>>,
}

#[tonic::async_trait]
impl TagService for MockTag {
    async fn resolve_tags(
        &self,
        request: Request<tagapi::ResolveTagsRequest>,
    ) -> Result<Response<tagapi::ResolveTagsResponse>, Status> {
        self.seen.lock().unwrap().resolve.push(request.into_inner());
        answer(&self.resolve, "ResolveTags")
    }
    async fn batch_get_tags(
        &self,
        request: Request<tagapi::BatchGetTagsRequest>,
    ) -> Result<Response<tagapi::BatchGetTagsResponse>, Status> {
        self.seen
            .lock()
            .unwrap()
            .batch_get
            .push(request.into_inner());
        answer(&self.batch_get, "BatchGetTags")
    }
    async fn expand_tags(
        &self,
        request: Request<tagapi::ExpandTagsRequest>,
    ) -> Result<Response<tagapi::ExpandTagsResponse>, Status> {
        self.seen.lock().unwrap().expand.push(request.into_inner());
        answer(&self.expand, "ExpandTags")
    }
    async fn list_tags(
        &self,
        _: Request<tagapi::ListTagsRequest>,
    ) -> Result<Response<tagapi::ListTagsResponse>, Status> {
        Err(Status::unimplemented("task never lists tags"))
    }
    async fn promote_tag(
        &self,
        _: Request<tagapi::PromoteTagRequest>,
    ) -> Result<Response<tagapi::PromoteTagResponse>, Status> {
        Err(Status::unimplemented("task never curates"))
    }
    async fn alias_tag(
        &self,
        _: Request<tagapi::AliasTagRequest>,
    ) -> Result<Response<tagapi::AliasTagResponse>, Status> {
        Err(Status::unimplemented("task never curates"))
    }
    async fn retire_tag(
        &self,
        _: Request<tagapi::RetireTagRequest>,
    ) -> Result<Response<tagapi::RetireTagResponse>, Status> {
        Err(Status::unimplemented("task never curates"))
    }
}

/// A loopback channel to a freshly served router.
async fn serve(router: tonic::transport::server::Router) -> tonic::transport::Channel {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port");
    let addr = listener.local_addr().expect("the bound address");
    tokio::spawn(async move {
        let _ = router
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await;
    });
    channel_to(&format!("http://{addr}")).await
}

/// A channel to `endpoint`, e.g. the D51 stub's.
pub async fn channel_to(endpoint: &str) -> tonic::transport::Channel {
    tonic::transport::Endpoint::from_shared(endpoint.to_string())
        .expect("a valid endpoint")
        .connect()
        .await
        .expect("the loopback server accepted the connection")
}

/// The ceiling each hop is wired with: loopback never reaches it.
pub const CEILING: Duration = Duration::from_secs(14);

/// `Task` over `db`, and over `tag` when there is one (no `tag.host` when
/// `None`).
pub async fn wire(db: MockDb, tag: Option<MockTag>) -> Task {
    let tag_channel = match tag {
        None => None,
        Some(tag) => Some(
            serve(tonic::transport::Server::builder().add_service(TagServiceServer::new(tag)))
                .await,
        ),
    };
    wire_to(db, tag_channel).await
}

/// `Task` over `db` and an already-dialled tag channel, e.g. the D51 stub's.
pub async fn wire_to(db: MockDb, tag: Option<tonic::transport::Channel>) -> Task {
    let db_channel =
        serve(tonic::transport::Server::builder().add_service(TaskDbServiceServer::new(db))).await;
    let task = Task::new(db_channel, CEILING);
    match tag {
        None => task,
        Some(channel) => task.with_tag(channel, CEILING),
    }
}

/// The caller's scope, forwarded to tag unchanged.
pub fn scope() -> Option<common::Scope> {
    Some(common::Scope {
        user_id: "yadgar:user:0193-the-caller".into(),
        project_id: "yadgar:project:0193-the-project".into(),
        ..Default::default()
    })
}

pub fn key(k: &str) -> Option<common::Idempotency> {
    Some(common::Idempotency { key: k.to_string() })
}

/// A tag id tag could have minted: `yadgar:tag:` and a canonical UUID.
pub fn tag_id(n: u32) -> String {
    format!("yadgar:tag:0192a000-0000-7000-8000-{n:012}")
}

/// A stored task carrying `tag_ids`.
pub fn stored(tag_ids: Vec<String>) -> db::Task {
    db::Task {
        meta: Some(common::Meta {
            id: "yadgar:task:0192f3c1-stored".into(),
            version: 7,
            ..Default::default()
        }),
        number: 4711,
        title: "the stored title".into(),
        status: db::TaskStatus::Open as i32,
        tag_ids,
        ..Default::default()
    }
}

/// A tag row as BatchGetTags answers it.
pub fn row(id: &str, name: &str, status: tag::TagStatus) -> tag::Tag {
    tag::Tag {
        meta: Some(common::Meta {
            id: id.to_string(),
            ..Default::default()
        }),
        name: name.to_string(),
        status: status as i32,
        ..Default::default()
    }
}
