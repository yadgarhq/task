//! The store's refusal reason, as `task` reads it and as its caller never sees
//! it (yaadgaar 154, ruling (a)).
//!
//! `task-db` attaches a `yadgar.store` ErrorInfo detail to a refusal. `task`
//! reads it for its log and its counter, and answers its own caller with the
//! same constant bodies as before and NO detail. These tests serve a scripted
//! `TaskDbService` over loopback, as `tests/service.rs` does, so the detail
//! really crosses the wire in `grpc-status-details-bin` and the response is
//! checked as a client receives it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use tonic::{Code, Request, Response, Status};
use tonic_types::{ErrorDetails, StatusExt};
use yadgar_task::pb::yadgar::common::v1 as common;
use yadgar_task::pb::yadgar::task::v1 as db;
use yadgar_task::pb::yadgar::task::v1::task_db_service_server::{
    TaskDbService, TaskDbServiceServer,
};
use yadgar_task::pb::yadgar::taskapi::v1 as api;
use yadgar_task::pb::yadgar::taskapi::v1::task_service_server::TaskService;
use yadgar_task::service::Task;
use yadgar_telemetry::grpc::store_refusal::{refuse, DOMAIN};
use yadgar_telemetry::pb::yadgar::common::v1::StoreRefusalReason;

const CALLER_ID: &str = "yadgar:task:the-id-the-caller-sent";
const DB_DETAIL: &str = "column version of table task_0007 rejected 'teal heron 5150'";

/// The body every untokened store FAILED_PRECONDITION answers with, for every
/// reason. Ruling (a): the reason adds no distinction at the end caller.
const UNTOKENED_REFUSAL: &str = "a version mismatch, no such task in this scope, or a task you \
     may read but not modify. Re-read: if the version has moved, retry with the new one. If \
     the read returns the same version, or returns nothing, retrying will fail identically.";

/// Every reason `task-db` attaches today, plus UNSPECIFIED.
const REASONS: &[StoreRefusalReason] = &[
    StoreRefusalReason::Unspecified,
    StoreRefusalReason::VersionMoved,
    StoreRefusalReason::NotFoundInScope,
    StoreRefusalReason::NotModifiable,
];

// ---------------------------------------------------------------------------
// A store that refuses with a detail.
// ---------------------------------------------------------------------------

/// How the store's refusal is built ON THE SERVER, so the detail crosses the
/// wire.
#[derive(Clone, Copy)]
enum Refusal {
    /// `task-db`'s own encoder.
    Reason(Code, StoreRefusalReason),
    /// An ErrorInfo from another domain, with a store-shaped name.
    Foreign(Code),
    /// No detail at all: a `task-db` that predates the reason.
    Bare(Code),
}

impl Refusal {
    fn status(self) -> Status {
        match self {
            Refusal::Reason(code, reason) => refuse(code, reason, DB_DETAIL),
            Refusal::Foreign(code) => Status::with_error_details(
                code,
                DB_DETAIL,
                ErrorDetails::with_error_info(
                    "STORE_REFUSAL_REASON_VERSION_MOVED",
                    "example.com",
                    HashMap::new(),
                ),
            ),
            Refusal::Bare(code) => Status::new(code, DB_DETAIL),
        }
    }
}

/// A store whose read shows the task at `read_version` and whose writes (and,
/// with `refuse_read`, reads) answer `refusal`.
struct RefusingDb {
    read_version: u64,
    refusal: Refusal,
    refuse_read: bool,
    writes: Arc<Mutex<usize>>,
}

impl RefusingDb {
    fn writes_refused(read_version: u64, refusal: Refusal) -> Self {
        Self {
            read_version,
            refusal,
            refuse_read: false,
            writes: Arc::default(),
        }
    }
}

#[tonic::async_trait]
impl TaskDbService for RefusingDb {
    async fn create_task(
        &self,
        _: Request<db::CreateTaskRequest>,
    ) -> Result<Response<db::CreateTaskResponse>, Status> {
        Err(self.refusal.status())
    }

    async fn update_task(
        &self,
        _: Request<db::UpdateTaskRequest>,
    ) -> Result<Response<db::UpdateTaskResponse>, Status> {
        *self.writes.lock().unwrap() += 1;
        Err(self.refusal.status())
    }

    async fn get_task(
        &self,
        _: Request<db::GetTaskRequest>,
    ) -> Result<Response<db::GetTaskResponse>, Status> {
        if self.refuse_read {
            return Err(self.refusal.status());
        }
        Ok(Response::new(db::GetTaskResponse {
            task: Some(db::Task {
                meta: Some(common::Meta {
                    id: CALLER_ID.into(),
                    version: self.read_version,
                    ..Default::default()
                }),
                number: 4711,
                title: "the stored title".into(),
                body: "the stored body".into(),
                status: db::TaskStatus::Open as i32,
                ..Default::default()
            }),
        }))
    }

    async fn list_tasks(
        &self,
        _: Request<db::ListTasksRequest>,
    ) -> Result<Response<db::ListTasksResponse>, Status> {
        Err(self.refusal.status())
    }

    async fn delete_task(
        &self,
        _: Request<db::DeleteTaskRequest>,
    ) -> Result<Response<db::DeleteTaskResponse>, Status> {
        *self.writes.lock().unwrap() += 1;
        Err(self.refusal.status())
    }

    async fn lookup_write(
        &self,
        _: Request<db::LookupWriteRequest>,
    ) -> Result<Response<db::LookupWriteResponse>, Status> {
        Ok(Response::new(db::LookupWriteResponse { outcome: None }))
    }
}

async fn wire(mock: RefusingDb) -> Task {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port");
    let addr = listener.local_addr().expect("the bound address");
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(TaskDbServiceServer::new(mock))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await;
    });
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .expect("a valid endpoint")
        .connect()
        .await
        .expect("the mock store accepted the connection");
    Task::new(channel, std::time::Duration::from_secs(14))
}

// ---------------------------------------------------------------------------
// The three write verbs that reach task-db's refusal, and the read.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Verb {
    Edit,
    Transition,
    Remove,
    Read,
}

const VERBS: &[Verb] = &[Verb::Edit, Verb::Transition, Verb::Remove, Verb::Read];

/// Send `verb` with `expect_version: 3`.
async fn send(svc: &Task, verb: Verb) -> Status {
    let result = match verb {
        Verb::Edit => svc
            .edit_task(Request::new(api::EditTaskRequest {
                id: CALLER_ID.into(),
                expect_version: 3,
                title: "an edited title".into(),
                body: "an edited body".into(),
                ..Default::default()
            }))
            .await
            .map(|_| ()),
        Verb::Transition => svc
            .transition_task(Request::new(api::TransitionTaskRequest {
                id: CALLER_ID.into(),
                expect_version: 3,
                to: db::TaskStatus::InProgress as i32,
                ..Default::default()
            }))
            .await
            .map(|_| ()),
        Verb::Remove => svc
            .remove_task(Request::new(api::RemoveTaskRequest {
                id: CALLER_ID.into(),
                expect_version: 3,
                ..Default::default()
            }))
            .await
            .map(|_| ()),
        Verb::Read => svc
            .read_task(Request::new(api::ReadTaskRequest {
                scope: None,
                key: Some(api::read_task_request::Key::Id(CALLER_ID.into())),
            }))
            .await
            .map(|_| ()),
    };
    result.expect_err("the store refused")
}

/// What a client of `task` must never receive: any detail, the store domain's
/// ErrorInfo in particular, or the status-details trailer.
fn assert_carries_no_store_detail(status: &Status, what: &str) {
    assert!(
        status.details().is_empty(),
        "{what}: the response carries a status detail: {status:?}"
    );
    assert!(
        status.get_details_error_info().is_none(),
        "{what}: the response carries an ErrorInfo: {status:?}"
    );
    assert!(
        status
            .metadata()
            .get_bin("grpc-status-details-bin")
            .is_none(),
        "{what}: the response carries the status-details trailer: {status:?}"
    );
    assert!(
        !status.message().contains("teal heron 5150"),
        "{what}: the store's message reached the caller: {status:?}"
    );
}

/// Ruling (a): the reason is internal. Whatever reason the store attached, on
/// every verb that reaches the store, the caller gets no detail.
///
/// Catches: a `passthrough` (or any handler path) that returns the store's
/// status, or copies its details, instead of building its own.
#[tokio::test]
async fn response_carries_no_store_detail() {
    for &verb in VERBS {
        for &reason in REASONS {
            for code in [Code::FailedPrecondition, Code::NotFound, Code::Aborted] {
                let mut mock = RefusingDb::writes_refused(3, Refusal::Reason(code, reason));
                mock.refuse_read = matches!(verb, Verb::Read);
                let status = send(&wire(mock).await, verb).await;
                assert_eq!(status.code(), code, "{verb:?} {reason:?}");
                assert_carries_no_store_detail(&status, &format!("{verb:?} {reason:?} {code:?}"));
            }
        }
    }
}

/// The body follows the CODE, as it did before the reason existed: every reason
/// on a store FAILED_PRECONDITION answers the one constant body, and so does a
/// refusal with no detail or with another domain's detail.
///
/// Catches: a mapping that splits the end-caller body by reason (ruling (a)
/// forbids it), or one that falls to another arm for an unknown detail.
#[tokio::test]
async fn every_reason_and_no_reason_keep_todays_body() {
    let mut refusals: Vec<Refusal> = REASONS
        .iter()
        .map(|&r| Refusal::Reason(Code::FailedPrecondition, r))
        .collect();
    refusals.push(Refusal::Foreign(Code::FailedPrecondition));
    refusals.push(Refusal::Bare(Code::FailedPrecondition));
    for &verb in &[Verb::Edit, Verb::Transition, Verb::Remove] {
        for &refusal in &refusals {
            let status = send(&wire(RefusingDb::writes_refused(3, refusal)).await, verb).await;
            assert_eq!(status.code(), Code::FailedPrecondition, "{verb:?}");
            assert_eq!(status.message(), UNTOKENED_REFUSAL, "{verb:?}");
            assert_carries_no_store_detail(&status, &format!("{verb:?}"));
        }
    }
}

/// ADR-1042 rule 10 / ADR-1050: the VERSION_MISMATCH token comes ONLY from
/// `task`'s own read. A store that says VERSION_MOVED after a read that showed
/// the caller's own version stays untokened: the reason alone never names the
/// version.
///
/// Catches: a mapping that adds the token on `VERSION_MOVED`.
#[tokio::test]
async fn a_version_moved_reason_after_a_matching_read_stays_untokened() {
    for &verb in &[Verb::Edit, Verb::Transition, Verb::Remove] {
        let mock = RefusingDb::writes_refused(
            3,
            Refusal::Reason(Code::FailedPrecondition, StoreRefusalReason::VersionMoved),
        );
        let writes = mock.writes.clone();
        let status = send(&wire(mock).await, verb).await;
        assert_eq!(status.message(), UNTOKENED_REFUSAL, "{verb:?}");
        assert_eq!(
            *writes.lock().unwrap(),
            1,
            "{verb:?}: the write reached the store"
        );
    }
}

/// The other direction: a moved read still earns the token whatever reason the
/// store attached, NOT_MODIFIABLE included. The token is task's own read,
/// unchanged by this feature.
#[tokio::test]
async fn a_moved_read_is_version_mismatch_whatever_the_reason() {
    for &reason in REASONS {
        let status = send(
            &wire(RefusingDb::writes_refused(
                9,
                Refusal::Reason(Code::FailedPrecondition, reason),
            ))
            .await,
            Verb::Edit,
        )
        .await;
        assert!(
            status.message().starts_with("VERSION_MISMATCH: "),
            "{reason:?}: {}",
            status.message()
        );
        assert_carries_no_store_detail(&status, &format!("{reason:?}"));
    }
}

// ---------------------------------------------------------------------------
// The operator's half: the reason is in the log.
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
    type Writer = LogBuffer;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// The global JSON subscriber, as `main.rs` installs it; once per binary.
fn logs() -> &'static LogBuffer {
    static LOGS: OnceLock<LogBuffer> = OnceLock::new();
    LOGS.get_or_init(|| {
        let buffer = LogBuffer::default();
        let _ = tracing_subscriber::fmt()
            .json()
            .with_writer(buffer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .try_init();
        buffer
    })
}

/// The reason reaches the operator as its own named field, under its full
/// contract name, on the line that says what the store refused.
///
/// Catches: a `passthrough` that reads the reason and logs nothing, or logs the
/// code alone.
#[tokio::test]
async fn the_log_line_names_the_store_reason() {
    let buffer = logs();
    let _ = send(
        &wire(RefusingDb::writes_refused(
            3,
            Refusal::Reason(Code::FailedPrecondition, StoreRefusalReason::NotModifiable),
        ))
        .await,
        Verb::Edit,
    )
    .await;
    // The buffer is shared by every test in this binary, and several of them
    // refuse an edit, so the search is for the FIELD rather than for the first
    // edit line: the reason under its own key, on a passthrough line.
    let text = String::from_utf8_lossy(&buffer.0.lock().unwrap()).into_owned();
    assert!(
        text.lines()
            .any(|l| l.contains("\"message\":\"task-db returned an error\"")
                && l.contains("\"op\":\"edit\"")
                && l.contains("\"reason\":\"STORE_REFUSAL_REASON_NOT_MODIFIABLE\"")),
        "no passthrough line names the reason under its own key:\n{text}"
    );
    assert_eq!(DOMAIN, "yadgar.store");
}
