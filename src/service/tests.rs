//! `passthrough`'s reason half, called directly under a local recorder: the
//! counter is emitted on the calling thread, and a wire test's handler runs on
//! a tonic task where a local recorder does not apply (yaadgaar 154).

use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use tonic::{Code, Status};
use tonic_types::StatusExt as _;
use yadgar_telemetry::grpc::store_refusal::refuse;
use yadgar_telemetry::pb::yadgar::common::v1::StoreRefusalReason;

use super::{passthrough, STORE_REFUSAL_TOTAL};

const DB_DETAIL: &str = "column version of table task_0007 rejected 'teal heron 5150'";

/// What `passthrough` answers for `status`, and every `reason` label the
/// counter was incremented under, with its count.
fn passed(status: Status) -> (Status, Vec<(String, u64)>) {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let answered = metrics::with_local_recorder(&recorder, || passthrough(status, "edit"));
    // ONE SNAPSHOT: `snapshot` drains the registry.
    let counted = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .filter(|(key, ..)| key.key().name() == STORE_REFUSAL_TOTAL)
        .map(|(key, _, _, value)| {
            let label = key
                .key()
                .labels()
                .find(|l| l.key() == "reason")
                .map(|l| l.value().to_string())
                .unwrap_or_default();
            let DebugValue::Counter(n) = value else {
                panic!("{STORE_REFUSAL_TOTAL} is not a counter: {value:?}");
            };
            (label, n)
        })
        .collect();
    (answered, counted)
}

/// The mapping takes the reason: each reason on a store refusal increments the
/// counter under its OWN label, and the caller's body stays the constant the
/// code selects (ruling (a)).
///
/// Catches: a counter labelled with a constant, or with the code; a mapping
/// that reads no reason at all.
#[test]
fn passthrough_maps_by_reason() {
    let constant = passthrough(Status::failed_precondition(DB_DETAIL), "edit");
    for reason in [
        StoreRefusalReason::VersionMoved,
        StoreRefusalReason::NotFoundInScope,
        StoreRefusalReason::NotModifiable,
    ] {
        let (answered, counted) = passed(refuse(Code::FailedPrecondition, reason, DB_DETAIL));
        assert_eq!(
            counted,
            vec![(reason.as_str_name().to_string(), 1)],
            "{reason:?}"
        );
        assert_eq!(answered.code(), Code::FailedPrecondition, "{reason:?}");
        assert_eq!(answered.message(), constant.message(), "{reason:?}");
        assert!(answered.details().is_empty(), "{reason:?}");
    }
}

/// A refusal with no detail, another domain's detail, or a name this build
/// does not know counts as UNSPECIFIED: the label set stays closed (D67), and
/// the answer is today's.
#[test]
fn a_missing_or_foreign_detail_counts_as_unspecified() {
    let foreign = Status::with_error_details(
        Code::FailedPrecondition,
        DB_DETAIL,
        tonic_types::ErrorDetails::with_error_info(
            "STORE_REFUSAL_REASON_NOT_MODIFIABLE",
            "example.com",
            std::collections::HashMap::new(),
        ),
    );
    for status in [Status::failed_precondition(DB_DETAIL), foreign] {
        let (answered, counted) = passed(status);
        assert_eq!(
            counted,
            vec![("STORE_REFUSAL_REASON_UNSPECIFIED".to_string(), 1)]
        );
        assert_eq!(answered.code(), Code::FailedPrecondition);
        assert!(answered.details().is_empty());
    }
}

/// The counter counts REFUSALS: the store answered and said no. A store that
/// could not answer — unreachable, out of time, broken — is not a refusal and
/// is not counted here.
///
/// Catches: a counter incremented on every store error.
#[test]
fn a_store_that_did_not_answer_is_not_a_refusal() {
    for code in [Code::Unavailable, Code::DeadlineExceeded, Code::Internal] {
        let (_, counted) = passed(Status::new(code, DB_DETAIL));
        assert!(counted.is_empty(), "{code:?}: {counted:?}");
    }
    for code in [Code::NotFound, Code::InvalidArgument, Code::Aborted] {
        let (_, counted) = passed(Status::new(code, DB_DETAIL));
        assert_eq!(counted.len(), 1, "{code:?} is a refusal: {counted:?}");
    }
}
