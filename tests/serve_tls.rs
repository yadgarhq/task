//! The serving side of the transport, proved by real handshakes.
//!
//! **A test that only shows "TLS was configured" passes against the broken
//! version of this change**, so nothing here inspects configuration. Every case
//! stands up this service's own listener through [`yadgar_task::serve::builder`]
//! — the single function `main` builds its server with — and asks whether a
//! request survived the transport.
//!
//! **CLIENT CERTIFICATES ARE VERIFIED NOW (B-U5, ADR-0846).** The listener is
//! `yadgar-lifecycle`'s `ServerTls`, reached through this repository's own
//! `serve::from_lookup` wiring. The `required` cases below are the adoption's
//! proof through that wiring: a caller presenting no certificate is refused,
//! and one presenting a leaf the configured authority issued is answered.
//!
//! THE DEFECT THIS CAR EXISTS TO REMOVE is a listener that opens in cleartext
//! because TLS configuration failed. `a_tls_listener_refuses_a_cleartext_client`
//! is the case that notices: it is the only one that fails if `builder` ever
//! answers a bad identity with a plain `Server::builder()`.
//!
//! ALPN IS PROVED RATHER THAN ASSUMED, and by tonic's client rather than by an
//! assertion written here. `tonic::transport::Endpoint` errors when the
//! negotiated protocol is not `h2` and `assume_http2` is unset, which it is by
//! default — so a channel that connects and carries a request has negotiated
//! `h2`. The push of `h2` into the acceptor's ALPN list is tonic's own; there is
//! no line in this repository to mutate, and saying so is more honest than
//! dressing it as coverage.
//!
//! CERTIFICATES ARE MINTED PER RUN. A fixture key committed to the repository is
//! a secret committed to the repository, and it expires on a date nobody is
//! watching.
//!
//! NOTE ON `localhost`: on this machine it resolves to BOTH `::1` and
//! `127.0.0.1`, so a rig that binds one of them is flaky by construction — the
//! client picks an address the server is not on. [`serve_on_localhost`] binds
//! every address the name resolves to, on one port. That is a property of the
//! rig, not of the service.

use std::collections::HashSet;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, OnceLock};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::codegen::{http, Service};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

use yadgar_task::serve::{self, ServeTlsError, ServerTls};

/// The name the test certificates are issued for, and the name the rig listens
/// on.
const SERVED_NAME: &str = "localhost";

/// A certificate authority and one certificate it issued.
struct Pki {
    ca: CertifiedIssuer<'static, KeyPair>,
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

/// A client leaf and its key, both PEM.
struct ClientLeaf {
    cert_pem: String,
    key_pem: String,
}

impl Pki {
    /// A `clientAuth` leaf this authority issued: what a caller presents.
    fn client_leaf(&self) -> ClientLeaf {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["task-caller".to_string()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params
            .distinguished_name
            .push(DnType::CommonName, "task-caller");
        let cert = params.signed_by(&key, &self.ca).unwrap();
        ClientLeaf {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        }
    }
}

/// Mint a CA and a server certificate for `san`.
fn pki(san: &str) -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "yadgar-task test authority");
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![san.to_string()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.distinguished_name.push(DnType::CommonName, san);
    let cert = params.signed_by(&key, &ca).unwrap();

    Pki {
        ca_pem: ca.pem(),
        ca,
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

/// A file that deletes itself, so a certificate and a key can be handed over as
/// PATHS — which is the only shape [`ServerTls`] accepts, and the reason it
/// accepts it (D80).
struct TempPem(PathBuf);

/// One reading of the clock per PROCESS, so two runs that the OS gave the same
/// recycled pid do not name the same files. It varies per run and never within
/// one, which is what leaves [`unique_name`] with exactly one varying part.
fn run_id() -> u128 {
    static RUN: OnceLock<u128> = OnceLock::new();
    *RUN.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    })
}

/// The name of one temporary PEM, unique within this process by CONSTRUCTION.
///
/// **THE CLOCK IS NOT A UNIQUENESS SOURCE ACROSS THREADS, and this is measured
/// rather than assumed.** The name used to be `pid` plus a fresh nanosecond
/// reading. Every test in one binary shares the pid and they run on threads, so
/// two concurrent calls collide whenever both readings land on the same
/// nanosecond — and then one `TempPem`'s `Drop` deletes a path a sibling test is
/// still reading. A probe on this machine took 20 000 readings on each of 16
/// threads and found **167 126 duplicate nanosecond values out of 320 000**:
/// same-thread readings are 20ns apart and never repeat, but cross-thread ones
/// repeat constantly. A clock is a timestamp, not a nonce (ledger 531).
///
/// The counter is therefore the ONLY part that varies within a run, which is
/// what makes the property testable at all: two calls differ because the
/// counter differs, not because the clock happened to move.
fn unique_name() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    format!(
        "yadgar-task-{}-{}-{}.pem",
        std::process::id(),
        run_id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

impl TempPem {
    fn with(contents: &str) -> Self {
        let path = std::env::temp_dir().join(unique_name());
        // `create_new`, not `fs::write`. Silence is what made the old collision
        // expensive: two tests shared a path, one deleted it, and the other
        // failed somewhere else entirely. If a name is ever reused, this panics
        // and names the file instead.
        let mut file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap_or_else(|e| panic!("{} already exists or cannot be made: {e}", path.display()));
        file.write_all(contents.as_bytes()).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

/// The SEQUENTIAL property, and it is a mutation guard rather than a
/// reproduction — said plainly because the distinction was measured, and
/// because this test alone read as coverage of ledger 531 for four months. It
/// PASSES against the clock-based name it was written for: same-thread readings
/// of `SystemTime::now()` advance by tens of nanoseconds and never repeat, so a
/// sequential assertion cannot see the defect at all.
///
/// It is still worth keeping. `pid` and `run_id` are constant within this
/// process, so two names differ if and only if the counter made them differ.
///
/// MUTATION: replace `fetch_add(1, ..)` with `load(..)` and this fails on every
/// run rather than one run in some number.
#[test]
fn two_temporary_names_are_never_the_same_name() {
    assert_ne!(unique_name(), unique_name());

    let many: HashSet<String> = (0..1000).map(|_| unique_name()).collect();
    assert_eq!(many.len(), 1000, "1000 names must be 1000 distinct names");
}

/// THE CONCURRENT PROPERTY, which is the one that reproduces the defect, and
/// the reason it is here: this repository fixed the name first and never
/// carried the test that fails against the broken one. Run against the
/// clock-based name on this machine it failed on every run of three, reporting
/// **2856, 3008 and 3502 of 32000 names collided across 16 threads** — the
/// mechanism behind ledger 531 stated as an assertion rather than as a probe in
/// a comment.
/// Cross-thread readings of `SystemTime::now()` repeat constantly; same-thread
/// ones do not (ledger 707).
#[test]
fn concurrent_names_are_all_distinct() {
    const THREADS: usize = 16;
    const PER_THREAD: usize = 2000;

    let start = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                start.wait();
                (0..PER_THREAD).map(|_| unique_name()).collect::<Vec<_>>()
            })
        })
        .collect();

    let all: Vec<String> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    let distinct: HashSet<&String> = all.iter().collect();
    assert_eq!(
        distinct.len(),
        THREADS * PER_THREAD,
        "{} of {} names collided across {THREADS} threads",
        THREADS * PER_THREAD - distinct.len(),
        THREADS * PER_THREAD
    );
}

impl Drop for TempPem {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The listener's protocol limits at the `server.limits` defaults
/// `chart/values.yaml` ships (ADR-1006), read through the SAME lookup seam
/// `main` reads the environment with.
fn limits() -> serve::ServerLimits {
    let vars = [
        ("LISTEN_MAX_CONCURRENT_STREAMS", "256"),
        ("LISTEN_KEEPALIVE_INTERVAL_SECS", "30"),
        ("LISTEN_KEEPALIVE_TIMEOUT_SECS", "10"),
        ("LISTEN_MAX_HEADER_LIST_BYTES", "16384"),
        ("LISTEN_MAX_CONNECTION_AGE_SECS", "1800"),
    ];
    serve::limits_from_lookup(|key| {
        vars.iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.to_string())
    })
    .expect("the chart defaults are a valid configuration")
}

/// Build a [`ServerTls`] through the SAME lookup seam `main` reads the
/// environment with, so the tests exercise the shipped path rather than a
/// constructor built for them. Client auth `off`: the chart's own CI value.
fn serve_tls(cert: &Path, key: &Path) -> ServerTls {
    verifying(cert, key, "off", None)
}

/// The same, with client auth `mode` and, for a verifying mode, the client
/// CA bundle the chart mounts.
fn verifying(cert: &Path, key: &Path, mode: &str, client_ca: Option<&Path>) -> ServerTls {
    let vars = [
        ("LISTEN_TLS_ENABLED", Some("1".to_string())),
        ("LISTEN_TLS_CERT_FILE", Some(cert.display().to_string())),
        ("LISTEN_TLS_KEY_FILE", Some(key.display().to_string())),
        ("LISTEN_TLS_CLIENT_AUTH", Some(mode.to_string())),
        (
            "LISTEN_TLS_CLIENT_CA_FILE",
            client_ca.map(|p| p.display().to_string()),
        ),
    ];
    serve::from_lookup(|k| {
        vars.iter()
            .find(|(name, _)| *name == k)
            .and_then(|(_, v)| v.clone())
    })
    .expect("a complete configuration")
    .expect("the flag is set")
}

/// Serve gRPC on every address `SERVED_NAME` resolves to, and return the shared
/// port. `Routes::default()` answers every method with `Unimplemented`, which is
/// the whole of what these tests need: the question each asks is whether a
/// request reached the server at all.
async fn serve_on_localhost(tls: Option<&ServerTls>) -> u16 {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((SERVED_NAME, 0))
        .await
        .unwrap()
        .collect();
    assert!(!addrs.is_empty(), "{SERVED_NAME} resolved to nothing");

    let (port, listeners) = bind_one_port_on_every_address(&addrs).await;
    for listener in listeners {
        spawn(listener, tls);
    }

    ready(port).await;
    port
}

/// How many ports to try before giving up on finding one free everywhere. The
/// count is NAMED rather than inlined so the panic below can state it; the
/// number is unchanged, because lowering it is a behaviour change with no
/// measurement behind it.
const BIND_ATTEMPTS: usize = 50;

/// One ephemeral port, bound on EVERY address the name resolves to.
///
/// **THE KERNEL PICKS THE PORT FOR ONE ADDRESS AND PROMISES NOTHING ABOUT THE
/// OTHERS.** Asking for an ephemeral port on `127.0.0.1` and then demanding that
/// same number on `::1` fails whenever a concurrently running test in this
/// binary was handed it there first — `EADDRINUSE` on the second bind, and the
/// old code turned that into `.expect(…)`. Measured on unmodified `main`: 2
/// failing runs in 150, all of them this panic, and the tests it killed were
/// whichever happened to be racing rather than any particular ones.
///
/// So the whole SET is acquired before anything is spawned, and a partial
/// acquisition is dropped and retried with a fresh port. Retrying is honest
/// here: the failure is another process holding a number, which the next
/// number does not have.
///
/// **RETRYING IS ONLY HONEST FOR A PORT SOMEBODY ELSE HOLDS.** Every other bind
/// error is permanent, so retrying one spends fifty ports to learn nothing and
/// then blames port exhaustion for it. The case that makes this concrete: on a
/// host with IPv6 disabled where `localhost` still resolves `::1`, every bind on
/// `::1` returns `EADDRNOTAVAIL`. So `AddrInUse` is retried and every other
/// error names the address it happened on — the form `yadgar-dial`'s
/// `tests/common/mod.rs` already carries, which this rig cited as its precedent
/// and then did not adopt (ledger 708).
async fn bind_one_port_on_every_address(addrs: &[SocketAddr]) -> (u16, Vec<TcpListener>) {
    for _ in 0..BIND_ATTEMPTS {
        let first = TcpListener::bind(addrs[0])
            .await
            .unwrap_or_else(|e| panic!("no free port on {}: {e}", addrs[0].ip()));
        let port = first.local_addr().unwrap().port();

        let mut listeners = vec![first];
        for addr in &addrs[1..] {
            match TcpListener::bind(SocketAddr::new(addr.ip(), port)).await {
                Ok(listener) => listeners.push(listener),
                // Dropping `listeners` releases the port on every address it was
                // taken on, so the next attempt starts from nothing held.
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => break,
                Err(e) => panic!("binding {} on port {port}: {e}", addr.ip()),
            }
        }
        if listeners.len() == addrs.len() {
            return (port, listeners);
        }
    }
    panic!(
        "no ephemeral port was free on all {} addresses in {BIND_ATTEMPTS} attempts",
        addrs.len()
    );
}

/// A PERMANENT bind failure on a LATER address names that address, rather than
/// being spent as one of [`BIND_ATTEMPTS`] retries.
///
/// The failure is a real one rather than a mocked one: `192.0.2.0/24` is
/// TEST-NET-1, reserved for documentation and assigned to no interface, so
/// binding it returns `EADDRNOTAVAIL`. Against the `Err(_) => break` this
/// replaces, the case panicked with "no ephemeral port was free on all 2
/// addresses" — port exhaustion, which is the wrong diagnosis and the whole of
/// ledger 708.
#[tokio::test]
#[should_panic(expected = "binding 192.0.2.1")]
async fn a_permanent_failure_on_a_later_address_is_reported_not_retried() {
    let addrs = [
        SocketAddr::from(([127, 0, 0, 1], 0)),
        SocketAddr::from(([192, 0, 2, 1], 0)),
    ];
    bind_one_port_on_every_address(&addrs).await;
}

/// The same property on the FIRST address, which is a SEPARATE path through the
/// same function and the likelier one to meet a disabled address family:
/// `localhost` resolves `::1` AHEAD of `127.0.0.1` on this machine, so a host
/// with IPv6 off fails on `addrs[0]` before the loop is ever reached. That bind
/// used to carry `.expect("an ephemeral port on the first address")`, which
/// named no address and reported the wrong cause just as the loop did.
#[tokio::test]
#[should_panic(expected = "no free port on 192.0.2.1")]
async fn a_permanent_failure_on_the_first_address_is_reported_not_retried() {
    let addrs = [SocketAddr::from(([192, 0, 2, 1], 0))];
    bind_one_port_on_every_address(&addrs).await;
}

fn spawn(listener: TcpListener, tls: Option<&ServerTls>) {
    let mut builder = serve::builder(tls, &limits()).expect("a usable identity");
    let router = builder.add_routes(tonic::service::Routes::default());
    tokio::spawn(async move {
        let _ = router
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
}

/// Wait until the port accepts a TCP connection, rather than sleeping a guessed
/// interval.
async fn ready(port: u16) {
    for _ in 0..200 {
        if tokio::net::TcpStream::connect((SERVED_NAME, port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the test server never accepted a connection on port {port}");
}

/// Send one gRPC request down the channel and report the HTTP status it came
/// back with.
///
/// `Ok(200)` means the transport carried it: the handshake completed and the
/// server answered — with `Unimplemented`, which is a perfectly good answer to
/// this question. `Err` means it never got there.
async fn request(mut channel: Channel) -> Result<u16, String> {
    let req = http::Request::builder()
        .version(http::Version::HTTP_2)
        .method("POST")
        .uri(format!(
            "https://{SERVED_NAME}/yadgar.taskapi.v1.TaskService/Probe"
        ))
        .header("content-type", "application/grpc")
        .body(tonic::body::Body::empty())
        .unwrap();

    std::future::poll_fn(|cx| channel.poll_ready(cx))
        .await
        .map_err(|e| format!("{e}"))?;
    match tokio::time::timeout(Duration::from_secs(10), channel.call(req)).await {
        Err(_) => Err("the request timed out".to_string()),
        Ok(Ok(response)) => Ok(response.status().as_u16()),
        Ok(Err(e)) => Err(format!("{e}")),
    }
}

/// Reach the listener the way a TLS client does, verifying against `ca_pem`.
async fn over_tls(port: u16, ca_pem: &str) -> Result<u16, String> {
    presenting(port, ca_pem, None).await
}

/// The same, presenting `leaf` as this caller's identity when one is given.
async fn presenting(port: u16, ca_pem: &str, leaf: Option<&ClientLeaf>) -> Result<u16, String> {
    let mut tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca_pem))
        .domain_name(SERVED_NAME);
    if let Some(leaf) = leaf {
        tls = tls.identity(Identity::from_pem(&leaf.cert_pem, &leaf.key_pem));
    }
    let channel = Endpoint::from_shared(format!("https://{SERVED_NAME}:{port}"))
        .unwrap()
        .tls_config(tls)
        .map_err(|e| format!("{e}"))?
        .connect()
        .await
        .map_err(|e| format!("{e}"))?;
    request(channel).await
}

/// Reach the listener the way every client in the estate does today.
async fn in_cleartext(port: u16) -> Result<u16, String> {
    let channel = Endpoint::from_shared(format!("http://{SERVED_NAME}:{port}"))
        .unwrap()
        .connect()
        .await
        .map_err(|e| format!("{e}"))?;
    request(channel).await
}

/// THE POINT OF THE CAR: a client speaking TLS gets an answer, so the hop can
/// be encrypted at all. HTTP 200 with a gRPC `Unimplemented` in it is what a
/// completed handshake plus a negotiated `h2` looks like.
#[tokio::test]
async fn a_tls_listener_answers_a_tls_client() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let port = serve_on_localhost(Some(&serve_tls(cert.path(), key.path()))).await;

    assert_eq!(over_tls(port, &p.ca_pem).await, Ok(200));
}

/// THE SILENT DOWNGRADE, in the only form a test can see it. Every other case
/// here would still pass against a `builder` that answered an unusable identity
/// — or a usable one — with a plain `Server::builder()`; this is the one that
/// would not, because a cleartext client would then be answered.
#[tokio::test]
async fn a_tls_listener_refuses_a_cleartext_client() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let port = serve_on_localhost(Some(&serve_tls(cert.path(), key.path()))).await;

    let outcome = in_cleartext(port).await;
    assert!(
        outcome.is_err(),
        "a listener told to serve TLS must not answer a cleartext client: {outcome:?}"
    );
}

/// The identity SERVED is the one configured, not any certificate that parses.
/// A client trusting a different authority must be refused — which is what an
/// impostor's certificate would look like, and the property that makes
/// verification worth doing at all.
#[tokio::test]
async fn a_client_trusting_another_authority_is_refused() {
    let served = pki(SERVED_NAME);
    let cert = TempPem::with(&served.cert_pem);
    let key = TempPem::with(&served.key_pem);
    let port = serve_on_localhost(Some(&serve_tls(cert.path(), key.path()))).await;

    // A second authority, which issued nothing this listener holds.
    let stranger = pki(SERVED_NAME);
    let outcome = over_tls(port, &stranger.ca_pem).await;
    assert!(
        outcome.is_err(),
        "a certificate from an authority the client does not trust must be refused: {outcome:?}"
    );
}

/// THE DEFAULT, and the property the whole change is built around: nothing
/// configured serves exactly what this service has always served. It also stops
/// the case above from starting to pass because everything became TLS.
#[tokio::test]
async fn an_unconfigured_listener_still_serves_cleartext() {
    let port = serve_on_localhost(None).await;
    assert_eq!(in_cleartext(port).await, Ok(200));
}

/// A path that is not there at all — the mistake an operator actually makes is a
/// mount that did not happen. The answer to it is an error naming the file, and
/// never a plaintext listener.
#[tokio::test]
async fn a_certificate_that_cannot_be_read_refuses_the_boot() {
    let p = pki(SERVED_NAME);
    let key = TempPem::with(&p.key_pem);
    let missing = std::env::temp_dir().join("yadgar-task-no-such-cert-6a19f4.pem");

    let tls = serve_tls(&missing, key.path());
    let error =
        serve::builder(Some(&tls), &limits()).expect_err("a missing certificate must refuse");
    assert!(
        matches!(error, ServeTlsError::Unreadable { .. }),
        "a missing certificate must refuse as Unreadable"
    );
    let message = error.to_string();
    assert!(
        message.contains("yadgar-task-no-such-cert-6a19f4.pem"),
        "the message must name the file that was wrong"
    );
}

/// The same for the private key, because naming the wrong half of the pair is
/// how an operator spends an afternoon on the wrong mount.
#[tokio::test]
async fn a_private_key_that_cannot_be_read_refuses_the_boot() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let missing = std::env::temp_dir().join("yadgar-task-no-such-key-2f80bd.pem");

    let tls = serve_tls(cert.path(), &missing);
    let error =
        serve::builder(Some(&tls), &limits()).expect_err("a missing private key must refuse");
    assert!(
        matches!(error, ServeTlsError::Unreadable { .. }),
        "a missing private key must refuse as Unreadable"
    );
    let message = error.to_string();
    assert!(
        message.contains("yadgar-task-no-such-key-2f80bd.pem"),
        "the message must name the file that was wrong"
    );
}

/// A file that exists and holds no certificate. The PEM readers underneath
/// answer an EMPTY LIST rather than an error, so a bundle that decodes to
/// nothing can look like one that decoded fine — the shape the record says this
/// failure takes.
#[tokio::test]
async fn an_undecodable_certificate_refuses_the_boot() {
    let p = pki(SERVED_NAME);
    let key = TempPem::with(&p.key_pem);

    for contents in ["", "   ", "\n", "there is no certificate in this file\n"] {
        let cert = TempPem::with(contents);
        let tls = serve_tls(cert.path(), key.path());
        let outcome = serve::builder(Some(&tls), &limits());
        assert!(
            matches!(outcome, Err(ServeTlsError::Unusable { .. })),
            "a certificate file containing {contents:?} must refuse the boot"
        );
    }
}

/// The same for a key that is not one.
#[tokio::test]
async fn an_undecodable_private_key_refuses_the_boot() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);

    for contents in ["", "   ", "\n", "there is no key in this file\n"] {
        let key = TempPem::with(contents);
        let tls = serve_tls(cert.path(), key.path());
        let outcome = serve::builder(Some(&tls), &limits());
        assert!(
            matches!(outcome, Err(ServeTlsError::Unusable { .. })),
            "a key file containing {contents:?} must refuse the boot"
        );
    }
}

/// TWO VALID FILES THAT ARE NOT A PAIR. Both decode, so nothing about reading
/// them fails; the certificate simply does not belong to the key. It is what a
/// half-finished rotation leaves behind, and it must refuse rather than serve.
#[tokio::test]
async fn a_certificate_and_a_key_that_do_not_match_refuse_the_boot() {
    let served = pki(SERVED_NAME);
    let other = pki(SERVED_NAME);
    let cert = TempPem::with(&served.cert_pem);
    let key = TempPem::with(&other.key_pem);

    let tls = serve_tls(cert.path(), key.path());
    let outcome = serve::builder(Some(&tls), &limits());
    assert!(
        matches!(outcome, Err(ServeTlsError::Unusable { .. })),
        "a certificate that does not belong to the key must refuse the boot"
    );
}

/// THE REFUSAL ABOVE HAS TO SAY WHAT WAS WRONG, and the case above cannot tell.
///
/// `matches!` on the variant passes whether `detail` was built by walking the
/// error's `source()` chain or by a bare `e.to_string()` — so on its own it is a
/// certifying fixture, green under both. That is the exact defect telemetry#12
/// corrected in the shared unit `serve::builder` now calls.
///
/// **TWO LAYERS AND ONE `source()` HOP, read out of the dependencies rather than
/// inferred from rendered output.** The head is `tonic::transport::Error`: its
/// `Display` is `f.write_str(self.description())` (tonic 0.14.6
/// `src/transport/error.rs:79-83`), and `description()` returns the literal
/// `"transport error"` for `Kind::Transport` (`:52-54`) without ever consulting
/// the source. One hop down is `rustls::Error`, which is a LEAF — `impl
/// std::error::Error for Error {}`, the default `source()` returning `None`
/// (rustls 0.23.43 `src/error.rs:1022`) — and whose `InconsistentKeys` arm
/// renders `keys may not be consistent: {why:?}` (`:1003-1005`).
///
/// **`KeyMismatch` IS NOT A THIRD LAYER, and an earlier version of this comment
/// said it was.** It is the `{why:?}` INSIDE rustls's single `Display` string —
/// the `Debug` of a `#[non_exhaustive]`, `Copy` enum (`:121-133`). The colon in
/// front of it is rustls's own punctuation, not a join this walk performed.
/// Reading a layer boundary out of a colon in rendered output is exactly the
/// mistake this test exists to stop, and the correction came from reading the two
/// crates rather than from anything CI reported.
///
/// So the assertion below is on the DELIBERATE `Display` string and NOT on that
/// `Debug`: a `#[non_exhaustive]` enum's `Debug` is the least stable text in the
/// chain, and pinning it would redden five repositories at once for a change
/// that is not a defect. Both spellings discriminate identically — neither
/// appears anywhere in tonic's two words — so nothing is given up by choosing
/// the stable one.
///
/// A refusal carrying `keys may not be consistent` therefore crossed the one
/// hop and cannot have come from the head alone.
///
/// **THE HOP IS WALKED BY THE BINARY NOW, not inside the type.** The lifted
/// `ServeTlsError::Unusable` keeps tonic's error as its `#[source]` rather than
/// flattening it into a `detail` string, so the estate's one chain flattener
/// (ledger 590, 733) is what renders it — `main.rs` hands the builder's refusal to
/// `refusal`, which is `yadgar_telemetry::diagnose::chain`. This asserts the
/// chain carries the reason; a type that dropped the source turns it red.
#[tokio::test]
async fn the_refusal_names_the_reason_rather_than_just_transport_error() {
    let served = pki(SERVED_NAME);
    let other = pki(SERVED_NAME);
    let cert = TempPem::with(&served.cert_pem);
    let key = TempPem::with(&other.key_pem);

    let tls = serve_tls(cert.path(), key.path());
    let Err(error) = serve::builder(Some(&tls), &limits()) else {
        panic!("a certificate that does not belong to the key must refuse the boot");
    };
    assert!(
        matches!(error, ServeTlsError::Unusable { .. }),
        "a mismatched pair must refuse as Unusable"
    );
    let detail = yadgar_telemetry::diagnose::chain(&error);

    assert!(
        detail.contains("keys may not be consistent"),
        "the chain must carry the layer UNDER tonic's `transport error`, which is \
         the only part naming what was wrong"
    );
    assert_ne!(
        detail.trim(),
        "transport error",
        "the head of the chain alone says nothing an operator can act on"
    );
}

// ── CLIENT CERTIFICATES (B-U5, ADR-0846, ADR-0854) ───────────────────────────

/// `off` asks the caller for nothing: the listener every hop runs today, and
/// the value the parent chart states for this server (B-P1).
#[tokio::test]
async fn off_answers_a_client_presenting_no_certificate() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let port = serve_on_localhost(Some(&verifying(cert.path(), key.path(), "off", None))).await;

    assert_eq!(presenting(port, &p.ca_pem, None).await, Ok(200));
}

/// THE CONTROL: `required` refuses a caller presenting no certificate. The
/// refusal is asserted AT THE REQUEST, because under TLS 1.3 the client
/// finishes its half of the handshake before the server has judged the
/// client's (absent) certificate.
#[tokio::test]
async fn required_refuses_a_client_presenting_no_certificate() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let ca = TempPem::with(&p.ca_pem);
    let tls = verifying(cert.path(), key.path(), "required", Some(ca.path()));
    let port = serve_on_localhost(Some(&tls)).await;

    let outcome = presenting(port, &p.ca_pem, None).await;
    assert!(
        outcome.is_err(),
        "a required listener must refuse a caller presenting no certificate"
    );
}

/// The other half of the control: a leaf the configured authority issued is
/// answered. Without it the case above would pass against a listener that
/// refuses everyone.
#[tokio::test]
async fn required_answers_a_client_presenting_a_certificate_from_the_client_ca() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let ca = TempPem::with(&p.ca_pem);
    let tls = verifying(cert.path(), key.path(), "required", Some(ca.path()));
    let port = serve_on_localhost(Some(&tls)).await;

    let leaf = p.client_leaf();
    assert_eq!(presenting(port, &p.ca_pem, Some(&leaf)).await, Ok(200));
}

/// The anchor is the CONFIGURED client CA, not any authority: a leaf from a
/// stranger is refused.
#[tokio::test]
async fn required_refuses_a_client_certificate_from_another_authority() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let ca = TempPem::with(&p.ca_pem);
    let tls = verifying(cert.path(), key.path(), "required", Some(ca.path()));
    let port = serve_on_localhost(Some(&tls)).await;

    let stranger = pki(SERVED_NAME).client_leaf();
    let outcome = presenting(port, &p.ca_pem, Some(&stranger)).await;
    assert!(
        outcome.is_err(),
        "a leaf from an authority the listener does not trust must be refused"
    );
}

/// `optional` is the staging step between `off` and `required`: a caller
/// presenting no certificate is still answered.
#[tokio::test]
async fn optional_answers_a_client_presenting_no_certificate() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let ca = TempPem::with(&p.ca_pem);
    let tls = verifying(cert.path(), key.path(), "optional", Some(ca.path()));
    let port = serve_on_localhost(Some(&tls)).await;

    assert_eq!(presenting(port, &p.ca_pem, None).await, Ok(200));
}

/// The other half of `optional`: a leaf the configured authority issued is
/// answered. Without it the refusal below would pass against a listener that
/// turns every presented certificate away.
#[tokio::test]
async fn optional_answers_a_client_presenting_a_certificate_from_the_client_ca() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let ca = TempPem::with(&p.ca_pem);
    let tls = verifying(cert.path(), key.path(), "optional", Some(ca.path()));
    let port = serve_on_localhost(Some(&tls)).await;

    let leaf = p.client_leaf();
    assert_eq!(presenting(port, &p.ca_pem, Some(&leaf)).await, Ok(200));
}

/// `optional` waives the demand for a certificate, not the check of one that is
/// presented: a leaf from a FOREIGN authority is refused, as under `required`.
///
/// MUTATION: a listener that installs `client_ca_root` only for `required` (so
/// `optional` verifies nothing) turns this red (yaadgaar 620).
#[tokio::test]
async fn optional_refuses_a_client_certificate_from_another_authority() {
    let p = pki(SERVED_NAME);
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let ca = TempPem::with(&p.ca_pem);
    let tls = verifying(cert.path(), key.path(), "optional", Some(ca.path()));
    let port = serve_on_localhost(Some(&tls)).await;

    let stranger = pki(SERVED_NAME).client_leaf();
    let outcome = presenting(port, &p.ca_pem, Some(&stranger)).await;
    assert!(
        outcome.is_err(),
        "an optional listener must refuse a leaf from an authority it does not trust"
    );
}
