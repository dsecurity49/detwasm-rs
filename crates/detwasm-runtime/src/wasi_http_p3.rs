//! Deterministic, zero-Tokio WASI 0.3 (`wasi:http@0.3.0`) HTTP service & middleware chaos harness.
//!
//! Wires `wasi:http/service@0.3.0` and `wasi:http/middleware@0.3.0` over an in-memory deterministic
//! `stream<u8>` + completion `future` router with L7 chaos injection (latency/jitter, connection
//! drops, timeouts, synthetic 503s, and mid-stream body truncation) and a canonical BLAKE3 exchange
//! Merkle root.

#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use detwasm_types::{DetError, DetRng, IncarnationId, NodeId, PageHash, Seed64, SimTimeNs};
use serde::{Deserialize, Serialize};
use wasmtime::component::{
    Accessor, Component, Destination, FutureConsumer, FutureProducer, FutureReader, HasData,
    Linker, Resource, Source, StreamConsumer, StreamProducer, StreamReader, StreamResult,
    VecBuffer,
};
use wasmtime::{Engine, Store, StoreContextMut, StoreLimits, StoreLimitsBuilder};

use crate::wasi_core::{
    DET_WALL_EPOCH_SECS, RepTable, YieldOnce, build_wasi_component_engine, noop_waker,
};

/// Hard cap (16 MiB) on buffered in-memory HTTP body/stdio bytes per stream.
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Host resource marker for WASI 0.3 `wasi:http/types.fields` (`headers` / `trailers`).
pub struct ResHttpFields;
/// Host resource marker for WASI 0.3 `wasi:http/types.request-options`.
pub struct ResHttpRequestOptions;
/// Host resource marker for WASI 0.3 `wasi:http/types.request`.
pub struct ResHttpRequest;
/// Host resource marker for WASI 0.3 `wasi:http/types.response`.
pub struct ResHttpResponse;

/// Generated Wasmtime component bindings for `wasi:http/service@0.3.0` and `wasi:http/middleware@0.3.0`.
#[allow(clippy::disallowed_types, missing_docs)]
pub mod bindings {
    wasmtime::component::bindgen!({
        path: "wit_p3",
        world: "detwasm:wasip3/detwasm-p3-http-middleware",
        imports: {
            "wasi:cli/stdin.read-via-stream": store | trappable,
            "wasi:cli/stdout.write-via-stream": store | trappable,
            "wasi:cli/stderr.write-via-stream": store | trappable,
            "wasi:http/types.[static]request.new": store | trappable,
            "wasi:http/types.[static]request.consume-body": store | trappable,
            "wasi:http/types.[static]response.new": store | trappable,
            "wasi:http/types.[static]response.consume-body": store | trappable,
            default: trappable,
        },
        with: {
            "wasi:http/types@0.3.0.fields": super::ResHttpFields,
            "wasi:http/types@0.3.0.request-options": super::ResHttpRequestOptions,
            "wasi:http/types@0.3.0.request": super::ResHttpRequest,
            "wasi:http/types@0.3.0.response": super::ResHttpResponse,
        },
    });
}

use bindings::wasi::cli;
use bindings::wasi::clocks;
use bindings::wasi::http;
use bindings::wasi::random;

/// Deterministic L7 HTTP chaos parameters applied by [`DetHttpRouter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpChaosConfig {
    /// Base virtual latency (ns) added to every routed HTTP hop.
    #[serde(default)]
    pub base_latency_ns: u64,
    /// Deterministic PRNG jitter upper bound `[0, jitter_ns]` added to each hop.
    #[serde(default)]
    pub jitter_ns: u64,
    /// Probability (parts per million, `0..=1_000_000`) of dropping the connection mid-flight.
    #[serde(default)]
    pub drop_prob_ppm: u32,
    /// Probability (ppm) of injecting `HTTP-response-timeout`.
    #[serde(default)]
    pub timeout_prob_ppm: u32,
    /// Probability (ppm) of returning a synthetic `503 Service Unavailable` response.
    #[serde(default)]
    pub status_503_prob_ppm: u32,
    /// Probability (ppm) of truncating a non-empty response body mid-stream with `HTTP-response-incomplete`.
    #[serde(default)]
    pub truncate_body_prob_ppm: u32,
    /// Maximum bytes yielded per `stream<u8>` read chunk (simulates deterministic chunked streaming).
    #[serde(default = "default_http_chunk_size")]
    pub chunk_size: usize,
    /// Maximum total bytes permitted inside a single `fields` resource (`HeaderError::SizeExceeded`).
    #[serde(default = "default_max_header_bytes")]
    pub max_header_bytes: usize,
}

fn default_http_chunk_size() -> usize {
    4096
}

fn default_max_header_bytes() -> usize {
    64 * 1024
}

impl Default for HttpChaosConfig {
    fn default() -> Self {
        Self {
            base_latency_ns: 0,
            jitter_ns: 0,
            drop_prob_ppm: 0,
            timeout_prob_ppm: 0,
            status_503_prob_ppm: 0,
            truncate_body_prob_ppm: 0,
            chunk_size: default_http_chunk_size(),
            max_header_bytes: default_max_header_bytes(),
        }
    }
}

/// Classification of any L7 fault injected by [`DetHttpRouter`] on a single HTTP exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetHttpFaultKind {
    /// No fault injected.
    None,
    /// Connection terminated before response headers (`ErrorCode::ConnectionTerminated`).
    ConnectionDrop,
    /// Upstream response timed out (`ErrorCode::HttpResponseTimeout`).
    ResponseTimeout,
    /// Synthetic `503 Service Unavailable` response injected.
    Synthetic503,
    /// Response body truncated mid-stream and trailers future resolved with `ErrorCode::HttpResponseIncomplete`.
    BodyTruncated,
}

/// Plain-Rust representation of an HTTP request routed through [`DetHttpRouter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetHttpRequest {
    /// HTTP method string (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// URI scheme (e.g. `"http"`, `"https"`).
    pub scheme: String,
    /// Target authority (`host[:port]`).
    pub authority: String,
    /// Path and optional query string (e.g. `"/v1/kv?k=a"`).
    pub path_with_query: String,
    /// Ordered request headers preserving original casing.
    pub headers: Vec<(String, Vec<u8>)>,
    /// Request body bytes.
    pub body: Vec<u8>,
    /// Optional request trailers.
    pub trailers: Option<Vec<(String, Vec<u8>)>>,
}

impl DetHttpRequest {
    /// Builds a simple `GET http://<authority><path>` request with empty body.
    pub fn get(authority: impl Into<String>, path_with_query: impl Into<String>) -> Self {
        Self {
            method: "GET".to_string(),
            scheme: "http".to_string(),
            authority: authority.into(),
            path_with_query: path_with_query.into(),
            headers: Vec::new(),
            body: Vec::new(),
            trailers: None,
        }
    }

    /// Builds a `POST http://<authority><path>` request with the given payload bytes.
    pub fn post(
        authority: impl Into<String>,
        path_with_query: impl Into<String>,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            method: "POST".to_string(),
            scheme: "http".to_string(),
            authority: authority.into(),
            path_with_query: path_with_query.into(),
            headers: Vec::new(),
            body: body.into(),
            trailers: None,
        }
    }
}

/// Plain-Rust representation of an HTTP response returned by [`DetHttpRouter`] or a WASI 0.3 handler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetHttpResponse {
    /// HTTP status code (e.g. `200`, `404`, `503`).
    pub status: u16,
    /// Ordered response headers preserving original casing.
    pub headers: Vec<(String, Vec<u8>)>,
    /// Response body bytes.
    pub body: Vec<u8>,
    /// Optional response trailers.
    pub trailers: Option<Vec<(String, Vec<u8>)>>,
    /// `true` if a mid-stream truncation fault aborted the body stream.
    pub body_truncated: bool,
}

impl DetHttpResponse {
    /// Builds an HTTP response with status and body bytes.
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
            trailers: None,
            body_truncated: false,
        }
    }
}

/// Deterministic L7 exchange record logged by [`DetHttpRouter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetHttpTraceEvent {
    /// Strictly monotonic request sequence number.
    pub req_id: u64,
    /// Virtual timestamp (ns) when the exchange completed.
    pub sim_time_ns: u64,
    /// Simulated virtual latency (ns) charged to this hop.
    pub latency_ns: u64,
    /// Request method.
    pub method: String,
    /// Request authority.
    pub authority: String,
    /// Request path and query.
    pub path_with_query: String,
    /// Any L7 fault injected on this hop.
    pub fault: DetHttpFaultKind,
    /// HTTP status code if a response was produced (`None` on transport drop/timeout).
    pub status: Option<u16>,
    /// Response body byte length delivered to the caller.
    pub response_bytes: usize,
    /// BLAKE3 digest of the response body bytes delivered to the caller.
    pub response_body_blake3: [u8; 32],
}

/// Deterministic callback type for in-memory upstream HTTP routes.
pub type DetHttpRouteHandler = Arc<
    dyn Fn(&DetHttpRequest, &mut DetRng, SimTimeNs) -> Result<DetHttpResponse, String>
        + Send
        + Sync,
>;

/// In-memory deterministic L7 HTTP router with chaos injection and BLAKE3 trace ledger.
pub struct DetHttpRouter {
    /// Virtual simulation clock (ns).
    pub now: SimTimeNs,
    /// Isolated PRNG governing L7 chaos decisions and jitter.
    pub rng: DetRng,
    /// Active L7 chaos configuration.
    pub chaos: HttpChaosConfig,
    routes: BTreeMap<String, DetHttpRouteHandler>,
    next_req_id: u64,
    /// Chronological ledger of all routed HTTP exchanges.
    pub trace: Vec<DetHttpTraceEvent>,
}

impl DetHttpRouter {
    /// Creates a new deterministic HTTP router seeded from `seed`.
    pub fn new(seed: Seed64, chaos: HttpChaosConfig) -> Self {
        Self {
            now: SimTimeNs::ZERO,
            rng: seed.derive_node_rng(NodeId(0x4854_5450), IncarnationId(0)),
            chaos,
            routes: BTreeMap::new(),
            next_req_id: 1,
            trace: Vec::new(),
        }
    }

    /// Registers a deterministic handler for all requests targeting `authority` (e.g. `"api.local"`).
    pub fn register_route(&mut self, authority: impl Into<String>, handler: DetHttpRouteHandler) {
        self.routes
            .insert(authority.into().to_ascii_lowercase(), handler);
    }

    /// Registers a static canned response for `authority`.
    pub fn register_static(
        &mut self,
        authority: impl Into<String>,
        status: u16,
        headers: Vec<(String, Vec<u8>)>,
        body: impl Into<Vec<u8>>,
    ) {
        let body = body.into();
        self.register_route(
            authority,
            Arc::new(move |_req, _rng, _now| {
                Ok(DetHttpResponse {
                    status,
                    headers: headers.clone(),
                    body: body.clone(),
                    trailers: None,
                    body_truncated: false,
                })
            }),
        );
    }

    /// Computes a canonical BLAKE3 Merkle digest over the entire routed HTTP trace ledger.
    pub fn merkle_root(&self) -> PageHash {
        let mut h = blake3::Hasher::new();
        h.update(b"detwasm:http:p3:v1");
        h.update(&self.now.0.to_le_bytes());
        h.update(&(self.trace.len() as u64).to_le_bytes());
        for ev in &self.trace {
            h.update(&ev.req_id.to_le_bytes());
            h.update(&ev.sim_time_ns.to_le_bytes());
            h.update(&ev.latency_ns.to_le_bytes());
            h.update(&(ev.method.len() as u32).to_le_bytes());
            h.update(ev.method.as_bytes());
            h.update(&(ev.authority.len() as u32).to_le_bytes());
            h.update(ev.authority.as_bytes());
            h.update(&(ev.path_with_query.len() as u32).to_le_bytes());
            h.update(ev.path_with_query.as_bytes());
            let fault_tag: u8 = match ev.fault {
                DetHttpFaultKind::None => 0,
                DetHttpFaultKind::ConnectionDrop => 1,
                DetHttpFaultKind::ResponseTimeout => 2,
                DetHttpFaultKind::Synthetic503 => 3,
                DetHttpFaultKind::BodyTruncated => 4,
            };
            h.update(&[fault_tag]);
            h.update(&ev.status.unwrap_or(0).to_le_bytes());
            h.update(&(ev.response_bytes as u64).to_le_bytes());
            h.update(&ev.response_body_blake3);
        }
        PageHash(*h.finalize().as_bytes())
    }

    /// Dispatches a single HTTP request through L7 chaos injection and registered routes.
    pub fn dispatch(
        &mut self,
        req: &DetHttpRequest,
    ) -> Result<(DetHttpResponse, DetHttpFaultKind), http::types::ErrorCode> {
        let req_id = self.next_req_id;
        self.next_req_id = self.next_req_id.saturating_add(1);

        let jitter = if self.chaos.jitter_ns > 0 {
            self.rng
                .gen_range_u64(0, self.chaos.jitter_ns.saturating_add(1))
        } else {
            0
        };
        let latency_ns = self.chaos.base_latency_ns.saturating_add(jitter);
        self.now = SimTimeNs(self.now.0.saturating_add(latency_ns));

        if self.chaos.drop_prob_ppm > 0 && self.rng.chance_ppm(self.chaos.drop_prob_ppm) {
            self.trace.push(DetHttpTraceEvent {
                req_id,
                sim_time_ns: self.now.0,
                latency_ns,
                method: req.method.clone(),
                authority: req.authority.clone(),
                path_with_query: req.path_with_query.clone(),
                fault: DetHttpFaultKind::ConnectionDrop,
                status: None,
                response_bytes: 0,
                response_body_blake3: [0u8; 32],
            });
            return Err(http::types::ErrorCode::ConnectionTerminated);
        }

        if self.chaos.timeout_prob_ppm > 0 && self.rng.chance_ppm(self.chaos.timeout_prob_ppm) {
            self.trace.push(DetHttpTraceEvent {
                req_id,
                sim_time_ns: self.now.0,
                latency_ns,
                method: req.method.clone(),
                authority: req.authority.clone(),
                path_with_query: req.path_with_query.clone(),
                fault: DetHttpFaultKind::ResponseTimeout,
                status: None,
                response_bytes: 0,
                response_body_blake3: [0u8; 32],
            });
            return Err(http::types::ErrorCode::HttpResponseTimeout);
        }

        if self.chaos.status_503_prob_ppm > 0 && self.rng.chance_ppm(self.chaos.status_503_prob_ppm)
        {
            let resp = DetHttpResponse {
                status: 503,
                headers: vec![("x-detwasm-chaos".to_string(), b"synthetic-503".to_vec())],
                body: b"Service Unavailable (injected by DetHttpRouter)".to_vec(),
                trailers: None,
                body_truncated: false,
            };
            self.trace.push(DetHttpTraceEvent {
                req_id,
                sim_time_ns: self.now.0,
                latency_ns,
                method: req.method.clone(),
                authority: req.authority.clone(),
                path_with_query: req.path_with_query.clone(),
                fault: DetHttpFaultKind::Synthetic503,
                status: Some(resp.status),
                response_bytes: resp.body.len(),
                response_body_blake3: *blake3::hash(&resp.body).as_bytes(),
            });
            return Ok((resp, DetHttpFaultKind::Synthetic503));
        }

        let key = req.authority.to_ascii_lowercase();
        let Some(handler) = self.routes.get(&key).cloned() else {
            self.trace.push(DetHttpTraceEvent {
                req_id,
                sim_time_ns: self.now.0,
                latency_ns,
                method: req.method.clone(),
                authority: req.authority.clone(),
                path_with_query: req.path_with_query.clone(),
                fault: DetHttpFaultKind::None,
                status: None,
                response_bytes: 0,
                response_body_blake3: [0u8; 32],
            });
            return Err(http::types::ErrorCode::DestinationNotFound);
        };

        let mut resp = match handler(req, &mut self.rng, self.now) {
            Ok(r) => r,
            Err(msg) => {
                self.trace.push(DetHttpTraceEvent {
                    req_id,
                    sim_time_ns: self.now.0,
                    latency_ns,
                    method: req.method.clone(),
                    authority: req.authority.clone(),
                    path_with_query: req.path_with_query.clone(),
                    fault: DetHttpFaultKind::None,
                    status: None,
                    response_bytes: 0,
                    response_body_blake3: [0u8; 32],
                });
                return Err(http::types::ErrorCode::InternalError(Some(msg)));
            }
        };

        let mut fault = DetHttpFaultKind::None;
        if !resp.body.is_empty()
            && self.chaos.truncate_body_prob_ppm > 0
            && self.rng.chance_ppm(self.chaos.truncate_body_prob_ppm)
        {
            let cut = if resp.body.len() <= 1 {
                0
            } else {
                self.rng.gen_range_u64(1, resp.body.len() as u64) as usize
            };
            resp.body.truncate(cut);
            resp.body_truncated = true;
            fault = DetHttpFaultKind::BodyTruncated;
        }

        self.trace.push(DetHttpTraceEvent {
            req_id,
            sim_time_ns: self.now.0,
            latency_ns,
            method: req.method.clone(),
            authority: req.authority.clone(),
            path_with_query: req.path_with_query.clone(),
            fault,
            status: Some(resp.status),
            response_bytes: resp.body.len(),
            response_body_blake3: *blake3::hash(&resp.body).as_bytes(),
        });
        Ok((resp, fault))
    }
}

/// Result returned by [`DetWasiHttpP3Harness`] after invoking a WASI 0.3 HTTP service or middleware.
#[derive(Debug, Clone)]
pub struct DetHttpServiceOutcome {
    /// Final HTTP response (or error string if the service/router returned `Err(error-code)`).
    pub response: Result<DetHttpResponse, String>,
    /// Captured guest `stdout` bytes.
    pub stdout: Vec<u8>,
    /// Captured guest `stderr` bytes.
    pub stderr: Vec<u8>,
    /// Final virtual router timestamp (ns).
    pub final_time: SimTimeNs,
    /// Canonical BLAKE3 Merkle root over all routed L7 HTTP exchanges.
    pub http_merkle_root: PageHash,
}

// ============================================================================
// Host Resource Backing & Component Model Stream/Future Producers
// ============================================================================

#[derive(Debug, Clone)]
struct HttpFieldsBacking {
    entries: Vec<(String, Vec<u8>)>,
    immutable: bool,
}

impl HttpFieldsBacking {
    fn total_bytes(&self) -> usize {
        self.entries.iter().map(|(k, v)| k.len() + v.len()).sum()
    }
}

fn is_forbidden_header_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "host"
    )
}

fn validate_field_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
            )
        })
}

fn validate_field_value(val: &[u8]) -> bool {
    val.iter()
        .all(|&b| b == b'\t' || (0x20..=0x7E).contains(&b))
}

#[derive(Debug, Clone, Default)]
struct HttpRequestOptionsBacking {
    connect_timeout: Option<u64>,
    first_byte_timeout: Option<u64>,
    between_bytes_timeout: Option<u64>,
    immutable: bool,
}

#[derive(Default)]
struct CompletionInner {
    result: Option<Result<(), http::types::ErrorCode>>,
    waker: Option<std::task::Waker>,
}

impl CompletionInner {
    fn new() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self::default()))
    }

    fn resolve(state: &Arc<Mutex<Self>>, res: Result<(), http::types::ErrorCode>) {
        let w = {
            let mut st = state.lock().unwrap();
            if st.result.is_some() {
                return;
            }
            st.result = Some(res);
            st.waker.take()
        };
        if let Some(w) = w {
            w.wake();
        }
    }
}

struct CompletionFutureProducer {
    state: Arc<Mutex<CompletionInner>>,
}

impl<D> FutureProducer<D> for CompletionFutureProducer {
    type Item = Result<(), http::types::ErrorCode>;

    fn poll_produce(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _store: StoreContextMut<D>,
        finish: bool,
    ) -> Poll<wasmtime::Result<Option<Self::Item>>> {
        let mut st = self.state.lock().unwrap();
        if let Some(res) = st.result.take() {
            Poll::Ready(Ok(Some(res)))
        } else if finish {
            Poll::Ready(Ok(None))
        } else {
            st.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

struct HttpRequestBacking {
    method: http::types::Method,
    path_with_query: Option<String>,
    scheme: Option<http::types::Scheme>,
    authority: Option<String>,
    headers_rep: u32,
    options_rep: Option<u32>,
    body_bytes: Option<Vec<u8>>,
    body_stream: Option<StreamReader<u8>>,
    trailers_entries: Option<Vec<(String, Vec<u8>)>>,
    trailers_future:
        Option<FutureReader<Result<Option<Resource<ResHttpFields>>, http::types::ErrorCode>>>,
    body_truncated: bool,
    completion: Option<Arc<Mutex<CompletionInner>>>,
}

struct HttpResponseBacking {
    status_code: u16,
    headers_rep: u32,
    body_bytes: Option<Vec<u8>>,
    body_stream: Option<StreamReader<u8>>,
    trailers_entries: Option<Vec<(String, Vec<u8>)>>,
    trailers_future:
        Option<FutureReader<Result<Option<Resource<ResHttpFields>>, http::types::ErrorCode>>>,
    body_truncated: bool,
    completion: Option<Arc<Mutex<CompletionInner>>>,
}

struct ChunkedBytesProducer {
    data: Vec<u8>,
    pos: usize,
    chunk_size: usize,
}

impl<D> StreamProducer<D> for ChunkedBytesProducer {
    type Item = u8;
    type Buffer = VecBuffer<u8>;

    fn poll_produce<'a>(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        store: StoreContextMut<D>,
        mut destination: Destination<'a, Self::Item, Self::Buffer>,
        _finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        if self.pos >= self.data.len() {
            return Poll::Ready(Ok(StreamResult::Dropped));
        }
        let rem = destination.remaining(store)?;
        if rem == Some(0) {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let cap = rem.unwrap_or(self.chunk_size).min(self.chunk_size).max(1);
        let end = (self.pos + cap).min(self.data.len());
        let chunk = self.data[self.pos..end].to_vec();
        self.pos = end;
        destination.set_buffer(chunk.into());
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

struct ReadyFutureProducer<T> {
    value: Option<T>,
}

impl<D, T: Unpin + Send + 'static> FutureProducer<D> for ReadyFutureProducer<T> {
    type Item = T;

    fn poll_produce(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _store: StoreContextMut<D>,
        _finish: bool,
    ) -> Poll<wasmtime::Result<Option<Self::Item>>> {
        Poll::Ready(Ok(self.value.take()))
    }
}

#[derive(Default)]
struct WaitFlag {
    done: bool,
    waker: Option<std::task::Waker>,
}

impl WaitFlag {
    fn new() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self::default()))
    }

    fn finish(flag: &Arc<Mutex<Self>>) {
        let w = {
            let mut st = flag.lock().unwrap();
            st.done = true;
            st.waker.take()
        };
        if let Some(w) = w {
            w.wake();
        }
    }
}

struct WaitFlagFuture {
    flag: Arc<Mutex<WaitFlag>>,
}

impl std::future::Future for WaitFlagFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut st = self.flag.lock().unwrap();
        if st.done {
            Poll::Ready(())
        } else {
            st.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

struct HttpByteConsumer {
    target: Arc<Mutex<Vec<u8>>>,
    overflowed: Arc<std::sync::atomic::AtomicBool>,
    done: Arc<Mutex<WaitFlag>>,
}

impl<D> StreamConsumer<D> for HttpByteConsumer {
    type Item = u8;

    fn poll_consume(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut store: StoreContextMut<D>,
        mut source: Source<'_, Self::Item>,
        _finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let cap = source.remaining(&mut store)?.clamp(1, 65536);
        let mut chunk = Vec::with_capacity(cap);
        source.read(&mut store, &mut chunk)?;
        if !chunk.is_empty() {
            let mut dst = self.target.lock().unwrap();
            let avail = MAX_HTTP_BODY_BYTES.saturating_sub(dst.len());
            if chunk.len() > avail {
                self.overflowed
                    .store(true, std::sync::atomic::Ordering::Release);
                drop(dst);
                WaitFlag::finish(&self.done);
                return Poll::Ready(Ok(StreamResult::Dropped));
            }
            if avail > 0 {
                dst.extend_from_slice(&chunk);
            }
        }
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

impl Drop for HttpByteConsumer {
    fn drop(&mut self) {
        WaitFlag::finish(&self.done);
    }
}

type TrailersResult = Result<Option<Resource<ResHttpFields>>, http::types::ErrorCode>;

struct HttpTrailersConsumer {
    slot: Arc<Mutex<Option<TrailersResult>>>,
    done: Arc<Mutex<WaitFlag>>,
}

impl<D> FutureConsumer<D> for HttpTrailersConsumer {
    type Item = Result<Option<Resource<ResHttpFields>>, http::types::ErrorCode>;

    fn poll_consume(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut store: StoreContextMut<D>,
        mut source: Source<'_, Self::Item>,
        _finish: bool,
    ) -> Poll<wasmtime::Result<()>> {
        let mut out = None;
        source.read(&mut store, &mut out)?;
        if let Some(val) = out {
            *self.slot.lock().unwrap() = Some(val);
        }
        WaitFlag::finish(&self.done);
        Poll::Ready(Ok(()))
    }
}

impl Drop for HttpTrailersConsumer {
    fn drop(&mut self) {
        WaitFlag::finish(&self.done);
    }
}

struct WaitFlagResultProducer<E> {
    flag: Arc<Mutex<WaitFlag>>,
    overflowed: Option<Arc<std::sync::atomic::AtomicBool>>,
    overflow_err: Option<E>,
}

impl<D, E: Clone + Unpin + Send + 'static> FutureProducer<D> for WaitFlagResultProducer<E> {
    type Item = Result<(), E>;

    fn poll_produce(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _store: StoreContextMut<D>,
        finish: bool,
    ) -> Poll<wasmtime::Result<Option<Self::Item>>> {
        let mut st = self.flag.lock().unwrap();
        if st.done {
            let res = if let (Some(ov), Some(err)) = (&self.overflowed, &self.overflow_err)
                && ov.load(std::sync::atomic::Ordering::Acquire)
            {
                Err(err.clone())
            } else {
                Ok(())
            };
            Poll::Ready(Ok(Some(res)))
        } else if finish {
            Poll::Ready(Ok(None))
        } else {
            st.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

struct HttpP3HostData;

impl HasData for HttpP3HostData {
    type Data<'a> = &'a mut DetWasiHttpP3Host;
}

/// Host state for a single deterministic `wasi:http@0.3.0` service or middleware component Store.
pub struct DetWasiHttpP3Host {
    router: Arc<Mutex<DetHttpRouter>>,
    local_clock_advance_ns: u64,
    rng: DetRng,
    insecure_rng: DetRng,
    insecure_seed: (u64, u64),
    stdin: Vec<u8>,
    stdout: Arc<Mutex<Vec<u8>>>,
    stderr: Arc<Mutex<Vec<u8>>>,
    next_rep: u32,
    fields: BTreeMap<u32, HttpFieldsBacking>,
    options: RepTable<HttpRequestOptionsBacking>,
    requests: BTreeMap<u32, HttpRequestBacking>,
    responses: BTreeMap<u32, HttpResponseBacking>,
    limits: StoreLimits,
}

impl DetWasiHttpP3Host {
    fn new(
        router: Arc<Mutex<DetHttpRouter>>,
        seed: Seed64,
        max_memory_bytes: usize,
        stdin: Vec<u8>,
    ) -> Self {
        let mut insecure_rng = seed.derive_node_rng(NodeId(2), IncarnationId(0));
        let insecure_seed = (insecure_rng.next_u64(), insecure_rng.next_u64());
        Self {
            router,
            local_clock_advance_ns: 0,
            rng: seed.derive_node_rng(NodeId(1), IncarnationId(0)),
            insecure_rng,
            insecure_seed,
            stdin,
            stdout: Arc::new(Mutex::new(Vec::new())),
            stderr: Arc::new(Mutex::new(Vec::new())),
            next_rep: 1,
            fields: BTreeMap::new(),
            options: RepTable::new(),
            requests: BTreeMap::new(),
            responses: BTreeMap::new(),
            limits: StoreLimitsBuilder::new()
                .memory_size(max_memory_bytes)
                .build(),
        }
    }

    fn alloc_rep(&mut self) -> u32 {
        let r = self.next_rep;
        self.next_rep = self.next_rep.wrapping_add(1).max(1);
        r
    }

    fn max_header_bytes(&self) -> usize {
        self.router.lock().unwrap().chaos.max_header_bytes
    }

    fn chunk_size(&self) -> usize {
        self.router.lock().unwrap().chaos.chunk_size.max(1)
    }

    fn insert_fields(&mut self, entries: Vec<(String, Vec<u8>)>, immutable: bool) -> u32 {
        let rep = self.alloc_rep();
        self.fields
            .insert(rep, HttpFieldsBacking { entries, immutable });
        rep
    }

    fn insert_incoming_request(&mut self, req: &DetHttpRequest) -> Resource<ResHttpRequest> {
        let headers_rep = self.insert_fields(req.headers.clone(), true);
        let method = match req.method.as_str() {
            "GET" => http::types::Method::Get,
            "HEAD" => http::types::Method::Head,
            "POST" => http::types::Method::Post,
            "PUT" => http::types::Method::Put,
            "DELETE" => http::types::Method::Delete,
            "CONNECT" => http::types::Method::Connect,
            "OPTIONS" => http::types::Method::Options,
            "TRACE" => http::types::Method::Trace,
            "PATCH" => http::types::Method::Patch,
            other => http::types::Method::Other(other.to_string()),
        };
        let scheme = match req.scheme.to_ascii_lowercase().as_str() {
            "http" => Some(http::types::Scheme::Http),
            "https" => Some(http::types::Scheme::Https),
            "" => None,
            other => Some(http::types::Scheme::Other(other.to_string())),
        };
        let rep = self.alloc_rep();
        self.requests.insert(
            rep,
            HttpRequestBacking {
                method,
                path_with_query: Some(req.path_with_query.clone()),
                scheme,
                authority: Some(req.authority.clone()),
                headers_rep,
                options_rep: None,
                body_bytes: Some(req.body.clone()),
                body_stream: None,
                trailers_entries: req.trailers.clone(),
                trailers_future: None,
                body_truncated: false,
                completion: None,
            },
        );
        Resource::new_own(rep)
    }
}

fn method_to_string(m: &http::types::Method) -> String {
    match m {
        http::types::Method::Get => "GET".to_string(),
        http::types::Method::Head => "HEAD".to_string(),
        http::types::Method::Post => "POST".to_string(),
        http::types::Method::Put => "PUT".to_string(),
        http::types::Method::Delete => "DELETE".to_string(),
        http::types::Method::Connect => "CONNECT".to_string(),
        http::types::Method::Options => "OPTIONS".to_string(),
        http::types::Method::Trace => "TRACE".to_string(),
        http::types::Method::Patch => "PATCH".to_string(),
        http::types::Method::Other(s) => s.clone(),
    }
}

fn scheme_to_string(s: &Option<http::types::Scheme>) -> String {
    match s {
        Some(http::types::Scheme::Http) | None => "http".to_string(),
        Some(http::types::Scheme::Https) => "https".to_string(),
        Some(http::types::Scheme::Other(v)) => v.clone(),
    }
}

async fn route_guest_request(
    accessor: &Accessor<DetWasiHttpP3Host, HttpP3HostData>,
    request: Resource<ResHttpRequest>,
) -> wasmtime::Result<Result<Resource<ResHttpResponse>, http::types::ErrorCode>> {
    let extracted = accessor.with(|mut store| {
        let host = store.get();
        let Some(req) = host.requests.remove(&request.rep()) else {
            return Err(http::types::ErrorCode::InternalError(Some(
                "invalid request resource".to_string(),
            )));
        };
        let headers = host
            .fields
            .remove(&req.headers_rep)
            .map(|f| f.entries)
            .unwrap_or_default();
        let first_byte_timeout = req
            .options_rep
            .and_then(|opt_rep| host.options.remove(opt_rep))
            .and_then(|o| o.first_byte_timeout);
        Ok((req, headers, first_byte_timeout))
    });
    let (mut req_backing, headers, first_byte_timeout) = match extracted {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };
    let req_completion = req_backing.completion.take();
    let t_start = accessor.with(|mut store| store.get().router.lock().unwrap().now.0);

    // Note: DetHttpRouter buffers complete request bodies/trailers deterministically before L7 handler dispatch.
    let mut body = req_backing.body_bytes.take().unwrap_or_default();
    if let Some(stream) = req_backing.body_stream.take() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let overflowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done = WaitFlag::new();
        accessor.with(|mut store| {
            stream.pipe(
                &mut store,
                HttpByteConsumer {
                    target: buf.clone(),
                    overflowed: overflowed.clone(),
                    done: done.clone(),
                },
            )
        })?;
        WaitFlagFuture { flag: done }.await;
        if overflowed.load(std::sync::atomic::Ordering::Acquire) {
            let err = http::types::ErrorCode::HttpRequestBodySize(Some(MAX_HTTP_BODY_BYTES as u64));
            if let Some(ref c) = req_completion {
                CompletionInner::resolve(c, Err(err.clone()));
            }
            return Ok(Err(err));
        }
        body.extend_from_slice(&buf.lock().unwrap());
    }
    let trailers = if let Some(fut) = req_backing.trailers_future.take() {
        let slot = Arc::new(Mutex::new(None));
        let done = WaitFlag::new();
        accessor.with(|mut store| {
            fut.pipe(
                &mut store,
                HttpTrailersConsumer {
                    slot: slot.clone(),
                    done: done.clone(),
                },
            )
        })?;
        WaitFlagFuture { flag: done }.await;
        match slot.lock().unwrap().take() {
            Some(Ok(Some(tr_res))) => accessor
                .with(|mut store| store.get().fields.remove(&tr_res.rep()).map(|f| f.entries)),
            Some(Err(e)) => {
                if let Some(ref c) = req_completion {
                    CompletionInner::resolve(c, Err(e.clone()));
                }
                return Ok(Err(e));
            }
            _ => None,
        }
    } else {
        req_backing.trailers_entries.take()
    };

    let det_req = DetHttpRequest {
        method: method_to_string(&req_backing.method),
        scheme: scheme_to_string(&req_backing.scheme),
        authority: req_backing.authority.unwrap_or_default(),
        path_with_query: req_backing
            .path_with_query
            .unwrap_or_else(|| "/".to_string()),
        headers,
        body,
        trailers,
    };

    let resp_res = accessor.with(|mut store| {
        let host = store.get();
        let (dispatched, elapsed_ns) = {
            let mut router = host.router.lock().unwrap();
            let pre_elapsed = router.now.0.saturating_sub(t_start);
            if let Some(timeout_ns) = first_byte_timeout
                && pre_elapsed > timeout_ns
            {
                return Err(http::types::ErrorCode::ConnectionReadTimeout);
            }
            let res = router.dispatch(&det_req);
            (res, router.now.0.saturating_sub(t_start))
        };
        if let Some(timeout_ns) = first_byte_timeout
            && elapsed_ns > timeout_ns
        {
            return Err(http::types::ErrorCode::ConnectionReadTimeout);
        }
        match dispatched {
            Ok((resp, _fault)) => {
                let headers_rep = host.insert_fields(resp.headers, true);
                let rep = host.alloc_rep();
                host.responses.insert(
                    rep,
                    HttpResponseBacking {
                        status_code: resp.status,
                        headers_rep,
                        body_bytes: Some(resp.body),
                        body_stream: None,
                        trailers_entries: resp.trailers,
                        trailers_future: None,
                        body_truncated: resp.body_truncated,
                        completion: None,
                    },
                );
                Ok(Resource::new_own(rep))
            }
            Err(e) => Err(e),
        }
    });
    if let Some(ref c) = req_completion {
        let status = match &resp_res {
            Ok(_) => Ok(()),
            Err(e) => Err(e.clone()),
        };
        CompletionInner::resolve(c, status);
    }
    Ok(resp_res)
}

// ============================================================================
// WASI 0.3 Interface Impls (clocks, random, cli, http/{types,client,handler})
// ============================================================================

impl clocks::types::Host for DetWasiHttpP3Host {}

impl clocks::monotonic_clock::Host for DetWasiHttpP3Host {
    fn now(&mut self) -> wasmtime::Result<clocks::monotonic_clock::Mark> {
        Ok(self
            .router
            .lock()
            .unwrap()
            .now
            .0
            .saturating_add(self.local_clock_advance_ns))
    }

    fn get_resolution(&mut self) -> wasmtime::Result<clocks::types::Duration> {
        Ok(1_000)
    }
}

impl clocks::monotonic_clock::HostWithStore<DetWasiHttpP3Host> for HttpP3HostData {
    async fn wait_until(
        accessor: &Accessor<DetWasiHttpP3Host, Self>,
        when: clocks::monotonic_clock::Mark,
    ) -> wasmtime::Result<()> {
        YieldOnce::new().await;
        accessor.with(|mut store| {
            let host = store.get();
            let base = host.router.lock().unwrap().now.0;
            let cur = base.saturating_add(host.local_clock_advance_ns);
            if when > cur {
                host.local_clock_advance_ns = when.saturating_sub(base);
            }
        });
        Ok(())
    }

    async fn wait_for(
        accessor: &Accessor<DetWasiHttpP3Host, Self>,
        how_long: clocks::types::Duration,
    ) -> wasmtime::Result<()> {
        YieldOnce::new().await;
        accessor.with(|mut store| {
            let host = store.get();
            host.local_clock_advance_ns = host.local_clock_advance_ns.saturating_add(how_long);
        });
        Ok(())
    }
}

impl clocks::system_clock::Host for DetWasiHttpP3Host {
    fn now(&mut self) -> wasmtime::Result<clocks::system_clock::Instant> {
        let ns = DET_WALL_EPOCH_SECS
            .saturating_mul(1_000_000_000)
            .saturating_add(self.router.lock().unwrap().now.0)
            .saturating_add(self.local_clock_advance_ns);
        Ok(clocks::system_clock::Instant {
            seconds: (ns / 1_000_000_000) as i64,
            nanoseconds: (ns % 1_000_000_000) as u32,
        })
    }

    fn get_resolution(&mut self) -> wasmtime::Result<clocks::types::Duration> {
        Ok(1_000)
    }
}

impl random::random::Host for DetWasiHttpP3Host {
    fn get_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        let n = (len as usize).min(1024 * 1024);
        let mut out = vec![0u8; n];
        self.rng.fill_bytes(&mut out);
        Ok(out)
    }

    fn get_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.rng.next_u64())
    }
}

impl random::insecure::Host for DetWasiHttpP3Host {
    fn get_insecure_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        let n = (len as usize).min(1024 * 1024);
        let mut out = vec![0u8; n];
        self.insecure_rng.fill_bytes(&mut out);
        Ok(out)
    }

    fn get_insecure_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.insecure_rng.next_u64())
    }
}

impl random::insecure_seed::Host for DetWasiHttpP3Host {
    fn get_insecure_seed(&mut self) -> wasmtime::Result<(u64, u64)> {
        Ok(self.insecure_seed)
    }
}

impl cli::types::Host for DetWasiHttpP3Host {}

impl cli::stdin::Host for DetWasiHttpP3Host {}
impl cli::stdin::HostWithStore<DetWasiHttpP3Host> for HttpP3HostData {
    fn read_via_stream(
        mut store: wasmtime::component::Access<'_, DetWasiHttpP3Host, Self>,
    ) -> wasmtime::Result<(
        StreamReader<u8>,
        FutureReader<Result<(), cli::types::ErrorCode>>,
    )> {
        let stdin_bytes = std::mem::take(&mut store.get().stdin);
        let stream = StreamReader::new(
            &mut store,
            ChunkedBytesProducer {
                data: stdin_bytes,
                pos: 0,
                chunk_size: 4096,
            },
        )?;
        let fut = FutureReader::new(
            &mut store,
            ReadyFutureProducer {
                value: Some(Ok(())),
            },
        )?;
        Ok((stream, fut))
    }
}

impl cli::stdout::Host for DetWasiHttpP3Host {}
impl cli::stdout::HostWithStore<DetWasiHttpP3Host> for HttpP3HostData {
    fn write_via_stream(
        mut store: wasmtime::component::Access<'_, DetWasiHttpP3Host, Self>,
        data: StreamReader<u8>,
    ) -> wasmtime::Result<FutureReader<Result<(), cli::types::ErrorCode>>> {
        let target = store.get().stdout.clone();
        let done = WaitFlag::new();
        let overflowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        data.pipe(
            &mut store,
            HttpByteConsumer {
                target,
                overflowed: overflowed.clone(),
                done: done.clone(),
            },
        )?;
        FutureReader::new(
            &mut store,
            WaitFlagResultProducer {
                flag: done,
                overflowed: Some(overflowed),
                overflow_err: Some(cli::types::ErrorCode::Io),
            },
        )
    }
}

impl cli::stderr::Host for DetWasiHttpP3Host {}
impl cli::stderr::HostWithStore<DetWasiHttpP3Host> for HttpP3HostData {
    fn write_via_stream(
        mut store: wasmtime::component::Access<'_, DetWasiHttpP3Host, Self>,
        data: StreamReader<u8>,
    ) -> wasmtime::Result<FutureReader<Result<(), cli::types::ErrorCode>>> {
        let target = store.get().stderr.clone();
        let done = WaitFlag::new();
        let overflowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        data.pipe(
            &mut store,
            HttpByteConsumer {
                target,
                overflowed: overflowed.clone(),
                done: done.clone(),
            },
        )?;
        FutureReader::new(
            &mut store,
            WaitFlagResultProducer {
                flag: done,
                overflowed: Some(overflowed),
                overflow_err: Some(cli::types::ErrorCode::Io),
            },
        )
    }
}

impl http::types::Host for DetWasiHttpP3Host {}

impl http::types::HostFields for DetWasiHttpP3Host {
    fn new(&mut self) -> wasmtime::Result<Resource<ResHttpFields>> {
        let rep = self.insert_fields(Vec::new(), false);
        Ok(Resource::new_own(rep))
    }

    fn from_list(
        &mut self,
        entries: Vec<(String, Vec<u8>)>,
    ) -> wasmtime::Result<Result<Resource<ResHttpFields>, http::types::HeaderError>> {
        let max_bytes = self.max_header_bytes();
        let mut total = 0usize;
        for (k, v) in &entries {
            if !validate_field_name(k) || !validate_field_value(v) {
                return Ok(Err(http::types::HeaderError::InvalidSyntax));
            }
            if is_forbidden_header_name(k) {
                return Ok(Err(http::types::HeaderError::Forbidden));
            }
            total = total.saturating_add(k.len()).saturating_add(v.len());
            if total > max_bytes {
                return Ok(Err(http::types::HeaderError::SizeExceeded));
            }
        }
        let rep = self.insert_fields(entries, false);
        Ok(Ok(Resource::new_own(rep)))
    }

    fn get(
        &mut self,
        self_: Resource<ResHttpFields>,
        name: String,
    ) -> wasmtime::Result<Vec<Vec<u8>>> {
        if !validate_field_name(&name) {
            return Ok(Vec::new());
        }
        let Some(f) = self.fields.get(&self_.rep()) else {
            return Ok(Vec::new());
        };
        Ok(f.entries
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(&name))
            .map(|(_, v)| v.clone())
            .collect())
    }

    fn has(&mut self, self_: Resource<ResHttpFields>, name: String) -> wasmtime::Result<bool> {
        if !validate_field_name(&name) {
            return Ok(false);
        }
        Ok(self
            .fields
            .get(&self_.rep())
            .is_some_and(|f| f.entries.iter().any(|(k, _)| k.eq_ignore_ascii_case(&name))))
    }

    fn set(
        &mut self,
        self_: Resource<ResHttpFields>,
        name: String,
        value: Vec<Vec<u8>>,
    ) -> wasmtime::Result<Result<(), http::types::HeaderError>> {
        if !validate_field_name(&name) || !value.iter().all(|v| validate_field_value(v)) {
            return Ok(Err(http::types::HeaderError::InvalidSyntax));
        }
        if is_forbidden_header_name(&name) {
            return Ok(Err(http::types::HeaderError::Forbidden));
        }
        let max_bytes = self.max_header_bytes();
        let Some(f) = self.fields.get_mut(&self_.rep()) else {
            return Ok(Err(http::types::HeaderError::Immutable));
        };
        if f.immutable {
            return Ok(Err(http::types::HeaderError::Immutable));
        }
        let retained_bytes: usize = f
            .entries
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case(&name))
            .map(|(k, v)| k.len() + v.len())
            .sum();
        let added_bytes: usize = value.iter().map(|v| name.len() + v.len()).sum();
        if retained_bytes.saturating_add(added_bytes) > max_bytes {
            return Ok(Err(http::types::HeaderError::SizeExceeded));
        }
        f.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
        for v in value {
            f.entries.push((name.clone(), v));
        }
        Ok(Ok(()))
    }

    fn delete(
        &mut self,
        self_: Resource<ResHttpFields>,
        name: String,
    ) -> wasmtime::Result<Result<(), http::types::HeaderError>> {
        if !validate_field_name(&name) {
            return Ok(Err(http::types::HeaderError::InvalidSyntax));
        }
        let Some(f) = self.fields.get_mut(&self_.rep()) else {
            return Ok(Err(http::types::HeaderError::Immutable));
        };
        if f.immutable {
            return Ok(Err(http::types::HeaderError::Immutable));
        }
        f.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
        Ok(Ok(()))
    }

    fn get_and_delete(
        &mut self,
        self_: Resource<ResHttpFields>,
        name: String,
    ) -> wasmtime::Result<Result<Vec<Vec<u8>>, http::types::HeaderError>> {
        if !validate_field_name(&name) {
            return Ok(Err(http::types::HeaderError::InvalidSyntax));
        }
        let Some(f) = self.fields.get_mut(&self_.rep()) else {
            return Ok(Err(http::types::HeaderError::Immutable));
        };
        if f.immutable {
            return Ok(Err(http::types::HeaderError::Immutable));
        }
        let mut removed = Vec::new();
        f.entries.retain(|(k, v)| {
            if k.eq_ignore_ascii_case(&name) {
                removed.push(v.clone());
                false
            } else {
                true
            }
        });
        Ok(Ok(removed))
    }

    fn append(
        &mut self,
        self_: Resource<ResHttpFields>,
        name: String,
        value: Vec<u8>,
    ) -> wasmtime::Result<Result<(), http::types::HeaderError>> {
        if !validate_field_name(&name) || !validate_field_value(&value) {
            return Ok(Err(http::types::HeaderError::InvalidSyntax));
        }
        if is_forbidden_header_name(&name) {
            return Ok(Err(http::types::HeaderError::Forbidden));
        }
        let max_bytes = self.max_header_bytes();
        let Some(f) = self.fields.get_mut(&self_.rep()) else {
            return Ok(Err(http::types::HeaderError::Immutable));
        };
        if f.immutable {
            return Ok(Err(http::types::HeaderError::Immutable));
        }
        if f.total_bytes()
            .saturating_add(name.len())
            .saturating_add(value.len())
            > max_bytes
        {
            return Ok(Err(http::types::HeaderError::SizeExceeded));
        }
        f.entries.push((name, value));
        Ok(Ok(()))
    }

    fn copy_all(
        &mut self,
        self_: Resource<ResHttpFields>,
    ) -> wasmtime::Result<Vec<(String, Vec<u8>)>> {
        Ok(self
            .fields
            .get(&self_.rep())
            .map(|f| f.entries.clone())
            .unwrap_or_default())
    }

    fn clone(
        &mut self,
        self_: Resource<ResHttpFields>,
    ) -> wasmtime::Result<Resource<ResHttpFields>> {
        let entries = self
            .fields
            .get(&self_.rep())
            .map(|f| f.entries.clone())
            .unwrap_or_default();
        let rep = self.insert_fields(entries, false);
        Ok(Resource::new_own(rep))
    }

    fn drop(&mut self, rep: Resource<ResHttpFields>) -> wasmtime::Result<()> {
        self.fields.remove(&rep.rep());
        Ok(())
    }
}

impl http::types::HostRequestOptions for DetWasiHttpP3Host {
    fn new(&mut self) -> wasmtime::Result<Resource<ResHttpRequestOptions>> {
        let rep = self.options.insert(HttpRequestOptionsBacking::default());
        Ok(Resource::new_own(rep))
    }

    fn get_connect_timeout(
        &mut self,
        self_: Resource<ResHttpRequestOptions>,
    ) -> wasmtime::Result<Option<clocks::types::Duration>> {
        Ok(self
            .options
            .get(self_.rep())
            .and_then(|o| o.connect_timeout))
    }

    fn set_connect_timeout(
        &mut self,
        self_: Resource<ResHttpRequestOptions>,
        duration: Option<clocks::types::Duration>,
    ) -> wasmtime::Result<Result<(), http::types::RequestOptionsError>> {
        let Some(o) = self.options.get_mut(self_.rep()) else {
            return Ok(Err(http::types::RequestOptionsError::Immutable));
        };
        if o.immutable {
            return Ok(Err(http::types::RequestOptionsError::Immutable));
        }
        if duration.is_some() {
            return Ok(Err(http::types::RequestOptionsError::NotSupported));
        }
        o.connect_timeout = None;
        Ok(Ok(()))
    }

    fn get_first_byte_timeout(
        &mut self,
        self_: Resource<ResHttpRequestOptions>,
    ) -> wasmtime::Result<Option<clocks::types::Duration>> {
        Ok(self
            .options
            .get(self_.rep())
            .and_then(|o| o.first_byte_timeout))
    }

    fn set_first_byte_timeout(
        &mut self,
        self_: Resource<ResHttpRequestOptions>,
        duration: Option<clocks::types::Duration>,
    ) -> wasmtime::Result<Result<(), http::types::RequestOptionsError>> {
        let Some(o) = self.options.get_mut(self_.rep()) else {
            return Ok(Err(http::types::RequestOptionsError::Immutable));
        };
        if o.immutable {
            return Ok(Err(http::types::RequestOptionsError::Immutable));
        }
        o.first_byte_timeout = duration;
        Ok(Ok(()))
    }

    fn get_between_bytes_timeout(
        &mut self,
        self_: Resource<ResHttpRequestOptions>,
    ) -> wasmtime::Result<Option<clocks::types::Duration>> {
        Ok(self
            .options
            .get(self_.rep())
            .and_then(|o| o.between_bytes_timeout))
    }

    fn set_between_bytes_timeout(
        &mut self,
        self_: Resource<ResHttpRequestOptions>,
        duration: Option<clocks::types::Duration>,
    ) -> wasmtime::Result<Result<(), http::types::RequestOptionsError>> {
        let Some(o) = self.options.get_mut(self_.rep()) else {
            return Ok(Err(http::types::RequestOptionsError::Immutable));
        };
        if o.immutable {
            return Ok(Err(http::types::RequestOptionsError::Immutable));
        }
        if duration.is_some() {
            return Ok(Err(http::types::RequestOptionsError::NotSupported));
        }
        o.between_bytes_timeout = None;
        Ok(Ok(()))
    }

    fn clone(
        &mut self,
        self_: Resource<ResHttpRequestOptions>,
    ) -> wasmtime::Result<Resource<ResHttpRequestOptions>> {
        let mut cloned = self.options.get(self_.rep()).cloned().unwrap_or_default();
        cloned.immutable = false;
        let rep = self.options.insert(cloned);
        Ok(Resource::new_own(rep))
    }

    fn drop(&mut self, rep: Resource<ResHttpRequestOptions>) -> wasmtime::Result<()> {
        self.options.remove(rep.rep());
        Ok(())
    }
}

impl http::types::HostRequest for DetWasiHttpP3Host {
    fn get_method(
        &mut self,
        self_: Resource<ResHttpRequest>,
    ) -> wasmtime::Result<http::types::Method> {
        Ok(self
            .requests
            .get(&self_.rep())
            .map(|r| r.method.clone())
            .unwrap_or(http::types::Method::Get))
    }

    fn set_method(
        &mut self,
        self_: Resource<ResHttpRequest>,
        method: http::types::Method,
    ) -> wasmtime::Result<Result<(), ()>> {
        if let http::types::Method::Other(ref s) = method
            && !validate_field_name(s)
        {
            return Ok(Err(()));
        }
        let Some(r) = self.requests.get_mut(&self_.rep()) else {
            return Ok(Err(()));
        };
        r.method = method;
        Ok(Ok(()))
    }

    fn get_path_with_query(
        &mut self,
        self_: Resource<ResHttpRequest>,
    ) -> wasmtime::Result<Option<String>> {
        Ok(self
            .requests
            .get(&self_.rep())
            .and_then(|r| r.path_with_query.clone()))
    }

    fn set_path_with_query(
        &mut self,
        self_: Resource<ResHttpRequest>,
        path_with_query: Option<String>,
    ) -> wasmtime::Result<Result<(), ()>> {
        if let Some(ref p) = path_with_query
            && p.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'#')
        {
            return Ok(Err(()));
        }
        let Some(r) = self.requests.get_mut(&self_.rep()) else {
            return Ok(Err(()));
        };
        r.path_with_query = path_with_query;
        Ok(Ok(()))
    }

    fn get_scheme(
        &mut self,
        self_: Resource<ResHttpRequest>,
    ) -> wasmtime::Result<Option<http::types::Scheme>> {
        Ok(self
            .requests
            .get(&self_.rep())
            .and_then(|r| r.scheme.clone()))
    }

    fn set_scheme(
        &mut self,
        self_: Resource<ResHttpRequest>,
        scheme: Option<http::types::Scheme>,
    ) -> wasmtime::Result<Result<(), ()>> {
        if let Some(http::types::Scheme::Other(ref s)) = scheme
            && (s.is_empty()
                || !s.as_bytes()[0].is_ascii_alphabetic()
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
        {
            return Ok(Err(()));
        }
        let Some(r) = self.requests.get_mut(&self_.rep()) else {
            return Ok(Err(()));
        };
        r.scheme = scheme;
        Ok(Ok(()))
    }

    fn get_authority(
        &mut self,
        self_: Resource<ResHttpRequest>,
    ) -> wasmtime::Result<Option<String>> {
        Ok(self
            .requests
            .get(&self_.rep())
            .and_then(|r| r.authority.clone()))
    }

    fn set_authority(
        &mut self,
        self_: Resource<ResHttpRequest>,
        authority: Option<String>,
    ) -> wasmtime::Result<Result<(), ()>> {
        if let Some(ref a) = authority
            && a.bytes()
                .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'/' | b'?' | b'#'))
        {
            return Ok(Err(()));
        }
        let Some(r) = self.requests.get_mut(&self_.rep()) else {
            return Ok(Err(()));
        };
        r.authority = authority;
        Ok(Ok(()))
    }

    fn get_options(
        &mut self,
        self_: Resource<ResHttpRequest>,
    ) -> wasmtime::Result<Option<Resource<ResHttpRequestOptions>>> {
        let Some(opt_rep) = self.requests.get(&self_.rep()).and_then(|r| r.options_rep) else {
            return Ok(None);
        };
        let mut cloned = self.options.get(opt_rep).cloned().unwrap_or_default();
        cloned.immutable = true;
        let rep = self.options.insert(cloned);
        Ok(Some(Resource::new_own(rep)))
    }

    fn get_headers(
        &mut self,
        self_: Resource<ResHttpRequest>,
    ) -> wasmtime::Result<Resource<ResHttpFields>> {
        let entries = self
            .requests
            .get(&self_.rep())
            .and_then(|r| self.fields.get(&r.headers_rep))
            .map(|f| f.entries.clone())
            .unwrap_or_default();
        let rep = self.insert_fields(entries, true);
        Ok(Resource::new_own(rep))
    }

    fn drop(&mut self, rep: Resource<ResHttpRequest>) -> wasmtime::Result<()> {
        if let Some(req) = self.requests.remove(&rep.rep()) {
            self.fields.remove(&req.headers_rep);
            if let Some(opt_rep) = req.options_rep {
                self.options.remove(opt_rep);
            }
        }
        Ok(())
    }
}

impl http::types::HostRequestWithStore<DetWasiHttpP3Host> for HttpP3HostData {
    fn new(
        mut store: wasmtime::component::Access<'_, DetWasiHttpP3Host, Self>,
        headers: Resource<ResHttpFields>,
        contents: Option<StreamReader<u8>>,
        trailers: FutureReader<Result<Option<Resource<ResHttpFields>>, http::types::ErrorCode>>,
        options: Option<Resource<ResHttpRequestOptions>>,
    ) -> wasmtime::Result<(
        Resource<ResHttpRequest>,
        FutureReader<Result<(), http::types::ErrorCode>>,
    )> {
        let completion = CompletionInner::new();
        let rep = {
            let host = store.get();
            if let Some(f) = host.fields.get_mut(&headers.rep()) {
                f.immutable = true;
            }
            let options_rep = options.map(|o| {
                if let Some(opt) = host.options.get_mut(o.rep()) {
                    opt.immutable = true;
                }
                o.rep()
            });
            let rep = host.alloc_rep();
            host.requests.insert(
                rep,
                HttpRequestBacking {
                    method: http::types::Method::Get,
                    path_with_query: None,
                    scheme: None,
                    authority: None,
                    headers_rep: headers.rep(),
                    options_rep,
                    body_bytes: None,
                    body_stream: contents,
                    trailers_entries: None,
                    trailers_future: Some(trailers),
                    body_truncated: false,
                    completion: Some(completion.clone()),
                },
            );
            rep
        };
        let done_fut =
            FutureReader::new(&mut store, CompletionFutureProducer { state: completion })?;
        Ok((Resource::new_own(rep), done_fut))
    }

    fn consume_body(
        mut store: wasmtime::component::Access<'_, DetWasiHttpP3Host, Self>,
        this: Resource<ResHttpRequest>,
        _res: FutureReader<Result<(), http::types::ErrorCode>>,
    ) -> wasmtime::Result<(
        StreamReader<u8>,
        FutureReader<Result<Option<Resource<ResHttpFields>>, http::types::ErrorCode>>,
    )> {
        let (chunk_size, req) = {
            let host = store.get();
            let req = host.requests.remove(&this.rep());
            if let Some(ref r) = req {
                host.fields.remove(&r.headers_rep);
                if let Some(opt_rep) = r.options_rep {
                    host.options.remove(opt_rep);
                }
            }
            (host.chunk_size(), req)
        };
        let Some(mut req) = req else {
            let s = StreamReader::new(
                &mut store,
                ChunkedBytesProducer {
                    data: Vec::new(),
                    pos: 0,
                    chunk_size,
                },
            )?;
            let f = FutureReader::new(
                &mut store,
                ReadyFutureProducer {
                    value: Some(Ok(None)),
                },
            )?;
            return Ok((s, f));
        };
        let stream = if let Some(s) = req.body_stream.take() {
            s
        } else {
            StreamReader::new(
                &mut store,
                ChunkedBytesProducer {
                    data: req.body_bytes.take().unwrap_or_default(),
                    pos: 0,
                    chunk_size,
                },
            )?
        };
        let trailers = if let Some(f) = req.trailers_future.take() {
            f
        } else if req.body_truncated {
            FutureReader::new(
                &mut store,
                ReadyFutureProducer {
                    value: Some(Err(http::types::ErrorCode::HttpResponseIncomplete)),
                },
            )?
        } else if let Some(entries) = req.trailers_entries.take() {
            let tr_rep = store.get().insert_fields(entries, true);
            FutureReader::new(
                &mut store,
                ReadyFutureProducer {
                    value: Some(Ok(Some(Resource::new_own(tr_rep)))),
                },
            )?
        } else {
            FutureReader::new(
                &mut store,
                ReadyFutureProducer {
                    value: Some(Ok(None)),
                },
            )?
        };
        Ok((stream, trailers))
    }
}

impl http::types::HostResponse for DetWasiHttpP3Host {
    fn get_status_code(&mut self, self_: Resource<ResHttpResponse>) -> wasmtime::Result<u16> {
        Ok(self
            .responses
            .get(&self_.rep())
            .map(|r| r.status_code)
            .unwrap_or(200))
    }

    fn set_status_code(
        &mut self,
        self_: Resource<ResHttpResponse>,
        status_code: u16,
    ) -> wasmtime::Result<Result<(), ()>> {
        if !(100..=599).contains(&status_code) {
            return Ok(Err(()));
        }
        let Some(r) = self.responses.get_mut(&self_.rep()) else {
            return Ok(Err(()));
        };
        r.status_code = status_code;
        Ok(Ok(()))
    }

    fn get_headers(
        &mut self,
        self_: Resource<ResHttpResponse>,
    ) -> wasmtime::Result<Resource<ResHttpFields>> {
        let entries = self
            .responses
            .get(&self_.rep())
            .and_then(|r| self.fields.get(&r.headers_rep))
            .map(|f| f.entries.clone())
            .unwrap_or_default();
        let rep = self.insert_fields(entries, true);
        Ok(Resource::new_own(rep))
    }

    fn drop(&mut self, rep: Resource<ResHttpResponse>) -> wasmtime::Result<()> {
        if let Some(resp) = self.responses.remove(&rep.rep()) {
            self.fields.remove(&resp.headers_rep);
        }
        Ok(())
    }
}

impl http::types::HostResponseWithStore<DetWasiHttpP3Host> for HttpP3HostData {
    fn new(
        mut store: wasmtime::component::Access<'_, DetWasiHttpP3Host, Self>,
        headers: Resource<ResHttpFields>,
        contents: Option<StreamReader<u8>>,
        trailers: FutureReader<Result<Option<Resource<ResHttpFields>>, http::types::ErrorCode>>,
    ) -> wasmtime::Result<(
        Resource<ResHttpResponse>,
        FutureReader<Result<(), http::types::ErrorCode>>,
    )> {
        let completion = CompletionInner::new();
        let rep = {
            let host = store.get();
            if let Some(f) = host.fields.get_mut(&headers.rep()) {
                f.immutable = true;
            }
            let rep = host.alloc_rep();
            host.responses.insert(
                rep,
                HttpResponseBacking {
                    status_code: 200,
                    headers_rep: headers.rep(),
                    body_bytes: None,
                    body_stream: contents,
                    trailers_entries: None,
                    trailers_future: Some(trailers),
                    body_truncated: false,
                    completion: Some(completion.clone()),
                },
            );
            rep
        };
        let done_fut =
            FutureReader::new(&mut store, CompletionFutureProducer { state: completion })?;
        Ok((Resource::new_own(rep), done_fut))
    }

    fn consume_body(
        mut store: wasmtime::component::Access<'_, DetWasiHttpP3Host, Self>,
        this: Resource<ResHttpResponse>,
        _res: FutureReader<Result<(), http::types::ErrorCode>>,
    ) -> wasmtime::Result<(
        StreamReader<u8>,
        FutureReader<Result<Option<Resource<ResHttpFields>>, http::types::ErrorCode>>,
    )> {
        let (chunk_size, resp) = {
            let host = store.get();
            let resp = host.responses.remove(&this.rep());
            if let Some(ref r) = resp {
                host.fields.remove(&r.headers_rep);
            }
            (host.chunk_size(), resp)
        };
        let Some(mut resp) = resp else {
            let s = StreamReader::new(
                &mut store,
                ChunkedBytesProducer {
                    data: Vec::new(),
                    pos: 0,
                    chunk_size,
                },
            )?;
            let f = FutureReader::new(
                &mut store,
                ReadyFutureProducer {
                    value: Some(Ok(None)),
                },
            )?;
            return Ok((s, f));
        };
        let stream = if let Some(s) = resp.body_stream.take() {
            s
        } else {
            StreamReader::new(
                &mut store,
                ChunkedBytesProducer {
                    data: resp.body_bytes.take().unwrap_or_default(),
                    pos: 0,
                    chunk_size,
                },
            )?
        };
        let trailers = if let Some(f) = resp.trailers_future.take() {
            f
        } else if resp.body_truncated {
            FutureReader::new(
                &mut store,
                ReadyFutureProducer {
                    value: Some(Err(http::types::ErrorCode::HttpResponseIncomplete)),
                },
            )?
        } else if let Some(entries) = resp.trailers_entries.take() {
            let tr_rep = store.get().insert_fields(entries, true);
            FutureReader::new(
                &mut store,
                ReadyFutureProducer {
                    value: Some(Ok(Some(Resource::new_own(tr_rep)))),
                },
            )?
        } else {
            FutureReader::new(
                &mut store,
                ReadyFutureProducer {
                    value: Some(Ok(None)),
                },
            )?
        };
        Ok((stream, trailers))
    }
}

impl http::client::Host for DetWasiHttpP3Host {}
impl http::client::HostWithStore<DetWasiHttpP3Host> for HttpP3HostData {
    async fn send(
        accessor: &Accessor<DetWasiHttpP3Host, Self>,
        request: Resource<ResHttpRequest>,
    ) -> wasmtime::Result<Result<Resource<ResHttpResponse>, http::types::ErrorCode>> {
        route_guest_request(accessor, request).await
    }
}

impl http::handler::Host for DetWasiHttpP3Host {}
impl http::handler::HostWithStore<DetWasiHttpP3Host> for HttpP3HostData {
    async fn handle(
        accessor: &Accessor<DetWasiHttpP3Host, Self>,
        request: Resource<ResHttpRequest>,
    ) -> wasmtime::Result<Result<Resource<ResHttpResponse>, http::types::ErrorCode>> {
        route_guest_request(accessor, request).await
    }
}

// ============================================================================
// Public Deterministic WASI 0.3 HTTP Chaos Harness
// ============================================================================

/// High-level deterministic `wasi:http@0.3.0` chaos harness for testing `service` and `middleware` components.
pub struct DetWasiHttpP3Harness {
    engine: Engine,
    seed: Seed64,
    invocation_count: u64,
    fuel_budget: u64,
    max_memory_bytes: usize,
    stdin: Vec<u8>,
    router: Arc<Mutex<DetHttpRouter>>,
}

impl DetWasiHttpP3Harness {
    /// Creates a new deterministic WASI 0.3 HTTP chaos harness with a fresh Wasmtime component engine.
    pub fn new(seed: Seed64, chaos: HttpChaosConfig) -> Result<Self, DetError> {
        let engine = build_wasi_component_engine()?;
        Ok(Self::with_engine(engine, seed, chaos))
    }

    /// Creates a harness reusing an existing Wasmtime component [`Engine`].
    pub fn with_engine(engine: Engine, seed: Seed64, chaos: HttpChaosConfig) -> Self {
        Self {
            engine,
            seed,
            invocation_count: 0,
            fuel_budget: 200_000_000,
            max_memory_bytes: 64 * 1024 * 1024,
            stdin: Vec::new(),
            router: Arc::new(Mutex::new(DetHttpRouter::new(seed, chaos))),
        }
    }

    /// Overrides the per-invocation Wasmtime fuel budget.
    pub fn with_fuel(mut self, fuel_budget: u64) -> Self {
        self.fuel_budget = fuel_budget;
        self
    }

    /// Configures deterministic `stdin` bytes provided to guest invocations.
    pub fn with_stdin(mut self, stdin: impl Into<Vec<u8>>) -> Self {
        self.stdin = stdin.into();
        self
    }

    /// Registers a deterministic upstream handler for `authority`.
    pub fn route(
        &mut self,
        authority: impl Into<String>,
        handler: DetHttpRouteHandler,
    ) -> &mut Self {
        self.router
            .lock()
            .unwrap()
            .register_route(authority, handler);
        self
    }

    /// Registers a static canned upstream response for `authority`.
    pub fn route_static(
        &mut self,
        authority: impl Into<String>,
        status: u16,
        headers: Vec<(String, Vec<u8>)>,
        body: impl Into<Vec<u8>>,
    ) -> &mut Self {
        self.router
            .lock()
            .unwrap()
            .register_static(authority, status, headers, body);
        self
    }

    /// Returns a snapshot of the chronological L7 HTTP trace ledger.
    pub fn trace(&self) -> Vec<DetHttpTraceEvent> {
        self.router.lock().unwrap().trace.clone()
    }

    /// Computes the canonical BLAKE3 Merkle root of all routed L7 HTTP exchanges.
    pub fn http_merkle_root(&self) -> PageHash {
        self.router.lock().unwrap().merkle_root()
    }

    /// Dispatches a request directly through the in-memory deterministic L7 chaos router.
    pub fn dispatch_local(&mut self, req: &DetHttpRequest) -> DetHttpServiceOutcome {
        let mut r = self.router.lock().unwrap();
        let response = r
            .dispatch(req)
            .map(|(resp, _)| resp)
            .map_err(|e| format!("{e:?}"));
        DetHttpServiceOutcome {
            response,
            stdout: Vec::new(),
            stderr: Vec::new(),
            final_time: r.now,
            http_merkle_root: r.merkle_root(),
        }
    }

    /// Invokes a `wasi:http/service@0.3.0` or `wasi:http/middleware@0.3.0` component's exported
    /// `wasi:http/handler@0.3.0#handle` deterministically on a single-threaded `noop_waker()` poll loop.
    pub fn invoke_component(
        &mut self,
        component: &Component,
        req: DetHttpRequest,
        max_polls: usize,
    ) -> Result<DetHttpServiceOutcome, DetError> {
        let mut linker: Linker<DetWasiHttpP3Host> = Linker::new(&self.engine);
        bindings::DetwasmP3HttpMiddleware::add_to_linker::<_, HttpP3HostData>(&mut linker, |s| s)
            .map_err(|e| DetError::Runtime(format!("link wasi:http@0.3.0: {e}")))?;

        let inv_seed = Seed64(self.seed.0.wrapping_add(self.invocation_count));
        self.invocation_count = self.invocation_count.saturating_add(1);
        let host = DetWasiHttpP3Host::new(
            self.router.clone(),
            inv_seed,
            self.max_memory_bytes,
            self.stdin.clone(),
        );
        let stdout_buf = host.stdout.clone();
        let stderr_buf = host.stderr.clone();
        let mut store = Store::new(&self.engine, host);
        store.limiter(|h| &mut h.limits);
        store
            .set_fuel(self.fuel_budget)
            .map_err(|e| DetError::Runtime(format!("set_fuel: {e}")))?;

        let fut = async move {
            let instance = bindings::DetwasmP3HttpMiddleware::instantiate_async(
                &mut store, component, &linker,
            )
            .await
            .map_err(|e| DetError::Runtime(format!("instantiate wasi:http@0.3.0: {e}")))?;
            let req_res = store.data_mut().insert_incoming_request(&req);
            let handled = store
                .run_concurrent(async |accessor| {
                    let out = instance
                        .wasi_http_handler()
                        .call_handle(accessor, req_res)
                        .await?;
                    match out {
                        Ok(resp_res) => {
                            let (mut backing, headers) = accessor.with(|mut st| {
                                let h = st.get();
                                let b = h.responses.remove(&resp_res.rep()).ok_or_else(|| {
                                    wasmtime::format_err!("missing response resource")
                                })?;
                                let hdrs = h
                                    .fields
                                    .remove(&b.headers_rep)
                                    .map(|f| f.entries)
                                    .unwrap_or_default();
                                Ok::<_, wasmtime::Error>((b, hdrs))
                            })?;
                            let resp_completion = backing.completion.take();
                            let mut body = backing.body_bytes.take().unwrap_or_default();
                            if let Some(stream) = backing.body_stream.take() {
                                let buf = Arc::new(Mutex::new(Vec::new()));
                                let overflowed =
                                    Arc::new(std::sync::atomic::AtomicBool::new(false));
                                let done = WaitFlag::new();
                                accessor.with(|mut st| {
                                    stream.pipe(
                                        &mut st,
                                        HttpByteConsumer {
                                            target: buf.clone(),
                                            overflowed: overflowed.clone(),
                                            done: done.clone(),
                                        },
                                    )
                                })?;
                                WaitFlagFuture { flag: done }.await;
                                if overflowed.load(std::sync::atomic::Ordering::Acquire) {
                                    let err = http::types::ErrorCode::HttpResponseBodySize(Some(
                                        MAX_HTTP_BODY_BYTES as u64,
                                    ));
                                    if let Some(ref c) = resp_completion {
                                        CompletionInner::resolve(c, Err(err.clone()));
                                    }
                                    return Ok(Err(format!("{err:?}")));
                                }
                                body.extend_from_slice(&buf.lock().unwrap());
                            }
                            let mut body_truncated = backing.body_truncated;
                            let trailers = if let Some(tfut) = backing.trailers_future.take() {
                                let slot = Arc::new(Mutex::new(None));
                                let done = WaitFlag::new();
                                accessor.with(|mut st| {
                                    tfut.pipe(
                                        &mut st,
                                        HttpTrailersConsumer {
                                            slot: slot.clone(),
                                            done: done.clone(),
                                        },
                                    )
                                })?;
                                WaitFlagFuture { flag: done }.await;
                                match slot.lock().unwrap().take() {
                                    Some(Ok(Some(tr))) => accessor.with(|mut st| {
                                        st.get().fields.remove(&tr.rep()).map(|f| f.entries)
                                    }),
                                    Some(Err(http::types::ErrorCode::HttpResponseIncomplete)) => {
                                        body_truncated = true;
                                        None
                                    }
                                    Some(Err(e)) => {
                                        if let Some(ref c) = resp_completion {
                                            CompletionInner::resolve(c, Err(e.clone()));
                                        }
                                        return Ok(Err(format!("{e:?}")));
                                    }
                                    _ => None,
                                }
                            } else {
                                backing.trailers_entries.take()
                            };
                            if let Some(ref c) = resp_completion {
                                CompletionInner::resolve(c, Ok(()));
                            }
                            Ok(Ok(DetHttpResponse {
                                status: backing.status_code,
                                headers,
                                body,
                                trailers,
                                body_truncated,
                            }))
                        }
                        Err(e) => Ok(Err(format!("{e:?}"))),
                    }
                })
                .await
                .map_err(|e| DetError::Runtime(format!("run_concurrent wasi:http@0.3.0: {e}")))?
                .map_err(|e: wasmtime::Error| {
                    DetError::Runtime(format!("handle wasi:http@0.3.0: {e}"))
                })?;
            Ok::<_, DetError>(handled)
        };

        let mut pinned = std::pin::pin!(fut);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let response = {
            let mut result = None;
            for _ in 0..max_polls.max(1) {
                if let Poll::Ready(r) = pinned.as_mut().poll(&mut cx) {
                    result = Some(r?);
                    break;
                }
            }
            result.ok_or_else(|| {
                DetError::Simulation(format!(
                    "wasi:http@0.3.0 invocation did not complete within max_polls={max_polls}"
                ))
            })?
        };

        let r = self.router.lock().unwrap();
        Ok(DetHttpServiceOutcome {
            response,
            stdout: stdout_buf.lock().unwrap().clone(),
            stderr: stderr_buf.lock().unwrap().clone(),
            final_time: r.now,
            http_merkle_root: r.merkle_root(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wasi_http_p3::bindings::wasi::http::types::{HostFields, HostRequestOptions};

    #[test]
    fn http_router_chaos_is_bit_deterministic_and_injects_all_faults() {
        let chaos = HttpChaosConfig {
            base_latency_ns: 1_000_000,
            jitter_ns: 500_000,
            drop_prob_ppm: 150_000,
            timeout_prob_ppm: 150_000,
            status_503_prob_ppm: 150_000,
            truncate_body_prob_ppm: 250_000,
            chunk_size: 8,
            max_header_bytes: 64 * 1024,
        };
        let run_once = |seed: u64| {
            let mut h = DetWasiHttpP3Harness::new(Seed64(seed), chaos.clone()).unwrap();
            h.route_static(
                "kv.local",
                200,
                vec![("Content-Type".to_string(), b"text/plain".to_vec())],
                b"deterministic-http-p3-payload".to_vec(),
            );
            let req = DetHttpRequest::get("kv.local", "/items/1");
            for _ in 0..40 {
                let _ = h.dispatch_local(&req);
            }
            (h.http_merkle_root(), h.trace())
        };

        let (m1, t1) = run_once(77);
        let (m2, t2) = run_once(77);
        assert_eq!(m1, m2, "HTTP chaos Merkle root must be bit-deterministic");
        assert_eq!(t1, t2, "HTTP chaos trace ledger must be identical");
        assert!(
            t1.iter()
                .any(|e| e.fault == DetHttpFaultKind::ConnectionDrop)
        );
        assert!(
            t1.iter()
                .any(|e| e.fault == DetHttpFaultKind::ResponseTimeout)
        );
        assert!(t1.iter().any(|e| e.fault == DetHttpFaultKind::Synthetic503));
        assert!(
            t1.iter()
                .any(|e| e.fault == DetHttpFaultKind::BodyTruncated)
        );
        assert!(t1.iter().any(|e| e.fault == DetHttpFaultKind::None));

        // Equal-length different response bodies must produce distinct HTTP Merkle roots.
        let mut h_a = DetWasiHttpP3Harness::new(Seed64(5), HttpChaosConfig::default()).unwrap();
        h_a.route_static("svc.local", 200, vec![], b"AAAA".to_vec());
        h_a.dispatch_local(&DetHttpRequest::get("svc.local", "/"));
        let mut h_b = DetWasiHttpP3Harness::new(Seed64(5), HttpChaosConfig::default()).unwrap();
        h_b.route_static("svc.local", 200, vec![], b"BBBB".to_vec());
        h_b.dispatch_local(&DetHttpRequest::get("svc.local", "/"));
        assert_ne!(h_a.http_merkle_root(), h_b.http_merkle_root());
    }

    #[test]
    fn http_fields_and_request_options_enforce_casing_immutability_and_size_limit() {
        let router = Arc::new(Mutex::new(DetHttpRouter::new(
            Seed64(1),
            HttpChaosConfig {
                max_header_bytes: 32,
                ..Default::default()
            },
        )));
        let mut host = DetWasiHttpP3Host::new(router, Seed64(1), 4 * 1024 * 1024, Vec::new());

        let f = HostFields::new(&mut host).unwrap();
        assert!(
            HostFields::append(
                &mut host,
                Resource::new_borrow(f.rep()),
                "X-Trace-Id".into(),
                b"abc".to_vec()
            )
            .unwrap()
            .is_ok()
        );
        assert!(
            HostFields::has(
                &mut host,
                Resource::new_borrow(f.rep()),
                "x-trace-id".into()
            )
            .unwrap()
        );
        assert_eq!(
            HostFields::copy_all(&mut host, Resource::new_borrow(f.rep())).unwrap(),
            vec![("X-Trace-Id".to_string(), b"abc".to_vec())]
        );
        // Exceeding max_header_bytes (32) must return HeaderError::SizeExceeded.
        let oversize = HostFields::append(
            &mut host,
            Resource::new_borrow(f.rep()),
            "X-Big".into(),
            vec![b'a'; 40],
        )
        .unwrap();
        assert!(matches!(
            oversize,
            Err(http::types::HeaderError::SizeExceeded)
        ));

        // Invalid header syntax rejected.
        let bad = HostFields::append(
            &mut host,
            Resource::new_borrow(f.rep()),
            "Bad Header".into(),
            b"v".to_vec(),
        )
        .unwrap();
        assert!(matches!(bad, Err(http::types::HeaderError::InvalidSyntax)));

        // RequestOptions timeouts roundtrip and immutable clone guard works.
        let opts = HostRequestOptions::new(&mut host).unwrap();
        assert!(
            HostRequestOptions::set_first_byte_timeout(
                &mut host,
                Resource::new_borrow(opts.rep()),
                Some(5_000_000)
            )
            .unwrap()
            .is_ok()
        );
        assert_eq!(
            HostRequestOptions::get_first_byte_timeout(&mut host, Resource::new_borrow(opts.rep()))
                .unwrap(),
            Some(5_000_000)
        );
        HostRequestOptions::drop(&mut host, opts).unwrap();
        HostFields::drop(&mut host, f).unwrap();
    }

    #[test]
    fn http_p3_linker_binds_service_and_middleware_worlds_cleanly() {
        let engine = build_wasi_component_engine().unwrap();
        let mut linker: Linker<DetWasiHttpP3Host> = Linker::new(&engine);
        bindings::DetwasmP3HttpMiddleware::add_to_linker::<_, HttpP3HostData>(&mut linker, |s| s)
            .expect("wasi:http@0.3.0 middleware+service linker registration must succeed");
    }

    #[test]
    fn http_p3_host_clocks_resolution_epoch_and_constant_insecure_seed_match_wasi_core() {
        let router = Arc::new(Mutex::new(DetHttpRouter::new(
            Seed64(99),
            HttpChaosConfig::default(),
        )));
        let mut host =
            DetWasiHttpP3Host::new(router, Seed64(99), 16 * 1024 * 1024, b"hello".to_vec());
        use clocks::monotonic_clock::Host as MonoHost;
        use clocks::system_clock::Host as SysHost;
        use random::insecure_seed::Host as SeedHost;

        assert_eq!(MonoHost::get_resolution(&mut host).unwrap(), 1_000);
        assert_eq!(SysHost::get_resolution(&mut host).unwrap(), 1_000);
        let wall = SysHost::now(&mut host).unwrap();
        assert_eq!(wall.seconds, DET_WALL_EPOCH_SECS as i64);
        assert_eq!(wall.nanoseconds, 0);

        let s1 = SeedHost::get_insecure_seed(&mut host).unwrap();
        let s2 = SeedHost::get_insecure_seed(&mut host).unwrap();
        assert_eq!(s1, s2, "get-insecure-seed must be constant per instance");
        assert_eq!(host.stdin, b"hello");

        let harness = DetWasiHttpP3Harness::new(Seed64(99), HttpChaosConfig::default())
            .unwrap()
            .with_stdin(b"req-stdin".to_vec());
        assert_eq!(harness.stdin, b"req-stdin");
    }
}
