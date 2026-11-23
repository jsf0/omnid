//! omnid-gnmi — the gNMI northbound gateway (v0.13.5).
//!
//! A SEPARATE process from the pledged daemon, on purpose: the gRPC
//! stack (tonic/tokio) is far too fat — and its network listener too
//! exposed — to live inside omnidd. The gateway:
//!
//!   * speaks the canonical openconfig/gnmi proto (Capabilities/Get/
//!     Set/Subscribe), vendored bindings, JSON encoding;
//!   * talks to the daemon over the root-only control socket — the
//!     same one-request-per-connection JSON protocol the CLI uses;
//!   * pledges itself ("stdio unix inet proc") and unveils only the
//!     control socket: it reads NO files, every datum comes from a
//!     daemon op (the daemon redacts embedded secret values in
//!     reads by construction);
//!   * binds 127.0.0.1:57400 by default — remote automation reaches
//!     it through `ssh -L` (the OpenBSD answer), or an explicit
//!     --listen with the operator's own risk assessment (use the
//!     SSH tunnel; the v1 surface is plaintext).
//!
//! The schema is the omnid-native path tree (gNMI paths are
//! vendor-defined; we do not pretend to be OpenConfig-complete):
//!
//!   Get:       /config /candidate /status /log[/N] /history /audit
//!              (and / or /* for the full snapshot)
//!   Set:       replace|update /config <toml-text>  ->
//!             load candidate + commit --confirm N (the push lands
//!             with omnid's native revert-on-lockout safety: unless
//!             confirmed within N seconds, it rolls back)
//!   Subscribe: /events (the structured event log, streamed),
//!             or any Get path in ONCE/STREAM/POLL modes (STREAM
//!             re-samples at the subscription's sample interval).
//!
//! The Set→commit-confirm mapping is the reason this gateway exists:
//! network automation's killer feature is revert-on-lockout, and
//! omnid already owns that machinery — the gateway just wires gNMI
//! onto it.

mod proto;

use proto::gnmi as pb;
use proto::gnmi::g_nmi_server::{GNmi, GNmiServer};
use serde_json::{json, Value};
#[allow(unused_imports)]
use std::os::unix::io::AsRawFd;
use std::pin::Pin;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tonic::transport::Server;

const SOCK: &str = "/var/omnid/sock";
const DEFAULT_LISTEN: &str = "127.0.0.1:57400";

struct GnmiService {
    confirm_secs: u64,
    /// v0.14.0 (pentest finding, CRITICAL): the gateway runs as root
    /// and the v0.13.5 surface had NO client authentication — any
    /// local user could push config through it (live-proven: a probe
    /// user's unauthenticated Set changed the committed config and
    /// created an interface). Every RPC now requires the gateway
    /// token, supplied as gRPC metadata either `authorization:
    /// Bearer <token>` or username `omnid` + password `<token>`
    /// (gnmic's flags).
    token: String,
}

/// Constant-time comparison (no early-exit byte leaks).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut x = 0u8;
    for (i, j) in a.iter().zip(b.iter()) {
        x |= i ^ j;
    }
    x == 0
}

fn check_auth(meta: &tonic::metadata::MetadataMap, token: &str) -> Result<(), Status> {
    let ok = meta
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|v| ct_eq(v.as_bytes(), token.as_bytes()))
        .unwrap_or(false)
        || meta
            .get("username")
            .and_then(|v| v.to_str().ok())
            .map(|u| u == "omnid")
            .unwrap_or(false)
            && meta
                .get("password")
                .and_then(|v| v.to_str().ok())
                .map(|p| ct_eq(p.as_bytes(), token.as_bytes()))
                .unwrap_or(false);
    if ok {
        Ok(())
    } else {
        Err(Status::permission_denied(
            "missing or invalid gateway token (metadata: authorization: Bearer <token>, or username omnid + password <token>)",
        ))
    }
}

/// One request/response exchange with the daemon (blocking; the
/// gateway runs these inside tokio's blocking pool). Same protocol as
/// the CLI: one JSON line in, one JSON line out, over the root-only
/// socket. Helpers are INLINED (the gateway deliberately does not
/// link the daemon crate — it needs three functions, not the whole
/// model/adapter surface).
fn daemon_op(req: Value) -> Result<Value, Status> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixStream;
    let mut s = UnixStream::connect(SOCK)
        .map_err(|e| Status::unavailable(format!("daemon not reachable at {SOCK}: {e} — is omnidd running?")))?;
    sock_timeouts(&s, 35);
    s.write_all(format!("{req}\n").as_bytes())
        .map_err(|e| Status::internal(format!("write: {e}")))?;
    let _ = s.flush();
    let mut reader = BufReader::new(s);
    let mut line = String::new();
    let mut n = 0usize;
    // read_line_capped: bounded patience + bounded memory
    loop {
        let mut buf = [0u8; 4096];
        let got = reader.read(&mut buf).map_err(|e| Status::internal(format!("read: {e}")))?;
        if got == 0 {
            break;
        }
        n += got;
        if n > (16 << 20) {
            return Err(Status::resource_exhausted("daemon response exceeds 16 MiB"));
        }
        let had_nl = buf[..got].contains(&b'\n');
        line.push_str(&String::from_utf8_lossy(&buf[..got]));
        if had_nl {
            break;
        }
    }
    let line = line.split('\n').next().unwrap_or("").to_string();
    serde_json::from_str(line.trim())
        .map_err(|e| Status::internal(format!("bad daemon response: {e}")))
}

fn sock_timeouts(s: &std::os::unix::net::UnixStream, secs: u64) {
    let tv = libc::timeval {
        tv_sec: secs as libc::time_t,
        tv_usec: 0,
    };
    let sz = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    unsafe {
        libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void, sz);
        libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDTIMEO, &tv as *const _ as *const libc::c_void, sz);
    }
}

#[allow(dead_code)]
fn gateway_log(level: i32, msg: &str) {
    #[cfg(target_os = "openbsd")]
    unsafe {
        let ident = b"omnid-gnmi\0".as_ptr() as *const libc::c_char;
        libc::openlog(ident, libc::LOG_PID, libc::LOG_DAEMON);
        let m = std::ffi::CString::new(msg.replace('\0', " ")).unwrap_or_default();
        libc::syslog(level, m.as_ptr());
        libc::closelog();
    }
    #[cfg(not(target_os = "openbsd"))]
    {
        let tag = match level { l if l <= 2 => "CRIT", 3 => "ERR", 4 => "WARN", 6 => "INFO", _ => "NOTE" };
        let _ = tag;
        eprintln!("omnid-gnmi: {msg}");
    }
}

/// Path of a gNMI request as plain elements.
fn path_elems(p: &Option<pb::Path>) -> Vec<String> {
    match p {
        None => vec![],
        Some(p) => {
            if !p.elem.is_empty() {
                p.elem.iter().map(|e| e.name.clone()).collect()
            } else {
                p.element.iter().map(|s| s.to_string()).collect()
            }
        }
    }
}

fn ok_daemon(resp: Result<Value, Status>) -> Result<Value, Status> {
    let resp = resp?;
    if resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        Ok(resp)
    } else {
        Err(Status::failed_precondition(format!(
            "daemon op failed: {}",
            resp.get("detail").and_then(|v| v.as_str()).unwrap_or("?")
        )))
    }
}

/// Resolve one path to (path, JSON value) for Get.
fn resolve_path(elems: &[String], confirm_secs_hint: u64) -> Result<(Vec<String>, Value), Status> {
    const VALID: &str = "valid paths: /config /candidate /status /log[/N] /history /audit";
    let elems = elems.iter().map(|s| s.trim_matches('/').to_string()).collect::<Vec<_>>();
    let elems: Vec<String> = elems.into_iter().filter(|s| !s.is_empty() && s != "*").collect();
    match elems.first().map(|s| s.as_str()) {
        None => {
            // full snapshot
            let conf = ok_daemon(daemon_op(json!({"op": "config"})))?;
            let status = ok_daemon(daemon_op(json!({"op": "status"})))?;
            let log = ok_daemon(daemon_op(json!({"op": "log", "n": 10})))?;
            let _ = confirm_secs_hint;
            Ok((
                vec![],
                json!({"config": conf["committed"], "candidate": conf["candidate"],
                       "status": status, "log": log["lines"]}),
            ))
        }
        Some("config") | Some("candidate") => {
            let which = elems[0].as_str();
            let conf = ok_daemon(daemon_op(json!({"op": "config"})))?;
            Ok((vec![which.to_string()], conf[which].clone()))
        }
        Some("status") => {
            let v = ok_daemon(daemon_op(json!({"op": "status"})))?;
            Ok((vec!["status".into()], v))
        }
        Some("log") => {
            let n: u64 = elems.get(1).and_then(|s| s.parse().ok()).unwrap_or(25);
            let v = ok_daemon(daemon_op(json!({"op": "log", "n": n})))?;
            Ok((vec!["log".into()], v["lines"].clone()))
        }
        Some("history") => {
            let v = ok_daemon(daemon_op(json!({"op": "history"})))?;
            Ok((vec!["history".into()], v))
        }
        Some("audit") => {
            let v = ok_daemon(daemon_op(json!({"op": "audit"})))?;
            Ok((vec!["audit".into()], v))
        }
        Some(other) => Err(Status::not_found(format!(
            "unknown path /{other} ({VALID})"
        ))),
        None => unreachable!(),
    }
}

fn typed_json(v: Value) -> Option<pb::TypedValue> {
    Some(pb::TypedValue {
        value: Some(pb::typed_value::Value::JsonIetfVal(v.to_string().into_bytes())),
    })
}

fn update(path: Vec<String>, val: Value) -> pb::Update {
    pb::Update {
        path: Some(pb::Path {
            elem: path
                .into_iter()
                .map(|name| pb::PathElem { name, key: Default::default() })
                .collect(),
            ..Default::default()
        }),
        val: typed_json(val),
        ..Default::default()
    }
}

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

fn as_string(u: &pb::Update) -> Result<String, Status> {
    let v = u
        .val
        .as_ref()
        .and_then(|t| t.value.as_ref())
        .ok_or_else(|| Status::invalid_argument("update needs a value"))?;
    Ok(match v {
        pb::typed_value::Value::StringVal(s) => s.clone(),
        // gnmic's --update-file sends the file content JSON-ENCODED
        // (the whole document as one JSON string): unwrap that one
        // level so the daemon receives the raw TOML. A document that
        // is not a JSON string passes through untouched.
        pb::typed_value::Value::JsonVal(b) | pb::typed_value::Value::JsonIetfVal(b) => {
            let s = String::from_utf8_lossy(b).to_string();
            match serde_json::from_str::<Value>(&s) {
                Ok(Value::String(inner)) => inner,
                _ => s,
            }
        }
        pb::typed_value::Value::BytesVal(b) => String::from_utf8_lossy(b).to_string(),
        pb::typed_value::Value::AsciiVal(s) => s.clone(),
        other => return Err(Status::invalid_argument(format!("config value must be text (got {other:?})"))),
    })
}

#[tonic::async_trait]
impl GNmi for GnmiService {
    async fn capabilities(
        &self,
        request: Request<pb::CapabilityRequest>,
    ) -> Result<Response<pb::CapabilityResponse>, Status> {
        check_auth(request.metadata(), &self.token)?;
        Ok(Response::new(pb::CapabilityResponse {
            supported_models: vec![pb::ModelData {
                name: "omnid".into(),
                organization: "omnid".into(),
                version: env!("CARGO_PKG_VERSION").into(),
            }],
            supported_encodings: vec![pb::Encoding::Json as i32, pb::Encoding::JsonIetf as i32],
            g_nmi_version: "0.8.0".into(),
            extension: vec![],
        }))
    }

    async fn get(&self, request: Request<pb::GetRequest>) -> Result<Response<pb::GetResponse>, Status> {
        check_auth(request.metadata(), &self.token)?;
        let req = request.into_inner();
        if req.path.is_empty() {
            return Err(Status::invalid_argument("Get needs at least one path"));
        }
        let mut updates = Vec::new();
        for p in &req.path {
            let elems = path_elems(&Some(p.clone()));
            let (path, val) = resolve_path(&elems, self.confirm_secs)?;
            updates.push(update(path, val));
        }
        Ok(Response::new(pb::GetResponse {
            notification: vec![pb::Notification {
                timestamp: now_ns(),
                prefix: None,
                update: updates,
                delete: vec![],
                atomic: false,
            }],
            error: None,
            extension: vec![],
        }))
    }

    async fn set(&self, request: Request<pb::SetRequest>) -> Result<Response<pb::SetResponse>, Status> {
        check_auth(request.metadata(), &self.token)?;
        let req = request.into_inner();
        let all_updates = req.update.iter().chain(req.replace.iter());
        if !req.delete.is_empty() {
            return Err(Status::unimplemented(
                "delete is not supported; push a full config that omits the section (managed-subset semantics)",
            ));
        }
        let mut results = Vec::new();
        for u in all_updates {
            let elems = path_elems(&u.path);
            if elems.first().map(|s| s.as_str()) != Some("config") || elems.len() != 1 {
                return Err(Status::unimplemented(
                    "Set supports replace/update of /config only (full-candidate semantics)",
                ));
            }
            let content = as_string(u)?;
            // load: adopt as candidate (validated, NOT applied)
            let ld = ok_daemon(daemon_op(json!({"op": "load", "content": content})))?;
            let _ = ld;
            // commit WITH commit-confirm: the pushed config auto-reverts
            // in N seconds unless confirmed — omnid's native
            // revert-on-lockout, which is the entire point of pushing
            // network config programmatically.
            let cm = ok_daemon(daemon_op(json!({
                "op": "commit", "confirm_secs": self.confirm_secs,
                "comment": "gNMI Set push"
            })))?;
            results.push(pb::UpdateResult {
                path: u.path.clone(),
                op: if req.update.contains(u) {
                    pb::update_result::Operation::Update as i32
                } else {
                    pb::update_result::Operation::Replace as i32
                },
                ..Default::default()
            });
            println!(
                "gnmi set -> committed seq {} confirm {}s",
                cm.get("seq").and_then(|v| v.as_u64()).unwrap_or(0),
                self.confirm_secs
            );
        }
        Ok(Response::new(pb::SetResponse {
            prefix: None,
            response: results,
            message: None,
            timestamp: now_ns(),
            extension: vec![],
        }))
    }

    type SubscribeStream =
        Pin<Box<dyn futures_core::Stream<Item = Result<pb::SubscribeResponse, Status>> + Send>>;

    async fn subscribe(
        &self,
        request: Request<tonic::Streaming<pb::SubscribeRequest>>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        // the canonical gNMI Subscribe takes a REQUEST STREAM; the
        // first message carries the SubscriptionList (poll triggers
        // arrive as later messages, ignored in v1).
        check_auth(request.metadata(), &self.token)?;
        let mut stream = request.into_inner();
        let req = stream
            .message()
            .await
            .map_err(|e| Status::internal(format!("{e}")))?
            .ok_or_else(|| Status::invalid_argument("subscription message required"))?;
        let sub = match req.request {
            Some(pb::subscribe_request::Request::Subscribe(sl)) => sl,
            Some(pb::subscribe_request::Request::Poll(_)) => {
                return Err(Status::unimplemented("poll triggers: use ONCE mode subscriptions"))
            }
            None => return Err(Status::invalid_argument("subscription required")),
        };
        let mode = pb::subscription_list::Mode::try_from(sub.mode)
            .unwrap_or(pb::subscription_list::Mode::Once);
        // v1: the event stream subscription, plus re-sampled paths
        let wants_events = sub.subscription.is_empty()
            || sub
                .subscription
                .iter()
                .any(|s| path_elems(&s.path).first().map(|s| s.as_str()) == Some("events"));
        let confirm_secs = self.confirm_secs;
        let sample_paths: Vec<Vec<String>> = sub
            .subscription
            .iter()
            .filter(|s| {
                !wants_events
                    || path_elems(&s.path).first().map(|s| s.as_str()) != Some("events")
            })
            .map(|s| path_elems(&s.path))
            .collect();
        let sample_ns = sub
            .subscription
            .first()
            .map(|s| s.sample_interval)
            .unwrap_or(10_000_000_000u64); // 10s default

        let (tx, rx) = tokio::sync::mpsc::channel::<Result<pb::SubscribeResponse, Status>>(64);
        tokio::spawn(async move {
            // initial snapshot for any non-events paths
            for p in &sample_paths {
                match tokio::task::spawn_blocking({
                    let p = p.clone();
                    move || resolve_path(&p, confirm_secs)
                })
                .await
                {
                    Ok(Ok((path, val))) => {
                        let _ = tx
                            .send(Ok(pb::SubscribeResponse {
                                response: Some(pb::subscribe_response::Response::Update(
                                    pb::Notification {
                                        timestamp: now_ns(),
                                        prefix: None,
                                        update: vec![update(path, val)],
                                        delete: vec![],
                                        atomic: false,
                                    },
                                )),
                            extension: vec![],
                            }))
                            .await;
                    }
                    Ok(Err(e)) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                    Err(e) => {
                        let _ = tx.send(Err(Status::internal(format!("{e}")))).await;
                        return;
                    }
                }
            }
            if !wants_events && mode == pb::subscription_list::Mode::Once {
                let _ = tx
                    .send(Ok(pb::SubscribeResponse {
                        response: Some(pb::subscribe_response::Response::SyncResponse(true)),
                    extension: vec![],
                    }))
                    .await;
                return;
            }
            let _ = tx
                .send(Ok(pb::SubscribeResponse {
                    response: Some(pb::subscribe_response::Response::SyncResponse(true)),
                extension: vec![],
                }))
                .await;
            // the streaming loop: events (1s poll) + sampled paths
            let mut seen: std::collections::HashSet<String> = Default::default();
            let mut last_sample = std::time::Instant::now() - std::time::Duration::from_nanos(sample_ns.max(1));
            loop {
                if wants_events {
                    if let Ok(v) = tokio::task::spawn_blocking(|| {
                        daemon_op(json!({"op": "log", "n": 40, "min_sev": "debug"}))
                    })
                    .await
                    {
                        if let Ok(v) = v {
                            if let Some(lines) = v.get("lines").and_then(|l| l.as_array()) {
                                for l in lines {
                                    if let Some(s) = l.as_str() {
                                        if seen.insert(s.to_string()) && !s.is_empty() {
                                            let _ = tx
                                                .send(Ok(pb::SubscribeResponse {
                                                    response: Some(
                                                        pb::subscribe_response::Response::Update(
                                                            pb::Notification {
                                                                timestamp: now_ns(),
                                                                prefix: None,
                                                                update: vec![update(
                                                                    vec!["events".into()],
                                                                    json!(s),
                                                                )],
                                                                delete: vec![],
                                                                atomic: false,
                                                            },
                                                        ),
                                                    ),
                                                extension: vec![],
                                                }))
                                                .await;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if !sample_paths.is_empty() && last_sample.elapsed().as_nanos() as u64 >= sample_ns {
                    last_sample = std::time::Instant::now();
                    for p in &sample_paths {
                        if let Ok(Ok((path, val))) = tokio::task::spawn_blocking({
                            let p = p.clone();
                            move || resolve_path(&p, confirm_secs)
                        })
                        .await
                        {
                            let _ = tx
                                .send(Ok(pb::SubscribeResponse {
                                    response: Some(pb::subscribe_response::Response::Update(
                                        pb::Notification {
                                            timestamp: now_ns(),
                                            prefix: None,
                                            update: vec![update(path, val)],
                                            delete: vec![],
                                            atomic: false,
                                        },
                                    )),
                                extension: vec![],
                                }))
                                .await;
                        }
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

const TOKEN_FILE: &str = "/var/omnid/gnmi-token";

fn usage() {
    eprintln!(
        "omnid-gnmi — the gNMI northbound gateway\n\
         usage: omnid-gnmi [--listen ADDR:PORT] [--confirm-secs N] [--auth-file PATH]\n\n\
         --listen       bind address (default {DEFAULT_LISTEN}; REMOTE binds are\n\
                        plaintext v1 — use an SSH tunnel instead)\n\
         --confirm-secs commit-confirm window for Set pushes (default 300)\n\
         --auth-file    gateway token file (default {TOKEN_FILE}). REQUIRED to serve:\n\
                        the gateway runs as root and every RPC must present the\n\
                        token (authorization: Bearer, or username omnid + password)\n\
         \n\
         pledge: stdio unix inet proc rpath; unveil: the control socket + the\n\
         token file (read once at startup)"
    );
}

/// Read the gateway token from a root-owned 0600 regular file. The
/// token NEVER travels in argv (ps(1) exposes argv to every local
/// user).
fn load_token(path: &str) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::symlink_metadata(path)
        .map_err(|e| format!("auth: token file {path}: {e} (create with: umask 077; openssl rand -base64 32 > {path})"))?;
    if !md.is_file() {
        return Err(format!("auth: {path} is not a regular file"));
    }
    if md.mode() & 0o077 != 0 {
        return Err(format!(
            "auth: {path} must be mode 0600 (got {:o}) — a group/world-readable token file hands the root control plane to everyone",
            md.mode() & 0o777
        ));
    }
    if md.uid() != 0 {
        return Err(format!("auth: {path} must be root-owned (got uid {})", md.uid()));
    }
    let mut s = std::fs::read_to_string(path)
        .map_err(|e| format!("auth: read {path}: {e}"))?;
    // the token lives in the gateway's memory thereafter; trim the
    // file's trailing newline
    s = s.trim().to_string();
    if s.len() < 16 || s.len() > 256 {
        return Err(format!("auth: {path} must hold 16..=256 chars (got {})", s.len()));
    }
    Ok(s)
}

fn main() {
    let mut listen = DEFAULT_LISTEN.to_string();
    let mut confirm_secs: u64 = 300;
    let mut auth_file = TOKEN_FILE.to_string();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--listen" | "-l" => {
                listen = args.next().unwrap_or_else(|| {
                    usage();
                    std::process::exit(2);
                })
            }
            "--confirm-secs" => {
                confirm_secs = args.next().and_then(|s| s.parse().ok()).unwrap_or_else(|| {
                    usage();
                    std::process::exit(2);
                })
            }
            "--auth-file" => {
                auth_file = args.next().unwrap_or_else(|| {
                    usage();
                    std::process::exit(2);
                })
            }
            _ => {
                usage();
                std::process::exit(2);
            }
        }
    }
    // v0.14.0 (pentest finding): NO TOKEN, NO SERVICE. The gateway is
    // a root process speaking to the control plane; without client
    // auth it is a root-equivalent bypass of the daemon's two-gate
    // socket auth (a probe user's unauthenticated Set changed the
    // committed config — live-proven before this check existed).
    let token = match load_token(&auth_file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("omnid-gnmi: REFUSING TO SERVE: {e}");
            std::process::exit(2);
        }
    };
    if listen.starts_with("127.0.0.1") || listen.starts_with("localhost") {
        // localhost: plaintext v1 is acceptable
    } else {
        eprintln!(
            "omnid-gnmi: WARNING: binding a non-localhost address with the v1\n\
             plaintext surface — remote access belongs behind an SSH tunnel\n\
             (ssh -L 57400:127.0.0.1:57400) until TLS ships."
        );
    }
    // Hardening: the gateway reads NO files — every datum comes from a
    // daemon op — and connects only to the control socket.
    #[cfg(target_os = "openbsd")]
    unsafe {
        libc::unveil(SOCK.as_ptr() as *const libc::c_char, b"rw\0".as_ptr() as *const libc::c_char);
        libc::unveil(auth_file.as_ptr() as *const libc::c_char, b"r\0".as_ptr() as *const libc::c_char);
        libc::unveil(std::ptr::null(), b"rw\0".as_ptr() as *const libc::c_char);
        libc::pledge(b"stdio unix inet proc rpath\0".as_ptr() as *const libc::c_char, std::ptr::null());
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async move {
        let svc = GnmiService { confirm_secs, token };
        let addr: std::net::SocketAddr = listen.parse().unwrap_or_else(|_| {
            eprintln!("omnid-gnmi: bad --listen {listen}");
            std::process::exit(2);
        });
        println!("omnid-gnmi listening on {addr} (confirm {confirm_secs}s, token-auth required)");
        gateway_log(6, &format!("gnmi gateway: listening on {addr} (token auth required)"));
        // v1.0.3 (pentest finding): 57400 is in the UNPRIVILEGED bind
        // range — live-proven that a local user who grabs the port
        // while the gateway is down receives operator automation's
        // bearer token (the SSH tunnel lands on this same port), and
        // a plain panic under rc discards the reason. Name the
        // impersonation vector in the refusal.
        if let Err(e) = Server::builder()
            .add_service(GNmiServer::new(svc))
            .serve(addr)
            .await
        {
            eprintln!(
                "omnid-gnmi: REFUSING TO SERVE: cannot bind {addr} ({e}). If the address \
                 is in use and you did not start another gateway, A LOCAL USER MAY BE \
                 IMPERSONATING IT and harvesting automation tokens: investigate, then \
                 rotate /var/omnid/gnmi-token."
            );
            gateway_log(3, &format!("gnmi gateway: bind {addr} failed: {e}"));
            std::process::exit(2);
        }
    });
}
