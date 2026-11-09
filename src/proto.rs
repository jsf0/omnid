//! JSON-lines protocol over the Unix domain socket. One request line in,
//! one response line out, connection closed.

use serde_json::Value;
use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;

use crate::sys;

/// Cap on one client request line (audit M4): configs are kilobytes;
/// 4 MiB is orders of magnitude beyond any legitimate request and
/// bounds what a client can make the daemon allocate.
const MAX_REQUEST: usize = 4 << 20; // 4 MiB

pub fn read_msg(stream: &UnixStream) -> Result<Value, String> {
    // Audit M4: a connected-but-silent client must not hang the
    // handler thread forever (the daemon sets a socket timeout for
    // us), and an endless line must not OOM it.
    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| format!("clone stream: {}", e))?,
    );
    let line = sys::read_line_capped(&mut reader, MAX_REQUEST)
        .map_err(|e| format!("read request: {}", e))?;
    if line.trim().is_empty() {
        return Err("empty request".to_string());
    }
    serde_json::from_str(line.trim()).map_err(|e| format!("bad request json: {}", e))
}

pub fn write_msg(stream: &mut UnixStream, v: &Value) -> Result<(), String> {
    stream
        .write_all(v.to_string().as_bytes())
        .map_err(|e| format!("write response: {}", e))?;
    stream
        .write_all(b"\n")
        .map_err(|e| format!("write newline: {}", e))?;
    stream.flush().map_err(|e| format!("flush: {}", e))
}
