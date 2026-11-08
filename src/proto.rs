//! JSON-lines protocol over the Unix domain socket. One request line in,
//! one response line out, connection closed.

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

pub fn read_msg(stream: &UnixStream) -> Result<Value, String> {
    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| format!("clone stream: {}", e))?,
    );
    let mut line = String::new();
    reader
        .read_line(&mut line)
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
