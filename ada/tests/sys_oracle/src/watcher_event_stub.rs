//  watcher_event_stub.rs — the RECORDING stub of crate::event for
//  the W4.4 watcher differential.  The real src/event.rs is
//  W4.5/W4.6 work; watcher.rs is mounted VERBATIM against this
//  stub, and the Ada side (w4_watcher_test.adb) records the same
//  lines from its Emit callback — the diff proves the loop, not
//  the emitter.

pub enum Sev {
    Info,
    Warn,
}

pub fn emit(sev: Sev, code: &str, _msg: &str, _json: serde_json::Value) {
    let s = match sev {
        Sev::Info => "info",
        Sev::Warn => "warn",
    };
    log_line(&format!("w.emit={},{}", code, s));
}

pub fn log_line(line: &str) {
    use std::io::Write;
    let p = std::env::var("W4_WATCHER_LOG").unwrap_or_default();
    if p.is_empty() {
        return;
    }
    if let Ok(mut f) =
        std::fs::OpenOptions::new().create(true).append(true).open(&p)
    {
        let _ = writeln!(f, "{}", line);
        let _ = f.flush();
    }
}
