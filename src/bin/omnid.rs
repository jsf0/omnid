//! omnid — CLI client. Thin: every operation goes to the daemon over the
//! root-only Unix socket, so CLI and (future) API share one code path.

use serde_json::{json, Value};
use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::process::exit;

use omnid::sys;

const SOCK: &str = "/var/omnid/sock";

// Isolated differential fixtures can redirect both CLI implementations;
// production keeps the historical absolute default when unset.
fn sock() -> String {
    std::env::var("OMNID_SOCKET").unwrap_or_else(|_| SOCK.to_string())
}

const USAGE: &str = "\
omnid - transactional control plane client

usage:
  omnid status                          show committed/pending/live state
  omnid check                           validate candidate without applying
  omnid diff                            show candidate vs committed diff
  omnid load <file>                     adopt a TOML file as the candidate
  omnid commit [--confirm N] [--comment S]   apply the candidate
  omnid confirm                         confirm a pending commit
  omnid rollback [N]                    revert N commits back (or pending)
  omnid history                         list config revisions
  omnid audit [--fix] [--quiet]         detect (and optionally revert) drift;
                                           --quiet = cron mode: silent exit 0
                                           when clean, report + exit 1 on drift
  omnid secret set <name>               store a secret from stdin (0600)
  omnid secret ls                       list stored secrets (names only)
  omnid secret rm <name>               remove a stored secret
  omnid debug-hash                      dump the state-hash preimage (why
                                           does status say live != committed?)
  omnid log [N] [-f] [-j] [-w|-e|-c]    the event log tail (3am triage):
                                           N lines (default 25), -f follow,
                                           -j raw JSONL, -w warn and up,
                                           -e err and up, -c crit only
";

fn main() {
    // v2.0 spark-core: elaborate the proved Ada runtime BEFORE privilege
    // separation and pledge (idempotent; wrappers also self-initialize).
    #[cfg(feature = "spark-core")]
    omnid::spark_glue::ensure_init();

    // Unix CLI hygiene: die quietly on SIGPIPE (e.g. `omnid log | head`
    // or `| grep -q`), instead of panicking on EPIPE mid-println.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprint!("{}", USAGE);
        exit(2);
    }
    let op = args[0].clone();
    let mut req = json!({"op": op});
    // v0.13.4: audit --quiet is a CLIENT-side rendering contract —
    // the daemon does not need to know (it returns the same drift
    // flags either way).
    let mut audit_quiet = false;

    match op.as_str() {
        "commit" => {
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--confirm" => {
                        i += 1;
                        let n: u64 = match args.get(i).and_then(|s| s.parse().ok()) {
                            Some(n) => n,
                            None => {
                                // v0.13.3: never silently substitute a
                                // default timer — a typo in --confirm
                                // must fail loud, not arm 10s.
                                eprintln!(
                                    "omnid: --confirm needs a non-negative integer (got {:?})",
                                    args.get(i)
                                );
                                exit(2);
                            }
                        };
                        req["confirm_secs"] = json!(n);
                    }
                    "--comment" => {
                        i += 1;
                        req["comment"] = json!(args.get(i).cloned().unwrap_or_default());
                    }
                    s => {
                        eprintln!("omnid: unknown flag {:?}", s);
                        exit(2);
                    }
                }
                i += 1;
            }
        }
        "rollback" => {
            if let Some(n) = args.get(1) {
                match n.parse::<u64>() {
                    Ok(v) => req["n"] = json!(v),
                    Err(_) => {
                        eprintln!("omnid: rollback N must be a number");
                        exit(2);
                    }
                }
            }
        }
        "load" => match args.get(1) {
            Some(p) => {
                let content = match std::fs::read_to_string(p) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("omnid: read {}: {}", p, e);
                        exit(2);
                    }
                };
                req["content"] = json!(content);
            }
            None => {
                eprintln!("omnid: load <file> required");
                exit(2);
            }
        },
        "audit" => {
            let mut quiet = false;
            for a in &args[1..] {
                match a.as_str() {
                    "--fix" => req["fix"] = json!(true),
                    // v0.13.4: cron mode — silent + exit 0 when clean;
                    // output + exit 1 when drift needs human eyes.
                    "--quiet" | "-q" => {
                        quiet = true;
                        audit_quiet = true;
                    }
                    s => {
                        eprintln!("omnid: unknown audit flag {:?}", s);
                        exit(2);
                    }
                }
            }
            let _ = quiet;
        }
        "secret" => {
            // v0.9.0: manage the secret store (/var/omnid/secrets,
            // 0600). `set` reads stdin so values never land in shell
            // history or ps(1) argv.
            let sub = args.get(1).cloned().unwrap_or_default();
            match sub.as_str() {
                "set" => {
                    let name = match args.get(2) {
                        Some(n) => n.clone(),
                        None => {
                            eprintln!("omnid: secret set <name> required");
                            exit(2);
                        }
                    };
                    let mut buf = Vec::new();
                    // Audit v0.9.1 I-3: read at most cap+1 bytes and
                    // ERROR on overflow — a silent take() truncation
                    // would store a truncated secret (apply fails
                    // closed later, but confusingly).
                    let mut stdin_cap = std::io::Read::take(std::io::stdin(), 4097);
                    if let Err(e) = std::io::Read::read_to_end(&mut stdin_cap, &mut buf) {
                        eprintln!("omnid: read stdin: {}", e);
                        exit(2);
                    }
                    if buf.len() > 4096 {
                        eprintln!("omnid: secret too large ({} bytes; max 4096)", buf.len());
                        exit(2);
                    }
                    let content = match String::from_utf8(buf) {
                        Ok(c) => c,
                        Err(_) => {
                            eprintln!("omnid: secret must be valid UTF-8");
                            exit(2);
                        }
                    };
                    req = json!({"op": "secret_set", "name": name, "content": content});
                }
                "ls" | "list" => {
                    req = json!({"op": "secret_ls"});
                }
                "rm" | "del" => {
                    let name = match args.get(2) {
                        Some(n) => n.clone(),
                        None => {
                            eprintln!("omnid: secret rm <name> required");
                            exit(2);
                        }
                    };
                    req = json!({"op": "secret_rm", "name": name});
                }
                s => {
                    eprintln!("omnid: unknown secret subcommand {:?}", s);
                    exit(2);
                }
            }
        }
        "status" | "confirm" | "check" | "diff" | "history" => {}
        "debug-hash" => {
            // v0.13.1: dump the state-hash preimage (see the
            // debug_hash op) — answers "status says live !=
            // committed; WHICH component?" with evidence.
            req = json!({"op": "debug_hash"});
        }
        "log" => {
            // v0.13: the 3am triage path. Renders the daemon's
            // structured event log (see src/event.rs for the
            // vocabulary and severity discipline).
            let mut n: u64 = 25;
            let mut min_sev: Option<String> = None;
            let mut jsonl = false;
            let mut follow = false;
            for a in &args[1..] {
                match a.as_str() {
                    "-f" | "--follow" => follow = true,
                    "-j" | "--json" => jsonl = true,
                    "-w" | "--warn" => min_sev = Some("warn".to_string()),
                    "-e" | "--err" => min_sev = Some("err".to_string()),
                    "-c" | "--crit" => min_sev = Some("crit".to_string()),
                    s => match s.parse::<u64>() {
                        Ok(v) => n = v,
                        Err(_) => {
                            eprintln!("omnid: unknown log flag {:?}", s);
                            exit(2);
                        }
                    },
                }
            }
            if follow {
                log_follow(n, min_sev.as_deref(), jsonl);
                exit(0); // unreachable; log_follow loops
            }
            req = json!({"op": "log", "n": n, "json": jsonl});
            if let Some(s) = min_sev {
                req["min_sev"] = json!(s);
            }
        }
        s => {
            eprintln!("omnid: unknown op {:?}", s);
            eprint!("{}", USAGE);
            exit(2);
        }
    }

    let mut stream = match UnixStream::connect(sock()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "omnid: daemon not reachable at {} ({}) - is omnidd running?",
                sock(),
                e
            );
            exit(3);
        }
    };
    // Audit M4: never hang forever on an unresponsive daemon, and
    // never read an unbounded response line.
    sys::set_socket_timeouts(&stream, 30);
    stream
        .write_all(format!("{}\n", req).as_bytes())
        .unwrap_or_else(|e| {
            eprintln!("omnid: write: {}", e);
            exit(3);
        });
    let _ = stream.flush();

    let line = {
        let mut reader = BufReader::new(stream);
        match sys::read_line_capped(&mut reader, 16 << 20) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("omnid: read: {}", e);
                exit(3);
            }
        }
    };
    let resp: Value = serde_json::from_str(line.trim()).unwrap_or_else(|_| {
        eprintln!("omnid: bad daemon response: {}", line.trim());
        exit(3);
    });

    if resp.get("ok").and_then(|o| o.as_bool()).unwrap_or(false) {
        // v0.13.4 (3am-reach): `omnid audit --quiet` is the cron
        // shape — a clean box prints NOTHING and exits 0 (cron sends
        // no mail); drift prints the full report and exits 1; a
        // successful --fix prints (so the operator learns a repair
        // happened) and exits 0. Any output is mail-worthy by
        // construction: cron mails root when a job writes or fails.
        if op == "audit" && audit_quiet {
            let flag = |k: &str| resp.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
            let drift = [
                "file_drift", "running_drift", "iface_drift", "wg_drift",
                "route_drift", "sysctl_drift", "dhcpd_drift", "unbound_drift",
                "bgpd_drift", "iked_drift", "resolver_drift",
            ].iter().any(|k| flag(k));
            let fixed = resp.get("fixed").and_then(|f| f.get("fixed")).and_then(|v| v.as_bool()).unwrap_or(false);
            if drift || fixed {
                print_ok(&op, &resp);
                if drift && !fixed {
                    exit(1);
                }
                exit(0);
            }
            exit(0); // clean: silence
        }
        print_ok(&op, &resp);
        exit(0);
    }

    let stage = resp.get("stage").and_then(|s| s.as_str()).unwrap_or("?");
    let detail = resp.get("detail").and_then(|s| s.as_str()).unwrap_or("");
    eprintln!("FAILED at stage {}: {}", stage, detail);
    if let Some(rv) = resp.get("revert") {
        if rv.get("ok").and_then(|o| o.as_bool()).unwrap_or(false) {
            let rung = rv.get("rung").and_then(|r| r.as_str()).unwrap_or("?");
            eprintln!("  auto-revert: applied and VERIFIED (rung: {})", rung);
        } else {
            eprintln!("  auto-revert FAILED - MANUAL CONSOLE INTERVENTION MAY BE REQUIRED");
            exit(4);
        }
    }
    exit(1);
}

fn print_ok(op: &str, resp: &Value) {
    match op {
        "status" => {
            println!("pf enabled      : {}", resp.get("pf_enabled").and_then(|v| v.as_bool()).unwrap_or(false));
            println!("committed       : {} ({})", 
                resp.get("committed_sha256").and_then(|v| v.as_str()).unwrap_or("none").chars().take(16).collect::<String>(),
                resp.get("committed_comment").and_then(|v| v.as_str()).unwrap_or("no commits yet"));
            println!("candidate differs: {}", resp.get("candidate_differs").and_then(|v| v.as_bool()).unwrap_or(false));
            println!("live == committed: {}", resp.get("state_matches_live").and_then(|v| v.as_bool()).unwrap_or(false));
            println!("history         : {} entries", resp.get("history_len").and_then(|v| v.as_u64()).unwrap_or(0));
            if let Some(p) = resp.get("pending").and_then(|v| v.as_object()) {
                println!("PENDING commit-confirm: {}s remaining (txn {})",
                    p.get("seconds_remaining").and_then(|v| v.as_u64()).unwrap_or(0),
                    p.get("txn_id").and_then(|v| v.as_str()).unwrap_or("?"));
            }
        }
        "debug-hash" => {
            let live = resp.get("live_sha").and_then(|v| v.as_str()).unwrap_or("?");
            let rec = resp.get("recorded_sha").and_then(|v| v.as_str()).unwrap_or("<none>");
            println!("live    : {}", live);
            println!("recorded: {}", rec);
            println!("match   : {}", live == rec);
            if let Some(pre) = resp.get("preimage").and_then(|v| v.as_str()) {
                for l in pre.lines() {
                    println!("  {}", l);
                }
            }
        }
        "log" => {
            if let Some(lines) = resp.get("lines").and_then(|v| v.as_array()) {
                for l in lines {
                    println!("{}", l.as_str().unwrap_or(""));
                }
            }
        }
        "diff" => {
            print!("{}", resp.get("detail").and_then(|v| v.as_str()).unwrap_or(""));
        }
        "history" => {
            if let Some(entries) = resp.get("entries").and_then(|v| v.as_array()) {
                for e in entries {
                    println!("seq {:>4}  {:<10}  {}",
                        e.get("seq").and_then(|v| v.as_u64()).unwrap_or(0),
                        e.get("txn_id").and_then(|v| v.as_str()).unwrap_or(""),
                        e.get("comment").and_then(|v| v.as_str()).unwrap_or(""));
                }
            }
        }
        "audit" => {
            println!("file drift    : {}", resp.get("file_drift").and_then(|v| v.as_bool()).unwrap_or(false));
            println!("running drift : {}", resp.get("running_drift").and_then(|v| v.as_bool()).unwrap_or(false));
            println!("iface drift   : {}", resp.get("iface_drift").and_then(|v| v.as_bool()).unwrap_or(false));
            println!("wg drift      : {}", resp.get("wg_drift").and_then(|v| v.as_bool()).unwrap_or(false));
            println!("route drift   : {}", resp.get("route_drift").and_then(|v| v.as_bool()).unwrap_or(false));
            println!("sysctl drift : {}", resp.get("sysctl_drift").and_then(|v| v.as_bool()).unwrap_or(false));
            println!("dhcpd drift  : {}", resp.get("dhcpd_drift").and_then(|v| v.as_bool()).unwrap_or(false));
            println!("unbound drift: {}", resp.get("unbound_drift").and_then(|v| v.as_bool()).unwrap_or(false));
            println!("bgpd drift   : {}", resp.get("bgpd_drift").and_then(|v| v.as_bool()).unwrap_or(false));
            println!("iked drift   : {}", resp.get("iked_drift").and_then(|v| v.as_bool()).unwrap_or(false));
            println!("resolv drift : {}", resp.get("resolver_drift").and_then(|v| v.as_bool()).unwrap_or(false));
            if let Some(a) = resp.get("adapters") {
                if let Some(arr) = a.get("interfaces").and_then(|v| v.as_array()) {
                    for e in arr {
                        println!("  iface issue : {}", e);
                    }
                }
                if let Some(arr) = a.get("wireguard").and_then(|v| v.as_array()) {
                    for e in arr {
                        println!("  wg issue    : {}", e);
                    }
                }
                if let Some(arr) = a.get("routes").and_then(|v| v.as_array()) {
                    for e in arr {
                        println!("  route issue : {}", e);
                    }
                }
                if let Some(arr) = a.get("dhcpd").and_then(|v| v.as_array()) {
                    for e in arr {
                        println!("  dhcpd issue : {}", e);
                    }
                }
                if let Some(arr) = a.get("unbound").and_then(|v| v.as_array()) {
                    for e in arr {
                        println!("  unbound issue: {}", e);
                    }
                }
            }
            // v0.13.4: `fixed` became an object in v0.10.2 — the
            // nested lookup restored this line (it had silently
            // stopped printing for every audit --fix).
            if resp
                .get("fixed")
                .and_then(|f| f.get("fixed"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                println!("fixed         : yes (committed config re-deployed and verified)");
            }
        }
        _ => {
            // Generic: pretty JSON minus the ok flag noise.
            let mut r = resp.clone();
            r.as_object_mut().map(|m| m.remove("ok"));
            println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
        }
    }
}

/// `omnid log -f`: poll the event log and print only lines never seen
/// this run. Survives daemon restarts (a blip is a stderr note, not
/// an exit) — at 3am the operator keeps the window open and watches.
fn log_follow(n: u64, min_sev: Option<&str>, jsonl: bool) -> ! {
    use std::collections::HashSet;
    let mut seen: HashSet<String> = HashSet::new();
    loop {
        let mut req = json!({"op": "log", "n": n, "json": jsonl});
        if let Some(s) = min_sev {
            req["min_sev"] = json!(s);
        }
        let resp: Option<Value> = (|| {
            let mut stream = UnixStream::connect(sock()).ok()?;
            sys::set_socket_timeouts(&stream, 5);
            stream.write_all(format!("{}\n", req).as_bytes()).ok()?;
            let _ = stream.flush();
            let mut reader = BufReader::new(stream);
            let line = sys::read_line_capped(&mut reader, 16 << 20).ok()?;
            serde_json::from_str(line.trim()).ok()
        })();
        match resp {
            Some(v) if v.get("ok").and_then(|o| o.as_bool()).unwrap_or(false) => {
                if let Some(lines) = v.get("lines").and_then(|l| l.as_array()) {
                    for l in lines {
                        let s = l.as_str().unwrap_or("");
                        if seen.insert(s.to_string()) {
                            println!("{}", s);
                        }
                    }
                }
            }
            _ => eprintln!("omnid: log follow: daemon unreachable; retrying"),
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}
