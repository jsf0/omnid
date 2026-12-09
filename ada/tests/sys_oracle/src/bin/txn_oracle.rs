//  txn_oracle.rs — the W4.6.2 txn differential (oracle side).
//
//  A SECOND cargo bin of the sys_oracle package: the main bin's
//  crate::event is the watcher's recording stub, but the VERBATIM
//  txn.rs references crate::event::{self, Sev} expecting the REAL
//  event.rs — so the txn differential gets its own crate root where
//  every module is the daemon's real file, verbatim:
//    sys, crypto, model, privsep, store, event, diff, pf, and
//  adapters/ mounted AS crate::adapters (its pub-mod children
//  resolve against the REAL src/adapters/).  ops is the recording
//  stub (txn_ops_stub.rs — the adapter_ops_stub fork whose pf_load
//  simulates the kernel load).  Built without the spark-core
//  feature: the reference (oracle) implementation.
//
//  The case protocol mirrors ada/w4_txn_test.adb exactly: the
//  parse_cfg corpus (txn_corpus.txt, one file read by both sides),
//  the redact corpora, and the full pipeline over a real store
//  fixture — with time-derived values masked IN-MODE (the same
//  algorithm on the Ada side: ts, deadlines, durations, txn ids,
//  quarantine stash names).

#[path = "../../../../../src/sys.rs"]
pub mod sys;
#[path = "../../../../../src/crypto.rs"]
pub mod crypto;
#[path = "../../../../../src/model.rs"]
pub mod model;
#[path = "../../../../../src/privsep.rs"]
pub mod privsep;
#[path = "../../../../../src/store.rs"]
pub mod store;
#[path = "../../../../../src/event.rs"]
pub mod event;
#[path = "../../../../../src/diff.rs"]
pub mod diff;
#[path = "../../../../../src/pf.rs"]
pub mod pf;
#[path = "../txn_ops_stub.rs"]
pub mod ops;
#[path = "../../../../../src/adapters/mod.rs"]
pub mod adapters;
#[path = "../../../../../src/txn.rs"]
pub mod txn;

use crate::event::Sev;
use crate::model::Config;
use crate::store::Store;
use serde_json::Value;

fn root() -> String {
    std::env::args().nth(1).expect("fixture root").to_string()
}

fn write(p: &str, t: &str) {
    std::fs::write(p, t).unwrap();
}

fn read_or_empty(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn flag(name: &str) {
    write(&format!("{}/{}", root(), name), "");
}

fn unflag(name: &str) {
    let _ = std::fs::remove_file(format!("{}/{}", root(), name));
}

//  ---- the in-mode masker (identical to the Ada side) -----------
fn is_hex_lower(c: char) -> bool {
    c.is_ascii_hexdigit() && !c.is_ascii_uppercase()
}

fn starts_with_at(line: &str, i: usize, pat: &str) -> bool {
    let b = line.as_bytes();
    if i + pat.len() > b.len() {
        return false;
    }
    &b[i..i + pat.len()] == pat.as_bytes()
}

fn mask(line: &str) -> String {
    let b = line.as_bytes();
    let mut out = String::new();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'"' {
            let keys = [
                "\"ts\":", "\"deadline\":", "\"confirm_deadline\":",
                "\"was_deadline\":", "\"seconds_remaining\":",
                "\"duration_s\":", "\"want_sha\":",
            ];
            let mut hit = false;
            for k in keys.iter() {
                if starts_with_at(line, i, k) {
                    hit = true;
                    //  the key with colon
                    out.push_str(&line[i..i + k.len()]);
                    i += k.len();
                    //  spaces
                    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
                        out.push(b[i] as char);
                        i += 1;
                    }
                    //  numeric OR quoted value -> M
                    if i < b.len() && b[i] == b'"' {
                        i += 1;
                        while i < b.len() && b[i] != b'"' {
                            i += 1;
                        }
                        if i < b.len() {
                            i += 1;
                        }
                        out.push('M');
                    } else {
                        while i < b.len()
                            && (b[i].is_ascii_digit() || b[i] == b'.')
                        {
                            i += 1;
                        }
                        out.push('M');
                    }
                    break;
                }
            }
            if !hit {
                out.push('"');
                i += 1;
            }
        } else if b[i] == b't'
            && i + 12 < b.len()
            && line[i + 1..i + 13].chars().all(is_hex_lower)
            && (i + 13 >= b.len()
                || !is_hex_lower(line.as_bytes()[i + 13] as char))
        {
            out.push_str("TID");
            i += 13;
        } else if starts_with_at(line, i, "quarantine/") {
            out.push_str("quarantine/");
            i += 12;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            out.push('Q');
        } else if starts_with_at(line, i, " in ")
            && i + 5 <= b.len()
            && b[i + 4].is_ascii_digit()
        {
            let mut j = i + 4;
            let mut saw_dot = false;
            while j < b.len() && (b[j].is_ascii_digit() || b[j] == b'.') {
                if b[j] == b'.' {
                    saw_dot = true;
                }
                j += 1;
            }
            if saw_dot && j < b.len() && b[j] == b's' {
                out.push_str(" in M.Ms");
                i = j + 1;
            } else {
                out.push_str(" in ");
                i += 4;
            }
        } else {
            //  preserve multi-byte UTF-8 (the em-dash texts)
            let ch_len = utf8_len(b[i]);
            out.push_str(&line[i..i + ch_len]);
            i += ch_len;
        }
    }
    out
}

fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b < 0xE0 {
        2
    } else if b < 0xF0 {
        3
    } else {
        4
    }
}

fn pm(line: &str) {
    println!("{}", mask(line));
}

fn pj(tag: &str, v: &Value) {
    pm(&format!("t.{}", tag));
    for l in serde_json::to_string_pretty(v)
        .unwrap_or_default()
        .split('\n')
    {
        pm(&format!("  {}", l));
    }
}

fn flat(s: &str) -> String {
    s.replace('\n', "\\n")
}

//  ---- the parse_cfg corpus  ------------------------------------
fn run_check_corpus() {
    let path = std::env::var("TXN_CHECK_CORPUS")
        .expect("TXN_CHECK_CORPUS");
    let text = read_or_empty(&path);
    let mut label = String::new();
    let mut body = String::new();
    let mut in_case = false;
    for l in text.split('\n') {
        if let Some(rest) = l.strip_prefix("### ") {
            label = rest.to_string();
            body = String::new();
            in_case = true;
        } else if l == "@@@" {
            if in_case {
                match txn::parse_cfg(&body) {
                    Ok(_) => pm(&format!("t.chk.{}=ok", label)),
                    Err(e) => pm(&format!(
                        "t.chk.{}=err:{}",
                        label,
                        flat(&e)
                    )),
                }
                in_case = false;
            }
        } else if in_case {
            if !body.is_empty() {
                body.push('\n');
            }
            body.push_str(l);
        }
    }
}

//  ---- the redact corpora  --------------------------------------
fn run_redact_corpus() {
    let tests = std::env::var("TXN_SPARK_TESTS")
        .expect("TXN_SPARK_TESTS");
    //  shared parity corpus
    let mut names: Vec<String> =
        std::fs::read_dir(format!("{}/corpus", tests))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
    names.sort();
    for n in names {
        let text =
            read_or_empty(&format!("{}/corpus/{}", tests, n));
        let out = txn::redact_secrets(&text);
        pm(&format!(
            "t.redact.{}={}",
            n.strip_suffix(".in").unwrap_or(&n),
            flat(&out)
        ));
    }
    //  asserted L3 divergences: the reference must NOT produce
    //  the v2 golden
    let mut dnames: Vec<String> =
        std::fs::read_dir(format!("{}/corpus-diverge", tests))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
    dnames.sort();
    for n in dnames {
        let stem = n.strip_suffix(".in").unwrap_or(&n).to_string();
        let text = read_or_empty(&format!(
            "{}/corpus-diverge/{}",
            tests, n
        ));
        let golden = read_or_empty(&format!(
            "{}/expected/{}.out",
            tests, stem
        ));
        if txn::redact_secrets(&text) == golden {
            pm(&format!(
                "t.redactd.{}=NOT-ACTUALLY-DIVERGENT",
                stem
            ));
        } else {
            pm(&format!(
                "t.redactd.{}=divergent(L3)",
                stem
            ));
        }
    }
}

//  ---- the rescue blob (txn.rs's private recipe, same code) ----
fn rescue_blob_ref() -> String {
    let mut cfg = Config::empty();
    cfg.firewall.rules = vec!["block log all".to_string()];
    toml::to_string_pretty(&cfg).unwrap_or_default()
}

//  ---- the event-log tail  --------------------------------------
fn print_event_tail() {
    match event::tail(300, Some(Sev::Debug), true) {
        Ok(lines) => {
            for (i, l) in lines.iter().enumerate() {
                pm(&format!("t.ev.{} {}", i + 1, l));
            }
        }
        Err(_) => {}
    }
}

fn main() {
    let r = root();
    std::env::set_var("W4_SVC_ROOT", &r);
    std::env::set_var("W4_RESOLV_ROOT", &r);
    std::env::set_var("W4_ROUTE_ROOT", &r);

    //  ---- seed the fixture surface
    let _ = std::fs::create_dir_all(format!("{}/ifaces", r));
    let _ = std::fs::create_dir_all(format!("{}/log", r));
    write(
        &format!("{}/ifaces/em0.txt", r),
        "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> \
         mtu 1500\n\tinet 192.168.1.1 netmask 0xffffff00\n",
    );
    write(
        &format!("{}/pf-info.txt", r),
        "Status: Enabled\n",
    );
    write(
        &format!("{}/checkconf-result.txt", r),
        "OK\n",
    );

    let store = Store::at(r.clone().into());
    store.ensure();

    //  ---- part 1: the corpora
    run_check_corpus();
    run_redact_corpus();

    let id = txn::new_txn_id();
    pm(&format!(
        "t.txnid.shape={}",
        id.chars().all(|c| c.is_ascii_alphanumeric())
            && id.len() <= 63
            && id.len() == 13
    ));

    pm(&format!("t.rescue={}", flat(&rescue_blob_ref())));

    //  ---- part 2: the empty-store matrix
    pj("load.empty", &txn::load(&store, ""));
    pj("load.bad", &txn::load(&store, "not toml ["));
    pj("check.nocand", &txn::check(&store));
    pj("diff.nocand", &txn::diff(&store));
    pj("status.empty", &txn::status(&store));
    pj("hist.empty", &txn::history(&store));
    pj(
        "commit.nocand",
        &txn::commit(&store, None, "none"),
    );
    pj("confirm.nopend", &txn::confirm(&store));
    pj("rollback.nopend", &txn::rollback(&store, None));
    pj("rollback.nohist", &txn::rollback(&store, Some(0)));
    pj("expiry.nopend", &txn::expiry_revert(&store));
    pj("crash.nowal", &txn::crash_recovery(&store));
    pj(
        "quar.none",
        &txn::quarantine_canonical(&store),
    );
    pj("audit.nocommitted", &txn::audit(&store, false));
    pj(
        "repair.nocommitted",
        &txn::repair_if_drift(&store),
    );

    //  ---- part 3: commit A (no confirm)
    let cfg_a = "[firewall]\nrules = [\"block all\"]\n";
    let cfg_b = "[firewall]\nrules = [\"block log all\"]\n";
    let cfg_c =
        "[firewall]\nrules = [\"block all\", \"pass out quick\"]\n";
    let cfg_e = "[firewall]\nrules = [\"block log all\"]\n\
                 [firewall.tables.badguys]\naddrs = [\"192.0.2.1\"]\n";
    let cfg_f = "[firewall]\nrules = [\"block all\"]\n";
    let cfg_g = "[firewall]\nrules = [\"pass out\"]\n";
    let cfg_h = "[firewall]\nrules = [\"block in log\"]\n";
    let cfg_i =
        "[interfaces.em0]\nips = [\"192.168.1.1/24\"]\nup = true\n";
    let cfg_u = "[firewall]\nrules = [\"block all\"]\n\
                 [unbound]\nenabled = true\n\
                 forwarders = [\"1.1.1.1\"]\nlisten = [\"em0\"]\n";
    let cfg_d2 = "[firewall]\nrules = [\"block all\"]\n\
                  [dhcpd]\nenabled = true\nlisten = [\"em0\"]\n\
                  [dhcpd.subnets.\"192.168.1.0/24\"]\n\
                  range = [\"192.168.1.100\", \"192.168.1.200\"]\n";

    pj("load.a", &txn::load(&store, cfg_a));
    pj("check.a", &txn::check(&store));
    pj("diff.a", &txn::diff(&store));
    pj("commit.a", &txn::commit(&store, None, "first"));
    pj("status.a", &txn::status(&store));
    pj("hist.a", &txn::history(&store));
    pj("check.same", &txn::check(&store));
    pj("diff.same", &txn::diff(&store));
    pj("quar.equal", &txn::quarantine_canonical(&store));
    pj("audit.clean", &txn::audit(&store, false));
    pj("repair.none", &txn::repair_if_drift(&store));

    //  crash recovery: leftover WAL file, then a planted
    //  *.json DIRECTORY (v0.13.3: not crash evidence)
    write(
        &format!("{}/tfeed0000face.json", store.wal.display()),
        "{}\n",
    );
    pj("crash.wal", &txn::crash_recovery(&store));
    let _ = std::fs::create_dir_all(
        format!("{}/dir.json", store.wal.display()),
    );
    pj("crash.dir", &txn::crash_recovery(&store));

    //  ---- part 4: the commit-confirm lifecycle
    pj("load.b", &txn::load(&store, cfg_b));
    pj("commit.b", &txn::commit(&store, Some(60), "second"));
    pj("status.pending", &txn::status(&store));
    pj("expiry.notdue", &txn::expiry_revert(&store));
    pj("confirm.ok", &txn::confirm(&store));
    pj("confirm.again", &txn::confirm(&store));
    pj(
        "expiry.afterconfirm",
        &txn::expiry_revert(&store),
    );

    //  ---- part 5: expiry revert (the verified success path)
    pj("load.c", &txn::load(&store, cfg_c));
    pj("commit.c", &txn::commit(&store, Some(1), "third"));
    std::thread::sleep(std::time::Duration::from_secs(2));
    pj("expiry.due", &txn::expiry_revert(&store));
    pj("status.afterexpiry", &txn::status(&store));

    //  ---- part 6: expiry failure -> the terminal ladder
    pj("load.e", &txn::load(&store, cfg_e));
    pj("commit.e", &txn::commit(&store, Some(1), "fifth"));
    flag("pf-load-fail");
    std::thread::sleep(std::time::Duration::from_secs(2));
    pj("expiry.hostile", &txn::expiry_revert(&store));
    pj("expiry.cleared", &txn::expiry_revert(&store));
    unflag("pf-load-fail");

    //  ---- part 7: commit failure -> auto-revert
    pj("load.f", &txn::load(&store, cfg_f));
    flag("pf-validate-fail");
    pj("commit.f", &txn::commit(&store, None, "sixth"));
    unflag("pf-validate-fail");
    pj("status.afterrevert", &txn::status(&store));

    //  ---- part 8: rollback
    pj(
        "rollback.pendingnone",
        &txn::rollback(&store, None),
    );
    pj("load.g", &txn::load(&store, cfg_g));
    pj("commit.g", &txn::commit(&store, None, "seventh"));
    pj("load.h", &txn::load(&store, cfg_h));
    pj("commit.h", &txn::commit(&store, Some(1), "eighth"));
    pj("rollback.pending", &txn::rollback(&store, None));
    pj("rollback.n0", &txn::rollback(&store, Some(0)));
    pj("rollback.n1", &txn::rollback(&store, Some(1)));
    pj(
        "rollback.oob",
        &txn::rollback(&store, Some(u64::MAX)),
    );
    pj("rollback.big", &txn::rollback(&store, Some(999)));

    //  ---- part 9: managed iface drift + audit --fix
    pj("load.i", &txn::load(&store, cfg_i));
    pj(
        "commit.i",
        &txn::commit(&store, None, "iface commit"),
    );
    write(
        &format!("{}/ifaces/em0.txt", r),
        "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> \
         mtu 1500\n",
    );
    pj("audit.ifacedrift", &txn::audit(&store, false));
    write(
        &format!("{}/ifaces/em0.txt", r),
        "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> \
         mtu 1500\n\tinet 192.168.1.1 netmask 0xffffff00\n",
    );
    write(
        &format!(
            "{}/pf-boot.conf",
            store.artifacts.display()
        ),
        "tampered\n",
    );
    pj("audit.filedrift", &txn::audit(&store, false));
    pj("audit.fixok", &txn::audit(&store, true));
    write(
        &format!("{}/pf-rules.txt", r),
        "pass in on em0\n",
    );
    pj("audit.runningdrift", &txn::audit(&store, false));
    pj("audit.fixrun", &txn::audit(&store, true));

    //  ---- part 10: repair_if_drift arms
    pj("repair.none2", &txn::repair_if_drift(&store));
    write(
        &format!(
            "{}/pf-boot.conf",
            store.artifacts.display()
        ),
        "tampered again\n",
    );
    pj("repair.pf", &txn::repair_if_drift(&store));
    pj("load.u", &txn::load(&store, cfg_u));
    pj(
        "commit.u",
        &txn::commit(&store, None, "unbound commit"),
    );
    write(
        &format!(
            "{}/unbound.conf",
            store.artifacts.display()
        ),
        "tampered unbound\n",
    );
    pj("repair.unbound", &txn::repair_if_drift(&store));
    pj("load.d2", &txn::load(&store, cfg_d2));
    pj(
        "commit.d2",
        &txn::commit(&store, None, "dhcpd commit"),
    );
    write(
        &format!(
            "{}/dhcpd.conf",
            store.artifacts.display()
        ),
        "tampered dhcpd\n",
    );
    pj("repair.dhcpd", &txn::repair_if_drift(&store));

    //  ---- part 11: quarantine of a hand-edit
    write(
        &store.conf.display().to_string(),
        "hand-edited content\n",
    );
    pj("quar.stash", &txn::quarantine_canonical(&store));
    let a = read_or_empty(
        &store.conf.display().to_string(),
    );
    let b = read_or_empty(
        &store.committed.display().to_string(),
    );
    pm(&format!("t.quar.restored={}", a == b));

    //  ---- part 12: the masked event-log tail
    print_event_tail();
}
