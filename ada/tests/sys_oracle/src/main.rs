//  sys_oracle — the W4.1 differential oracle (Rust side).
//
//  Includes the daemon's REAL src/sys.rs VERBATIM (#[path] — no copy
//  can drift; `crate::sys` references inside sys.rs resolve because
//  the module is mounted at the crate root) and drives the exact
//  case protocol the Ada harness (ada/w4_sys_test.adb) prints, so
//  run_sys.sh can diff the two outputs line for line on r1.
//
//  Modes: main / harden-child / harden-parent (argv[1]).

#[path = "../../../../src/sys.rs"]
pub mod sys;
#[path = "../../../../src/crypto.rs"]
pub mod crypto;
#[path = "../../../../src/model.rs"]
pub mod model;
#[path = "../../../../src/privsep.rs"]
pub mod privsep;
#[path = "../../../../src/store.rs"]
pub mod store;
#[path = "watcher_event_stub.rs"]
pub mod event;       // recording stub; real event.rs is W4.5/W4.6
#[path = "watcher_txn_stub.rs"]
pub mod txn;         // recording stub; real txn.rs is W4.5/W4.6
#[path = "../../../../src/watcher.rs"]
pub mod watcher;
#[path = "adapter_ops_stub.rs"]
pub mod ops;         // recording stub; real ops.rs is the W4.6 channel
#[path = "../../../../src/adapters/sysctl.rs"]
pub mod sysctl_adapter;   // VERBATIM adapters/sysctl.rs
#[path = "../../../../src/adapters/resolver.rs"]
pub mod resolver_adapter; // VERBATIM adapters/resolver.rs
#[path = "adapter_iface_stub.rs"]
pub mod iface_stub;   // the fixture stub (mounts at src/, not src/adapters/)
pub mod adapters {
    //  route.rs does `use crate::adapters::iface` — the real
    //  iface.rs is W4.5.9; re-export the fixture stub under the
    //  path the verbatim module expects
    pub use crate::iface_stub as iface;
}
#[path = "../../../../src/adapters/route.rs"]
pub mod route_adapter;   // VERBATIM adapters/route.rs
#[path = "../../../../src/adapters/unbound.rs"]
pub mod unbound_adapter; // VERBATIM adapters/unbound.rs
#[path = "../../../../src/adapters/dhcpd.rs"]
pub mod dhcpd_adapter;   // VERBATIM adapters/dhcpd.rs
#[path = "../../../../src/adapters/iked.rs"]
pub mod iked_adapter;    // VERBATIM adapters/iked.rs
#[path = "../../../../src/adapters/bgpd.rs"]
pub mod bgpd_adapter;    // VERBATIM adapters/bgpd.rs
#[path = "../../../../src/adapters/wg.rs"]
pub mod wg_adapter;      // VERBATIM adapters/wg.rs
#[path = "../../../../src/adapters/iface.rs"]
pub mod iface_adapter;   // VERBATIM adapters/iface.rs (W4.5.9; the
                          // route suite keeps adapter_iface_stub.rs)
#[path = "../../../../src/pf.rs"]
pub mod pf;              // VERBATIM pf.rs (W4.5.10 — the fourth
                          // adapter, the v0.1 reference)
#[path = "../../../../src/adapters/mod.rs"]
pub mod registry;        // VERBATIM adapters/mod.rs (W4.5.10b — the
                          // composition; its pub-mod children resolve
                          // against the REAL src/adapters/, and their
                          // internal crate::adapters::iface keeps the
                          // established fixture stub)
#[path = "../../../../src/event.rs"]
pub mod event_adapter;   // VERBATIM event.rs (W4.6.1 — the 3am log;
                          // "event" is the watcher suite's stub)
#[path = "../../../../src/diff.rs"]
pub mod diff;            // VERBATIM diff.rs (W4.6.1 — the LCS diff)
#[path = "rpc_mode.rs"]
pub mod rpc_mode;        // W4.6.3 PrivReq/PrivRsp wire corpus + replay

use std::io::{BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{:02x}", b)).collect()
}

fn trim_end_ns(s: &str) -> &str {
    s.trim_end_matches(|c| c == '\n' || c == ' ')
}

fn classify_readcapped(r: &Result<String, String>) -> String {
    match r {
        Ok(_) => "ok".to_string(),
        Err(e) => {
            if e.contains("file exceeds") {
                "too_big".to_string()
            } else if e.contains("not UTF-8") {
                "not_utf8".to_string()
            } else {
                "open_err".to_string()
            }
        }
    }
}

fn classify_regfile(r: &Result<Option<String>, String>) -> String {
    match r {
        Ok(None) => "absent".to_string(),
        Ok(Some(_)) => panic!("classify_regfile called on Ok(Some)"),
        Err(e) => {
            if e.contains("not a regular file") {
                "not_regular".to_string()
            } else {
                "io_err".to_string()
            }
        }
    }
}

fn mode_of(p: &Path) -> i32 {
    match std::fs::metadata(p) {
        Ok(m) => (m.permissions().mode() & 0o777) as i32,
        Err(_) => -1,
    }
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or("main".to_string());

    if mode == "main" {
        println!("start=main");

        // sha256 (the real sha2-crate path)
        println!("sha256.abc={}", sys::sha256_hex("abc"));
        println!("sha256.empty={}", sys::sha256_hex(""));
        let million = "a".repeat(1 << 20);
        println!("sha256.million_a={}", sys::sha256_hex(&million));
        let over = "a".repeat((1 << 20) + 1);
        println!("sha256.over1m=ok,{}", sys::sha256_hex(&over).len());

        // time sanity
        let t = sys::now();
        let ms = sys::now_ms() as u64;
        println!("now.sane={}", if t > 0 && t < 4_102_444_800 { "yes" } else { "no" });
        println!("now_ms.sane={}", if ms > 0 && ms >= t * 1000 { "yes" } else { "no" });

        // Run: sysctl capture
        match sys::run("/sbin/sysctl", &["-n", "kern.osrelease"]) {
            Ok((code, out, err)) => {
                println!("run.osrelease.code={}", code);
                println!("run.osrelease.stdout={}", trim_end_ns(&out));
                println!(
                    "run.osrelease.stderr_empty={}",
                    if err.is_empty() { "yes" } else { "no" }
                );
            }
            Err(_) => println!("run.osrelease.code=ERR"),
        }

        // Run: missing binary
        println!(
            "run.missing={}",
            if sys::run("/nonexistent/omnid-no-such", &[]).is_ok() {
                "ok"
            } else {
                "err"
            }
        );

        // Run: printf with invalid UTF-8 -> lossy capture
        match sys::run("/usr/bin/printf", &["\\377ab\\303\\310"]) {
            Ok((code, out, _)) if code == 0 => {
                println!("run.printf.code=0");
                println!("run.printf.out_hex={}", hex(&out));
            }
            _ => println!("run.printf.code=ERR"),
        }

        // fixtures
        let dir: PathBuf = format!("/tmp/w4sys-{}", std::process::id()).into();
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("mkdir fixture dir");

        // read_file_capped
        let exact = dir.join("exact");
        std::fs::write(&exact, "x".repeat(100)).unwrap();
        let small = dir.join("small");
        std::fs::write(&small, "hi").unwrap();
        let notutf8 = dir.join("notutf8");
        std::fs::write(&notutf8, [0xFFu8, b'x']).unwrap();

        match sys::read_file_capped(&exact, 100) {
            Ok(s) => println!("readcapped.exact100=ok,{}", s.len()),
            Err(e) => println!("readcapped.exact100=err:{}", classify_readcapped(&Err(e))),
        }
        println!(
            "readcapped.over=err:{}",
            classify_readcapped(&sys::read_file_capped(&exact, 99))
        );
        println!(
            "readcapped.missing=err:{}",
            classify_readcapped(&sys::read_file_capped(&dir.join("missing-file"), 100))
        );
        println!(
            "readcapped.notutf8=err:{}",
            classify_readcapped(&sys::read_file_capped(&notutf8, 100))
        );
        match sys::read_file_capped(&small, 64 * 1024) {
            Ok(s) => println!("readcapped.small=ok,{}", s.len()),
            Err(e) => println!("readcapped.small=err:{}", classify_readcapped(&Err(e))),
        }

        // read_regfile (the planted-FIFO class, live)
        let fifo = dir.join("planted.fifo");
        let cpath = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes().to_vec())
            .unwrap();
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);

        println!(
            "regfile.missing={}",
            classify_regfile(&sys::read_regfile(&dir.join("missing-file")))
        );
        match sys::read_regfile(&small) {
            Ok(Some(s)) => println!("regfile.regular=present,{}", s),
            Ok(None) => println!("regfile.regular=absent"),
            Err(e) => println!("regfile.regular={}", classify_regfile(&Err(e))),
        }
        let t0 = std::time::Instant::now();
        let fr = sys::read_regfile(&fifo);
        println!("regfile.fifo=err:{}", classify_regfile(&fr));
        println!(
            "regfile.fifo_fast={}",
            if t0.elapsed().as_secs() < 5 { "yes" } else { "no" }
        );
        println!(
            "regfile.dir={}",
            classify_regfile(&sys::read_regfile(&dir))
        );

        // read_file_or_default
        println!(
            "readfile_or_default.missing=ok,{}",
            sys::read_file_or_default(&dir.join("missing-file")).len()
        );
        println!(
            "readfile_or_default.regular=ok,{}",
            sys::read_file_or_default(&small).len()
        );
        println!(
            "readfile_or_default.fifo=ok,{}",
            sys::read_file_or_default(&fifo).len()
        );

        // atomic_write: slots 0,1 (replace), 2 (mode644), 3 (stale retry)
        println!(
            "atomic.first={}",
            if sys::atomic_write(&dir.join("a.conf"), "first", 0o600).is_ok() {
                "ok"
            } else {
                "err"
            }
        );
        match sys::atomic_write(&dir.join("a.conf"), "second", 0o600) {
            Ok(()) => println!(
                "atomic.replace=ok,{}",
                std::fs::read_to_string(dir.join("a.conf")).unwrap()
            ),
            Err(_) => println!("atomic.replace=err"),
        }
        match sys::atomic_write(&dir.join("c.conf"), "m", 0o644) {
            Ok(()) => println!("atomic.mode644=ok,{}", mode_of(&dir.join("c.conf"))),
            Err(_) => println!("atomic.mode644=err"),
        }
        // the stale tmp collides with slot 3 exactly (fetch_add: 0,1,2 used)
        let stale = dir.join(format!(
            "b.conf.tmpnew-{}-3",
            std::process::id()
        ));
        std::fs::write(&stale, "junk").unwrap();
        match sys::atomic_write(&dir.join("b.conf"), "third", 0o600) {
            Ok(()) => println!(
                "atomic.stale_tmp=ok,{}",
                std::fs::read_to_string(dir.join("b.conf")).unwrap()
            ),
            Err(_) => println!("atomic.stale_tmp=err"),
        }

        // sweep_tmpnew
        std::fs::write(dir.join("stale.tmpnew-123-4"), "x").unwrap();
        std::fs::write(dir.join("real.key"), "k").unwrap();
        sys::sweep_tmpnew(&dir);
        println!(
            "sweep.stale_gone={}",
            if dir.join("stale.tmpnew-123-4").exists() { "no" } else { "yes" }
        );
        println!(
            "sweep.real_kept={}",
            if dir.join("real.key").exists() { "yes" } else { "no" }
        );
        let leftovers = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name().to_string_lossy().contains(".tmpnew-")
            })
            .count();
        println!("atomic.no_leftovers={}", leftovers);

        let _ = std::fs::remove_dir_all(&dir);

        // socketpair: read_line_capped (BufRead semantics)
        let (a, mut b) = UnixStream::pair().expect("socketpair");
        let mut reader = BufReader::new(a);
        b.write_all(b"hello\nworld\n").unwrap();
        match sys::read_line_capped(&mut reader, 100) {
            Ok(l) => println!("readline.pair1=ok,hex:{}", hex(&l)),
            Err(_) => println!("readline.pair1=err:too_long"),
        }
        match sys::read_line_capped(&mut reader, 100) {
            Ok(l) => println!("readline.pair2=ok,hex:{}", hex(&l)),
            Err(_) => println!("readline.pair2=err:too_long"),
        }

        b.write_all(format!("{}\n", "y".repeat(99)).as_bytes()).unwrap();
        match sys::read_line_capped(&mut reader, 100) {
            Ok(l) => println!("readline.exact_cap_nl=ok,hex:{}", hex(&l)),
            Err(_) => println!("readline.exact_cap_nl=err:too_long"),
        }

        b.write_all("x".repeat(100).as_bytes()).unwrap();
        match sys::read_line_capped(&mut reader, 100) {
            Ok(_) => println!("readline.cap_no_nl=ok"),
            Err(_) => println!("readline.cap_no_nl=err:too_long"),
        }

        b.write_all(format!("{}\n", "z".repeat(150)).as_bytes()).unwrap();
        match sys::read_line_capped(&mut reader, 100) {
            Ok(_) => println!("readline.over_cap=ok"),
            Err(_) => println!("readline.over_cap=err:too_long"),
        }

        b.write_all(b"tail").unwrap();
        drop(b);
        match sys::read_line_capped(&mut reader, 100) {
            Ok(l) => println!("readline.eof_partial=ok,hex:{}", hex(&l)),
            Err(_) => println!("readline.eof_partial=err:too_long"),
        }

        // socketpair: timeouts + peer credentials
        let (a2, _b2) = UnixStream::pair().expect("socketpair");
        println!("peer.root={}", if sys::peer_is_root(&a2) { "yes" } else { "no" });
        sys::set_socket_timeouts(&a2, 3);
        let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                a2.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &mut tv as *mut libc::timeval as *mut libc::c_void,
                &mut len,
            )
        };
        println!(
            "socktime.rcv={}",
            if rc == 0 && tv.tv_sec == 3 { "3" } else { "other" }
        );

        // sysctl (safe names only)
        match sys::sysctl_get("kern.osrelease") {
            Ok(Some(s)) => println!("sysctl.get.osrelease=present,{}", s),
            Ok(None) => println!("sysctl.get.osrelease=absent"),
            Err(_) => println!("sysctl.get.osrelease=exec_err"),
        }
        println!(
            "sysctl.get.unknown={}",
            match sys::sysctl_get("omnid.no.such.knob") {
                Ok(None) => "absent",
                Ok(Some(_)) => "present",
                Err(_) => "exec_err",
            }
        );
        println!(
            "sysctl.set.unknown={}",
            if sys::sysctl_set("omnid.no.such.knob", "1").is_ok() {
                "ok"
            } else {
                "err"
            }
        );

        // resolv.conf read (hashed via the REAL sha2 path)
        match sys::resolv_read() {
            Ok(s) => println!("resolv.read=ok,sha:{}", sys::sha256_hex(&s)),
            Err(_) => println!("resolv.read=open_err"),
        }

        // syslog probe
        sys::syslog(3, "omnid w4-sys-test ORACLE probe");
        std::thread::sleep(std::time::Duration::from_secs(1));
        println!(
            "syslog.found={}",
            if std::fs::read_to_string("/var/log/messages")
                .map(|m| m.contains("omnid w4-sys-test ORACLE probe"))
                .unwrap_or(false)
            {
                "yes"
            } else {
                "no"
            }
        );

        println!("end=main");
    } else if mode == "harden-child" {
        println!("start=harden-child");
        match sys::harden_child() {
            Ok(()) => println!("harden.child=ok"),
            Err(_) => {
                println!("harden.child=err");
                println!("end=harden-child");
                return;
            }
        }
        // probe 1: a non-unveiled path must be refused
        let fd = unsafe { libc::open(c"/etc/master.passwd".as_ptr(), libc::O_RDONLY) };
        if fd < 0 {
            println!("probe.master.passwd=open_err");
        } else {
            unsafe { libc::close(fd) };
            println!("probe.master.passwd=OPENED_BAD");
        }
        // probe 2: /dev/null (unveiled rw) must accept a write
        let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY) };
        if fd >= 0 {
            unsafe {
                libc::write(fd, b"x".as_ptr() as *const libc::c_void, 1);
                libc::close(fd);
            }
            println!("probe.devnull.write=ok");
        } else {
            println!("probe.devnull.write=open_err");
        }
        // probe 3: exec must be refused (no exec promise)
        let argv: [*const libc::c_char; 2] =
            [c"/bin/sh".as_ptr(), std::ptr::null()];
        let rc = unsafe { libc::execv(c"/bin/sh".as_ptr(), argv.as_ptr()) };
        println!("probe.exec_sh={}", if rc == -1 { "err" } else { "EXECED_BAD" });
        println!("end=harden-child");
    } else if mode == "harden-parent" {
        println!("start=harden-parent");
        match sys::harden_parent() {
            Ok(()) => println!("harden.parent=ok"),
            Err(_) => {
                println!("harden.parent=err");
                println!("end=harden-parent");
                return;
            }
        }
        let fd = unsafe { libc::open(c"/etc/master.passwd".as_ptr(), libc::O_RDONLY) };
        if fd < 0 {
            println!("probe.master.passwd=open_err");
        } else {
            unsafe { libc::close(fd) };
            println!("probe.master.passwd=OPENED_BAD");
        }
        let fd = unsafe { libc::open(c"/dev/pf".as_ptr(), libc::O_RDWR) };
        if fd >= 0 {
            unsafe { libc::close(fd) };
            println!("probe.dev_pf=ok");
        } else {
            println!("probe.dev_pf=open_err");
        }
        println!("end=harden-parent");
    } else if mode == "daemon-fds" {
        let t0 = std::time::Instant::now();
        let r = sys::run("/bin/sh", &["-c", "sleep 5 >/dev/null 2>&1 &"]);
        println!("daemon_fds.ms={}", t0.elapsed().as_millis());
        match r {
            Ok((code, _out, _err)) => println!("daemon_fds.code={}", code),
            Err(_) => println!("daemon_fds.code=ERR"),
        }
    } else if mode == "iked-root-write" {
        use std::os::unix::fs::MetadataExt;
        let w = sys::iked_validate_write("# W7 owner probe\n");
        println!("iked_write.ok={}", if w.is_ok() { "yes" } else { "no" });
        match std::fs::symlink_metadata(sys::IKED_VALIDATE_TMP) {
            Ok(m) => println!("iked_write.uid={}", m.uid()),
            Err(_) => println!("iked_write.uid=-1"),
        }
        match sys::run(privsep::IKED, &["-n", "-f", sys::IKED_VALIDATE_TMP]) {
            Ok((code, _out, _err)) => println!("iked_write.code={}", code),
            Err(_) => println!("iked_write.code=ERR"),
        }
    } else if mode == "rpc-generate" {
        rpc_mode::generate();
    } else if mode == "rpc" {
        rpc_mode::check(
            &std::env::args().nth(2).expect("rpc corpus path"),
            &std::env::args().nth(3).expect("rpc invalid corpus path"),
        );
    } else if mode == "privsep" {
        privsep_mode::run();
    } else if mode == "store" {
        store_mode::run();
    } else if mode == "watcher" {
        watcher_mode::run();
    } else if mode == "sysctl" {
        sysctl_mode::run();
    } else if mode == "resolver" {
        resolver_mode::run();
    } else if mode == "route" {
        route_mode::run();
    } else if mode == "unbound" {
        unbound_mode::run();
    } else if mode == "dhcpd" {
        dhcpd_mode::run();
    } else if mode == "iked" {
        iked_mode::run();
    } else if mode == "bgpd" {
        bgpd_mode::run();
    } else if mode == "wg" {
        wg_mode::run();
    } else if mode == "iface" {
        iface_mode::run();
    } else if mode == "pf" {
        pf_mode::run();
    } else if mode == "registry" {
        registry_mode::run();
    } else if mode == "event" {
        event_mode::run();
    } else if mode == "toml" {
        toml_mode::run();
    } else {
        println!("unknown mode");
    }
}

mod watcher_mode {
    use crate::store::Store;
    use crate::watcher;
    use std::path::PathBuf;

    pub fn run() {
        let root = std::env::args().nth(2).expect("fixture root");
        let store = Store::at(PathBuf::from(root));
        watcher::spawn(store);   // verbatim: the thread + loop
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }
}

mod resolver_mode {
    use crate::model::Config;
    use crate::resolver_adapter as rs;
    use crate::sys;
    use serde_json::Value;
    use std::path::Path;

    fn escape(s: &str) -> String {
        s.replace('\\', "\\\\").replace('\n', "\\n")
    }

    fn report(tag: &str, r: Result<(), String>) {
        match r {
            Ok(()) => println!("{}=ok", tag),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    fn dhcp_cfg(names: &str, unbound_enabled: bool) -> Config {
        //  "em0,em1" -> [interfaces.emN] dhcp = true (+ [unbound])
        let mut toml = String::new();
        for n in names.split(',').filter(|s| !s.is_empty()) {
            toml.push_str(&format!(
                "[interfaces.{}]\ndhcp = true\nup = true\n",
                n
            ));
        }
        if unbound_enabled {
            toml.push_str(
                "[unbound]\nenabled = true\nforwarders = [\"9.9.9.9\"]\n");
        }
        let c = Config::parse(&toml).expect("parse");
        c.check().expect("check");
        c
    }

    pub fn run() {
        let root = std::env::args().nth(2).expect("fixture root");
        std::env::set_var("W4_RESOLV_ROOT", &root);

        let live = format!("{}/live-resolv.conf", root);
        let flag = format!("{}/dhcpleased-down", root);
        let dhcp_art = format!("{}/dhcpleased-artifact.conf", root);
        let resolv_art = format!("{}/resolv-artifact.conf", root);
        let fail_art = format!("{}/resolv-artifact-stub-fail.conf", root);
        let seedp = format!("{}/resolv-seed", root);

        let set = |p: &str, c: &str| {
            sys::atomic_write(Path::new(p), c, 0o600).unwrap()
        };
        let clear = |p: &str| {
            let _ = std::fs::remove_file(p);
        };
        let read = |p: &str| {
            sys::read_file_or_default(Path::new(p))
        };

        //  g.* : generate_dhcpleased
        println!("g.empty={}", escape(&rs::generate_dhcpleased(&Config::empty())));
        {
            let mut c = Config::empty();
            c.interfaces.insert("em1".into(),
                model_iface(true));   // out of order
            c.interfaces.insert("em0".into(), model_iface(true));
            c.interfaces.insert("lo9".into(), model_iface(false));
            println!("g.two={}", escape(&rs::generate_dhcpleased(&c)));
        }

        //  dr.* : desired_resolv
        println!("dr.absent={}",
            if rs::desired_resolv(&Config::empty(), Path::new(&seedp))
                .unwrap().is_some() { "present" } else { "none" });
        {
            let c = Config::parse("[unbound]\nenabled = false\n").unwrap();
            c.check().unwrap();
            println!("dr.disabled={}",
                if rs::desired_resolv(&c, Path::new(&seedp))
                    .unwrap().is_some() { "present" } else { "none" });
        }
        {
            let c = dhcp_cfg("", true);
            println!("dr.managed={}",
                escape(&rs::desired_resolv(&c, Path::new(&seedp))
                    .unwrap().unwrap()));
        }

        //  v.* : validate
        set(&live, "# resolvd: em0\nnameserver 1.2.3.4\n");
        clear(&flag);
        report("v.ok", rs::validate(&dhcp_cfg("em0", true)));

        set(&live, "# resolvd: veb0 veb1\n");
        report("v.war", rs::validate(&dhcp_cfg("em0", true)));

        set(&flag, "down");
        report("v.down", rs::validate(&dhcp_cfg("em0,em1", false)));
        clear(&flag);

        //  a.* : apply
        set(&live, "nameserver 1.2.3.4\n");
        clear(&seedp);
        set(&dhcp_art, "OLD");
        report("a.dhcp", rs::apply(
            &dhcp_cfg("em0,em1", false),
            &Config::empty(),
            Path::new(&dhcp_art),
            Path::new(&resolv_art),
            Path::new(&seedp),
        ));
        println!("a.dhcpart={}", escape(&read(&dhcp_art)));

        set(&live, "nameserver 1.2.3.4\n");
        clear(&resolv_art);
        report("a.managed", rs::apply(
            &dhcp_cfg("", true),
            &Config::empty(),
            Path::new(&dhcp_art),
            Path::new(&resolv_art),
            Path::new(&seedp),
        ));
        println!("a.resolvart={}", escape(&read(&resolv_art)));

        set(&live,
            "nameserver 127.0.0.1\nlookup file bind\nnameserver 9.9.9.9\n");
        report("a.converged", rs::apply(
            &dhcp_cfg("", true),
            &Config::empty(),
            Path::new(&dhcp_art),
            Path::new(&resolv_art),
            Path::new(&seedp),
        ));

        set(&live, "nameserver 127.0.0.1\nlookup file bind\n");
        set(&seedp, "operator content\n");
        report("a.restore", rs::apply(
            &Config::empty(),
            &Config::empty(),
            Path::new(&dhcp_art),
            Path::new(&resolv_art),
            Path::new(&seedp),
        ));
        println!("a.restored={}", escape(&read(&resolv_art)));

        set(&live, "nameserver 1.2.3.4\n");
        report("a.no_restore", rs::apply(
            &Config::empty(),
            &Config::empty(),
            Path::new(&dhcp_art),
            Path::new(&resolv_art),
            Path::new(&seedp),
        ));

        set(&live, "nameserver 1.2.3.4\n");
        report("a.deploy_fail", rs::apply(
            &dhcp_cfg("", true),
            &Config::empty(),
            Path::new(&dhcp_art),
            Path::new(&fail_art),
            Path::new(&seedp),
        ));

        //  ver.* : verify
        set(&live, "nameserver 127.0.0.1\nlookup file bind\n");
        set(&dhcp_art, &rs::generate_dhcpleased(&dhcp_cfg("em0,em1", false)));
        report("ver.ok", rs::verify(
            &dhcp_cfg("em0,em1", true),
            Path::new(&dhcp_art),
            Path::new(&seedp),
        ));

        set(&flag, "down");
        report("ver.down", rs::verify(
            &dhcp_cfg("em0", false),
            Path::new(&dhcp_art),
            Path::new(&seedp),
        ));
        clear(&flag);

        set(&dhcp_art, "TAMPER");
        report("ver.artifact", rs::verify(
            &dhcp_cfg("em0", false),
            Path::new(&dhcp_art),
            Path::new(&seedp),
        ));

        set(&dhcp_art, &rs::generate_dhcpleased(&dhcp_cfg("em0", false)));
        set(&live, "nameserver 1.2.3.4\n");
        report("ver.prefix", rs::verify(
            &dhcp_cfg("em0", true),
            Path::new(&dhcp_art),
            Path::new(&seedp),
        ));

        //  sl.* : state_line
        set(&resolv_art, "nameserver 127.0.0.1\nlookup file bind\n");
        println!("sl.present={}",
            rs::state_line(Path::new(&resolv_art)).unwrap());
        println!("sl.none={}",
            rs::state_line(Path::new(&format!("{}/no-such-artifact", root)))
                .unwrap());
        set(&flag, "down");
        println!("sl.down={}",
            rs::state_line(Path::new(&resolv_art)).unwrap());
        clear(&flag);

        //  d.* : drift
        let dv: Value = rs::drift(
            &Config::empty(),
            Path::new(&dhcp_art),
            Path::new(&seedp),
        );
        println!("d.empty={}", serde_json::to_string(&dv).unwrap());

        set(&dhcp_art, "TAMPER");
        set(&live, "nameserver 1.2.3.4\n");
        set(&flag, "down");
        let dv: Value = rs::drift(
            &dhcp_cfg("em0,em1", true),
            Path::new(&dhcp_art),
            Path::new(&seedp),
        );
        println!("d.combined={}", serde_json::to_string(&dv).unwrap());
        clear(&flag);
    }

    fn model_iface(dhcp: bool) -> crate::model::InterfaceCfg {
        let mut i = crate::model::InterfaceCfg::default();
        i.dhcp = dhcp;
        i.up = Some(true);
        i
    }
}

mod route_mode {
    use crate::model::Config;
    use crate::route_adapter as rt;
    use crate::sys;
    use serde_json::Value;
    use std::path::Path;

    fn parse(toml: &str) -> Config {
        //  parse-only (no model check): the failure cases carry
        //  harness-scripted tokens model::check would reject
        Config::parse(toml).expect("parse")
    }

    fn gw_cfg(prefixes: &[(&str, &str)]) -> Config {
        let mut t = String::from("[routing.static]\n");
        for (p, g) in prefixes {
            t.push_str(&format!(
                "\"{}\" = {{ gateway = \"{}\" }}\n", p, g));
        }
        parse(&t)
    }

    fn if_cfg(prefixes: &[(&str, &str)]) -> Config {
        let mut t = String::from("[routing.static]\n");
        for (p, i) in prefixes {
            t.push_str(&format!(
                "\"{}\" = {{ interface = \"{}\" }}\n", p, i));
        }
        parse(&t)
    }

    fn mixed(gws: &[(&str, &str)], ifs: &[(&str, &str)],
             ifaces: &[(&str, bool, &str)]) -> Config {
        let mut t = String::from("[routing.static]\n");
        for (p, g) in gws {
            t.push_str(&format!(
                "\"{}\" = {{ gateway = \"{}\" }}\n", p, g));
        }
        for (p, i) in ifs {
            t.push_str(&format!(
                "\"{}\" = {{ interface = \"{}\" }}\n", p, i));
        }
        for (n, create, ips) in ifaces {
            t.push_str(&format!(
                "[interfaces.{}]\ncreate = {}\nips = [{}]\n",
                n, create, ips));
        }
        parse(&t)
    }

    fn show_get(r: &Result<Option<(Option<String>, String,
                                    Option<String>)>, String>)
        -> String
    {
        match r {
            Err(e) => format!("err:{}", e),
            Ok(None) => "absent".to_string(),
            Ok(Some((g, i, a))) => format!(
                "present,gw={},if={},ifa={}",
                g.as_deref().unwrap_or("-"),
                i,
                a.as_deref().unwrap_or("-")),
        }
    }

    fn report(tag: &str, r: Result<(), String>) {
        match r {
            Ok(()) => println!("{}=ok", tag),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    pub fn run() {
        let root = std::env::args().nth(2).expect("fixture root");
        std::env::set_var("W4_ROUTE_ROOT", &root);
        std::fs::create_dir_all(format!("{}/routes", root)).unwrap();
        std::fs::create_dir_all(format!("{}/ifaces", root)).unwrap();

        let seed_route = |p: &str, code: i32, out: &str, err: &str| {
            let enc = p.replace('/', "_");
            sys::atomic_write(
                Path::new(&format!("{}/routes/{}.txt", root, enc)),
                &format!("code={}\n---\n{}---{}", code, out, err),
                0o600,
            ).unwrap();
        };
        let seed_iface = |n: &str, addrs: &str| {
            sys::atomic_write(
                Path::new(&format!("{}/ifaces/{}.txt", root, n)),
                addrs, 0o600,
            ).unwrap();
        };

        //  g.* : get
        seed_route("10.98.0.0/24", 0,
            "   route to: 10.98.0.0\ndestination: 10.98.0.0\n       mask: 255.255.255.0\n    gateway: 127.0.1.1\n  interface: lo1\n", "");
        println!("get.gateway={}", show_get(&rt::get("10.98.0.0/24")));
        println!("get_line.gateway={}",
            rt::get_line("10.98.0.0/24").unwrap());

        seed_route("10.99.0.0/24", 0,
            "   route to: 10.99.1.0\ndestination: 10.99.1.0\n       mask: 255.255.255.0\n  interface: wg0\n if address: 10.99.9.1\n   priority: 8 (static)\n      flags: <UP,DONE,STATIC>\n", "");
        println!("get.iface={}", show_get(&rt::get("10.99.0.0/24")));
        println!("get_line.iface={}", rt::get_line("10.99.0.0/24").unwrap());

        seed_route("10.96.0.0/24", 1, "route: not in table\n", "");
        println!("get.absent_stdout={}",
            show_get(&rt::get("10.96.0.0/24")));

        seed_route("10.95.0.0/24", 1, "", "route: not in table\n");
        println!("get.absent_stderr={}",
            show_get(&rt::get("10.95.0.0/24")));

        seed_route("10.99.7.1/32", 0,
            "   route to: default\ndestination: default\n    gateway: 1.2.3.4\n  interface: em0\n", "");
        println!("get.host_fallthrough={}",
            show_get(&rt::get("10.99.7.1/32")));

        seed_route("10.99.7.2/32", 0,
            "   route to: 10.99.7.2\ndestination: 10.99.7.2\n    gateway: 127.0.1.1\n  interface: lo1\n", "");
        println!("get.host_exact={}",
            show_get(&rt::get("10.99.7.2/32")));

        seed_route("10.94.0.0/24", -1, "", "");
        println!("get.signal={}", show_get(&rt::get("10.94.0.0/24")));

        seed_route("10.93.0.0/24", 2, "",
            "route: writing to routing socket: something\n");
        println!("get.baderr={}", show_get(&rt::get("10.93.0.0/24")));

        //  u.* : union_prefixes
        {
            let c = mixed(&[("10.98.0.0/24", "127.0.1.1"),
                            ("10.99.7.1/32", "127.0.1.1")],
                          &[("10.99.0.0/24", "wg0")], &[]);
            let old = gw_cfg(&[("10.98.0.0/24", "127.0.1.1"),
                               ("10.97.0.0/24", "127.0.1.1")]);
            println!("u.union={}",
                rt::union_prefixes(&c, &old).join(", "));
        }

        //  iface fixtures
        seed_iface("wg0", "addr 10.99.9.1\n");
        seed_iface("wg-noaddr", "");

        //  v.* : validate
        report("v.ok", rt::validate(
            &if_cfg(&[("10.99.0.0/24", "wg0")])));
        report("v.will_exist", rt::validate(
            &mixed(&[], &[("10.98.1.0/24", "wg-new")],
                   &[("wg-new", true, "\"10.99.9.9/32\"")])));
        report("v.noaddr", rt::validate(
            &if_cfg(&[("10.98.2.0/24", "wg-noaddr")])));
        report("v.nosuch", rt::validate(
            &if_cfg(&[("10.98.3.0/24", "wg-missing")])));

        //  a.* : apply
        report("a.matched", rt::apply(
            &gw_cfg(&[("10.98.0.0/24", "127.0.1.1")]),
            &Config::empty()));

        seed_route("10.91.0.0/24", 0,
            "destination: 10.91.0.0\n    gateway: 9.9.9.9\n  interface: lo1\n", "");
        report("a.mismatch", rt::apply(
            &gw_cfg(&[("10.91.0.0/24", "127.0.1.1")]),
            &Config::empty()));

        seed_route("10.90.0.0/24", 0,
            "destination: 10.90.0.0\n  interface: wg0\n if address: 10.99.9.2\n", "");
        report("a.iface_renumber", rt::apply(
            &if_cfg(&[("10.90.0.0/24", "wg0")]),
            &Config::empty()));

        report("a.absent_add", rt::apply(
            &gw_cfg(&[("10.89.0.0/24", "127.0.1.1")]),
            &Config::empty()));

        seed_route("10.88.0.0/24", 0,
            "destination: 10.88.0.0\n    gateway: 127.0.1.1\n  interface: lo1\n", "");
        {
            let old = gw_cfg(&[("10.88.0.0/24", "127.0.1.1"),
                               ("10.87.0.0/24", "127.0.1.1")]);
            report("a.removed", rt::apply(&Config::empty(), &old));
        }

        report("a.add_fail", rt::apply(
            &gw_cfg(&[("10.86.0.0/24", "stub-fail.gw")]),
            &Config::empty()));

        seed_route("stub-fail.0.0.0/24", 0,
            "destination: stub\n  interface: lo1\n", "");
        {
            let c = gw_cfg(&[("stub-fail.0.0.0/24", "127.0.1.1")]);
            report("a.del_fail", rt::apply(&Config::empty(), &c));
        }

        //  ver.* : verify
        seed_route("10.85.0.0/24", 0,
            "destination: 10.85.0.0\n    gateway: 127.0.1.1\n  interface: lo1\n", "");
        report("ver.ok", rt::verify(
            &gw_cfg(&[("10.85.0.0/24", "127.0.1.1")])));
        report("ver.mismatch", rt::verify(
            &gw_cfg(&[("10.85.0.0/24", "9.9.9.9")])));
        report("ver.missing", rt::verify(
            &gw_cfg(&[("10.84.0.0/24", "127.0.1.1")])));

        //  d.* : drift
        seed_route("10.82.0.0/24", 0,
            "destination: 10.82.0.0\n  interface: lo1\n", "");
        {
            let c = gw_cfg(&[("10.83.0.0/24", "127.0.1.1"),
                             ("10.85.0.0/24", "127.0.1.1")]);
            let old = if_cfg(&[("10.82.0.0/24", "lo1")]);
            let old = {
                let mut o = old;
                o.routing.static_routes.insert(
                    "10.81.0.0/24".into(),
                    crate::model::StaticRoute {
                        gateway: Some("127.0.1.1".into()),
                        interface: None,
                    });
                o
            };
            let dv: Value = rt::drift(&c, &old);
            println!("d.drift={}", serde_json::to_string(&dv).unwrap());
        }
    }
}

mod unbound_mode {
    use crate::model::Config;
    use crate::unbound_adapter as ub;
    use crate::sys;
    use std::path::Path;

    fn escape(s: &str) -> String {
        s.replace('\\', "\\\\").replace('\t', "\\t")
         .replace('\n', "\\n")
    }

    fn report(tag: &str, r: Result<(), String>) {
        match r {
            Ok(()) => println!("{}=ok", tag),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    fn report_text(tag: &str, r: Result<String, String>) {
        match r {
            Ok(t) => println!("{}={}", tag, escape(&t)),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    fn full_cfg(enabled: bool) -> Config {
        let c = Config::parse(
            "[unbound]\nenabled = true\nlisten = [\"vether0\"]\n\
             access = [\"10.10.0.0/24\", \"10.99.0.0/16\"]\n\
             forwarders = [\"9.9.9.9\", \"1.1.1.1\"]\n\
             [unbound.records]\n\
             \"printer.edge.lan\" = \"10.10.0.50\"\n\
             \"nas.edge.lan\" = \"10.10.0.51\"\n\
             \"gw.other.lan\" = \"192.168.50.1\"\n").unwrap();
        let mut c = c;
        c.unbound.as_mut().unwrap().enabled = enabled;
        c.check().unwrap();
        c
    }

    fn dot_cfg() -> Config {
        let c = Config::parse(
            "[unbound]\nenabled = true\ndnssec = true\n\
             tls_upstream = true\n\
             forwarders = [\"9.9.9.9#dns.quad9.net\", \
             \"149.112.112.112#dns.quad9.net\"]\n").unwrap();
        c.check().unwrap();
        c
    }

    fn listen_cfg(names: &str, declare: bool) -> Config {
        let mut t = format!(
            "[unbound]\nenabled = true\nlisten = [{}]\n\
             forwarders = [\"9.9.9.9\"]\n", names);
        if declare {
            t.push_str(
                "[interfaces.wgnew]\ncreate = true\n\
                 ips = [\"10.99.9.9/32\"]\n");
        }
        let c = Config::parse(&t).unwrap();
        c.check().unwrap();
        c
    }

    pub fn run() {
        let root = std::env::args().nth(2).expect("fixture root");
        std::env::set_var("W4_SVC_ROOT", &root);
        std::env::set_var("W4_ROUTE_ROOT", &root);   // the iface stub
        let tmpd = format!("{}/tmpu", root);
        let art = format!("{}/unbound-artifact.conf", root);
        std::fs::create_dir_all(&tmpd).unwrap();

        let set = |p: &str, c: &str| {
            sys::atomic_write(Path::new(p), c, 0o600).unwrap()
        };
        let clear = |p: &str| { let _ = std::fs::remove_file(p); };

        //  g.* : generate
        report_text("g.empty", ub::generate(&Config::empty()));
        report_text("g.full", ub::generate(&full_cfg(true)));
        report_text("g.dot", ub::generate(&dot_cfg()));
        report_text("g.stopped", ub::generate(&full_cfg(false)));

        //  iface fixture: vether0 exists
        std::fs::create_dir_all(format!("{}/ifaces", root)).unwrap();
        set(&format!("{}/ifaces/vether0.txt", root),
            "addr 10.10.0.1\n");
        set(&format!("{}/checkconf-result.txt", root), "ok");

        report_text("g.listen", ub::generate(
            &listen_cfg("\"vether0\", \"wgnew\"", true)));
        //  val.ok
        report("val.ok", ub::validate(&full_cfg(true),
            Path::new(&tmpd)));
        report_text("val.artifact", Ok(std::fs::read_to_string(
            format!("{}/unbound-validate.conf", tmpd))
            .unwrap_or_default()));

        //  val.omit
        {
            let c = listen_cfg("\"vether0\", \"wgnew\"", true);
            report("val.omit", ub::validate(&c, Path::new(&tmpd)));
            report_text("val.omitart", Ok(std::fs::read_to_string(
                format!("{}/unbound-validate.conf", tmpd))
                .unwrap_or_default()));
        }

        //  val.nosuch
        report("val.nosuch", ub::validate(
            &listen_cfg("\"wgmiss\"", false),
            Path::new(&tmpd)));

        //  val.fail / val.failout
        set(&format!("{}/checkconf-result.txt", root),
            "fail:cfg error: syntax error in line 3");
        report("val.fail", ub::validate(&full_cfg(true),
            Path::new(&tmpd)));
        set(&format!("{}/checkconf-result.txt", root),
            "failout:stdout cfg error");
        report("val.failout", ub::validate(&full_cfg(true),
            Path::new(&tmpd)));
        set(&format!("{}/checkconf-result.txt", root), "ok");

        //  a.* : apply
        set(&art, "OLD");
        clear(&format!("{}/svc-down", root));
        report("a.changed", ub::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));

        report("a.unchanged", ub::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));

        set(&format!("{}/svc-down", root), "down");
        report("a.not_running", ub::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/svc-down", root));

        report("a.disabled", ub::apply(&full_cfg(false),
            &Config::empty(), Path::new(&art)));

        report("a.teardown", ub::apply(&Config::empty(),
            &full_cfg(true), Path::new(&art)));

        set(&format!("{}/svc-down", root), "down");
        report("a.teardown_silent", ub::apply(&Config::empty(),
            &full_cfg(true), Path::new(&art)));
        clear(&format!("{}/svc-down", root));

        set(&art, "OLD");
        set(&format!("{}/start-fail", root), "x");
        report("a.start_fail", ub::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/start-fail", root));

        set(&format!("{}/svc-down", root), "down");
        report("a.no_come_up", ub::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/svc-down", root));

        set(&format!("{}/stop-fail", root), "x");
        report("a.stop_fail", ub::apply(&full_cfg(false),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/stop-fail", root));

        //  ver.* : verify
        set(&art, &ub::generate(&full_cfg(true)).unwrap());
        report("ver.ok", ub::verify(&full_cfg(true),
            Path::new(&art)));
        set(&format!("{}/svc-down", root), "down");
        report("ver.enabled_stopped", ub::verify(&full_cfg(true),
            Path::new(&art)));
        clear(&format!("{}/svc-down", root));
        report("ver.disabled_running", ub::verify(&full_cfg(false),
            Path::new(&art)));
        set(&art, "TAMPER");
        report("ver.artifact", ub::verify(&full_cfg(true),
            Path::new(&art)));

        //  sl.* : state_line
        set(&art, "nameserver 127.0.0.1\n");
        println!("sl.present={}",
            ub::state_line(Path::new(&art)).unwrap());
        println!("sl.none={}",
            ub::state_line(Path::new(&format!("{}/no-such", root)))
                .unwrap());

        //  d.* : drift
        let dv = ub::drift(&Config::empty(), &Config::empty(),
            Path::new(&art));
        println!("d.both_absent={}", serde_json::to_string(&dv).unwrap());
        set(&format!("{}/svc-down", root), "down");
        let dv = ub::drift(&full_cfg(true), &Config::empty(),
            Path::new(&art));
        println!("d.service={}", serde_json::to_string(&dv).unwrap());
        set(&art, "TAMPER");
        let dv = ub::drift(&full_cfg(true), &Config::empty(),
            Path::new(&art));
        println!("d.svc_artifact={}", serde_json::to_string(&dv).unwrap());
        set(&art, &ub::generate(&full_cfg(true)).unwrap());
        clear(&format!("{}/svc-down", root));
        let dv = ub::drift(&full_cfg(true), &Config::empty(),
            Path::new(&art));
        println!("d.insync={}", serde_json::to_string(&dv).unwrap());
        let dv = ub::drift(&Config::empty(), &full_cfg(true),
            Path::new(&art));
        println!("d.teardown_watch={}", serde_json::to_string(&dv).unwrap());
    }
}

mod dhcpd_mode {
    use crate::model::Config;
    use crate::dhcpd_adapter as dh;
    use crate::sys;
    use std::path::Path;

    fn escape(s: &str) -> String {
        s.replace('\\', "\\\\").replace('\t', "\\t")
         .replace('\n', "\\n")
    }

    fn report(tag: &str, r: Result<(), String>) {
        match r {
            Ok(()) => println!("{}=ok", tag),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    fn report_text(tag: &str, r: Result<String, String>) {
        match r {
            Ok(t) => println!("{}={}", tag, escape(&t)),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    fn full_cfg(enabled: bool, listen: &str) -> Config {
        let t = format!(
            "[dhcpd]\nenabled = {}\nlisten = [\"{}\"]\n\
             domain = \"edge.test\"\ndns = [\"10.10.0.1\"]\n\
             default_lease_time = 86400\n\
             max_lease_time = 172800\n\
             [dhcpd.subnets.\"10.10.0.0/24\"]\n\
             router = \"10.10.0.1\"\n\
             dns = [\"10.10.0.1\", \"10.10.0.2\"]\n\
             range = [\"10.10.0.100\", \"10.10.0.200\"]\n",
            enabled, listen);
        let c = Config::parse(&t).unwrap();
        c.check().unwrap();
        c
    }

    fn shared_cfg() -> Config {
        let t = "[dhcpd]\nenabled = true\nlisten = [\"vether0\"]\n\
                 [dhcpd.subnets.\"10.10.0.0/24\"]\n\
                 router = \"10.10.0.1\"\nshared_network = \"lan\"\n\
                 [dhcpd.subnets.\"10.10.1.0/24\"]\n\
                 router = \"10.10.1.1\"\nshared_network = \"lan\"\n\
                 [dhcpd.subnets.\"192.168.50.0/24\"]\n\
                 router = \"192.168.50.1\"\n";
        let c = Config::parse(t).unwrap();
        c.check().unwrap();
        c
    }

    fn hosts_cfg() -> Config {
        let t = "[dhcpd]\nenabled = true\nlisten = [\"vether0\"]\n\
                 [dhcpd.subnets.\"10.10.0.0/24\"]\n\
                 router = \"10.10.0.1\"\n\
                 [dhcpd.hosts.\"printer\"]\n\
                 mac = \"AA:BB:CC:DD:EE:FF\"\n\
                 address = \"10.10.0.50\"\n\
                 [dhcpd.hosts.\"nas-1\"]\n\
                 mac = \"aa:bb:cc:dd:ee:01\"\n\
                 address = \"10.10.0.51\"\n";
        let c = Config::parse(t).unwrap();
        c.check().unwrap();
        c
    }

    fn netmasks_cfg() -> Config {
        let t = "[dhcpd]\nenabled = true\nlisten = [\"vether0\"]\n\
                 [dhcpd.subnets.\"10.10.0.0/20\"]\n\
                 [dhcpd.subnets.\"10.10.8.0/23\"]\n";
        let c = Config::parse(t).unwrap();
        c.check().unwrap();
        c
    }

    pub fn run() {
        let root = std::env::args().nth(2).expect("fixture root");
        std::env::set_var("W4_SVC_ROOT", &root);
        let tmpd = format!("{}/tmpd", root);
        let art = format!("{}/dhcpd-artifact.conf", root);
        std::fs::create_dir_all(&tmpd).unwrap();

        let set = |p: &str, c: &str| {
            sys::atomic_write(Path::new(p), c, 0o600).unwrap()
        };
        let clear = |p: &str| { let _ = std::fs::remove_file(p); };

        //  g.* : generate
        report_text("g.empty", dh::generate(&Config::empty()));
        report_text("g.full", dh::generate(&full_cfg(true, "vether0")));
        report_text("g.shared", dh::generate(&shared_cfg()));
        report_text("g.hosts", dh::generate(&hosts_cfg()));
        report_text("g.netmasks", dh::generate(&netmasks_cfg()));

        //  val.* : validate
        set(&format!("{}/checkconf-result.txt", root), "ok");
        report("val.ok", dh::validate(
            &full_cfg(true, "vether0"), Path::new(&tmpd)));
        set(&format!("{}/checkconf-result.txt", root),
            "fail:Configuration file errors encountered");
        report("val.fail", dh::validate(
            &full_cfg(true, "vether0"), Path::new(&tmpd)));
        set(&format!("{}/checkconf-result.txt", root), "ok");

        //  a.* : apply
        set(&art, "OLD");
        clear(&format!("{}/svc-down", root));
        report("a.changed", dh::apply(&full_cfg(true, "vether0"),
            &Config::empty(), Path::new(&art)));

        report("a.unchanged", dh::apply(
            &full_cfg(true, "vether0"),
            &full_cfg(true, "vether0"), Path::new(&art)));

        report("a.listen_changed", dh::apply(
            &full_cfg(true, "vether1"),
            &full_cfg(true, "vether0"), Path::new(&art)));

        report("a.disabled", dh::apply(&full_cfg(false, "vether0"),
            &Config::empty(), Path::new(&art)));

        report("a.teardown", dh::apply(&Config::empty(),
            &full_cfg(true, "vether0"), Path::new(&art)));

        set(&format!("{}/svc-down", root), "down");
        report("a.teardown_silent", dh::apply(&Config::empty(),
            &full_cfg(true, "vether0"), Path::new(&art)));
        clear(&format!("{}/svc-down", root));

        set(&art, "OLD");
        set(&format!("{}/start-fail", root), "x");
        report("a.start_fail", dh::apply(&full_cfg(true, "vether0"),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/start-fail", root));

        set(&format!("{}/svc-down", root), "down");
        report("a.no_come_up", dh::apply(&full_cfg(true, "vether0"),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/svc-down", root));

        //  ver.* : verify
        set(&art, &dh::generate(&full_cfg(true, "vether0")).unwrap());
        report("ver.ok", dh::verify(&full_cfg(true, "vether0"),
            Path::new(&art)));
        set(&format!("{}/svc-down", root), "down");
        report("ver.enabled_stopped", dh::verify(
            &full_cfg(true, "vether0"), Path::new(&art)));
        clear(&format!("{}/svc-down", root));
        report("ver.disabled_running", dh::verify(
            &full_cfg(false, "vether0"), Path::new(&art)));
        set(&art, "TAMPER");
        report("ver.artifact", dh::verify(&full_cfg(true, "vether0"),
            Path::new(&art)));

        //  sl.* : state_line
        set(&art, "option domain-name \"x\";\n");
        println!("sl.present={}",
            dh::state_line(Path::new(&art)).unwrap());
        println!("sl.none={}",
            dh::state_line(Path::new(&format!("{}/no-such", root)))
                .unwrap());

        //  d.* : drift
        let dv = dh::drift(&Config::empty(), &Config::empty(),
            Path::new(&art));
        println!("d.both_absent={}", serde_json::to_string(&dv).unwrap());
        set(&format!("{}/svc-down", root), "down");
        let dv = dh::drift(&full_cfg(true, "vether0"),
            &Config::empty(), Path::new(&art));
        println!("d.service={}", serde_json::to_string(&dv).unwrap());
        set(&art, "TAMPER");
        let dv = dh::drift(&full_cfg(true, "vether0"),
            &Config::empty(), Path::new(&art));
        println!("d.svc_artifact={}", serde_json::to_string(&dv).unwrap());
        set(&art, &dh::generate(&full_cfg(true, "vether0")).unwrap());
        clear(&format!("{}/svc-down", root));
        let dv = dh::drift(&full_cfg(true, "vether0"),
            &Config::empty(), Path::new(&art));
        println!("d.insync={}", serde_json::to_string(&dv).unwrap());
    }
}

mod sysctl_mode {
    use crate::model::Config;
    use crate::sysctl_adapter as sc;
    use crate::sys;
    use serde_json::Value;
    use std::path::Path;

    fn config(knobs: &[(&str, &str)]) -> Config {
        let mut toml = String::from("[sysctl]\n");
        for (k, v) in knobs {
            toml.push_str(&format!("\"{}\" = \"{}\"\n", k, v));
        }
        let c = Config::parse(&toml).expect("parse");
        c.check().expect("check");
        c
    }

    fn escape(s: &str) -> String {
        s.replace('\\', "\\\\").replace('\n', "\\n")
    }

    fn report(tag: &str, r: Result<(), String>) {
        match r {
            Ok(()) => println!("{}=ok", tag),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    pub fn run() {
        let root = std::env::args().nth(2).expect("fixture root");
        let artifact = format!("{}/sysctl-artifact.conf", root);
        let ap = Path::new(&artifact);
        let read_artifact =
            || sys::read_file_or_default(ap);
        let seed = |p: &str, c: &str| {
            sys::atomic_write(Path::new(p), c, 0o600).unwrap()
        };

        //  live values (deterministic during the run; both sides
        //  read the same kernel)
        let somax_live = sc::get("kern.somaxconn")
            .unwrap().unwrap_or_else(|| "512".to_string());
        let fwd_live = sc::get("net.inet.ip.forwarding")
            .unwrap().unwrap_or_else(|| "1".to_string());
        let somax_next =
            (somax_live.parse::<u64>().unwrap() + 1).to_string();

        //  g.empty: unmanaged -> empty
        println!("g.empty={}", escape(&sc::generate(&Config::empty())));

        //  g.two: header + sorted lines (insert out of order)
        {
            let mut c = config(&[
                ("net.inet.ip.redirect", "0"),
                ("kern.somaxconn", "2048"),
                ("net.inet.ip.forwarding", "1"),
            ]);
            let _ = &mut c;   // BTreeMap sorts at iteration
            println!("g.two={}", escape(&sc::generate(&c)));
        }

        //  g.det: deterministic
        {
            let a = sc::generate(&config(&[("net.inet.ip.forwarding", "1")]));
            let b = sc::generate(&config(&[("net.inet.ip.forwarding", "1")]));
            println!("g.det={}", if a == b { "eq" } else { "ne" });
        }

        //  v.ok: real knobs, values matching live
        report("v.ok", sc::validate(&config(&[
            ("kern.somaxconn", &somax_live),
            ("net.inet.ip.forwarding", &fwd_live),
        ])));

        //  v.missing: a knob that does not exist
        report("v.missing", sc::validate(&config(&[
            ("kern.definitelynotaknob999", "1"),
        ])));

        //  v.refused: the scripted RPC refusal
        report("v.refused",
            sc::validate(&config(&[("stub.err.x", "1")])));

        //  a.apply1: one knob differs (set recorded), one in sync
        //  (skipped), artifact installed
        {
            let r = sc::apply(
                &config(&[
                    ("kern.somaxconn", &somax_next),
                    ("net.inet.ip.forwarding", &fwd_live),
                ]),
                &Config::empty(),
                ap,
            );
            report("a.apply1", r);
            println!("a.artifact1={}", escape(&read_artifact()));
        }

        //  a.never: both sections absent -> seeded artifact alone
        {
            let seedp = format!("{}/seed-artifact.conf", root);
            seed(&seedp, "SENTINEL\n");
            let r = sc::apply(
                &Config::empty(),
                &Config::empty(),
                Path::new(&seedp),
            );
            report("a.never", r);
            println!("a.artifact2={}",
                escape(&sys::read_file_or_default(Path::new(&seedp))));
        }

        //  a.emptied: section emptied after managing -> artifact
        //  regenerated empty
        {
            let mut old = Config::empty();
            old.sysctl
                .insert("kern.somaxconn".to_string(), "1".to_string());
            seed(&artifact, "OLD\n");
            let r = sc::apply(&Config::empty(), &old, ap);
            report("a.emptied", r);
            println!("a.artifact3={}", escape(&read_artifact()));
        }

        //  ver.ok: all in sync + artifact matches (apply first;
        //  no a.set lines: all skipped)
        {
            let insync = config(&[
                ("kern.somaxconn", &somax_live),
                ("net.inet.ip.forwarding", &fwd_live),
            ]);
            report("a.insync", sc::apply(&insync, &Config::empty(), ap));
            report("ver.ok", sc::verify(&insync, ap));
        }

        //  ver.drift: live differs from want
        report("ver.drift", sc::verify(
            &config(&[("kern.somaxconn", &somax_next)]), ap));

        //  ver.artifact: artifact tampered
        {
            seed(&artifact, "TAMPER");
            report("ver.artifact", sc::verify(
                &config(&[("kern.somaxconn", &somax_live)]), ap));
        }

        //  sl.seeded: installer-seed tolerant state line
        {
            let seld = format!(
                "# installer seed\n\nkern.somaxconn={}\n\
                 kern.definitelynotaknob999=1\nmalformedline\n\
                 stub.err.x=1\n",
                somax_live
            );
            seed(&artifact, &seld);
            println!("sl.seeded={}",
                sc::state_line(ap).expect("state_line"));
        }

        //  d.drift: in-sync + drifted + error entries
        {
            let c = config(&[
                ("net.inet.ip.forwarding", &fwd_live),
                ("kern.somaxconn", &somax_next),
                ("stub.err.x", "1"),
            ]);
            seed(&artifact, &sc::generate(&c));
            let v: Value = sc::drift(&c, ap);
            println!("d.drift={}", serde_json::to_string(&v).unwrap());
        }

        //  d.artifact: artifact mismatch entry only
        {
            let c = config(&[("kern.somaxconn", &somax_live)]);
            seed(&artifact, "TAMPER");
            let v: Value = sc::drift(&c, ap);
            println!("d.artifact={}",
                serde_json::to_string(&v).unwrap());
        }

        //  a.setfail: scripted sysctl-set failure
        report("a.setfail", sc::apply(
            &config(&[("stub.fail.knob", "1")]),
            &Config::empty(),
            ap,
        ));
    }
}

mod privsep_mode {
    use crate::privsep::{self as ps, PrivReq};
    use crate::sys;

    fn v(tag: &str, r: Result<(), String>) {
        println!("{}={}", tag, if r.is_ok() { "ok" } else { "err" });
    }

    fn vb(tag: &str, ok: bool) {
        println!("{}={}", tag, if ok { "ok" } else { "err" });
    }

    fn dv(tag: &str, r: ps::PrivRsp) {
        use ps::PrivRsp::*;
        match r {
            Bootstrap { uid, gid } => {
                println!("{}=bootstrap,{},{}", tag, uid, gid)
            }
            Ok => println!("{}=ok", tag),
            Output { code, .. } => {
                println!("{}=output,code={}", tag, code)
            }
            Error { .. } => println!("{}=err", tag),
        }
    }

    fn argv_line(a: &[String]) -> String {
        a.join("|")
    }

    const K: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXd7ulHbksK=";

    pub fn run() {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        println!("start=privsep");

        // ---- A. validators (the verbatim Rust; the Ada side calls
        // the PROVED core — the DIV lines are the asserted L1
        // divergences: strict vs the v1.x-liberal '+octet'/"/024")
        vb("vif.1", ps::valid_iface("vio0").is_ok());
        vb("vif.2", ps::valid_iface("lo1").is_ok());
        vb("vif.3", ps::valid_iface("").is_ok());
        vb("vif.4", ps::valid_iface("Vio0").is_ok());
        vb("vif.5", ps::valid_iface("eth0;rm -rf").is_ok());
        vb("vif.6", ps::valid_iface(&"a".repeat(16)).is_ok());
        vb("vif.7", ps::valid_iface("wg0").is_ok());

        vb("vpath.1", ps::valid_path("/var/omnid/artifacts/pf-boot.conf").is_ok());
        vb("vpath.2", ps::valid_path("/var/omnid/tmp/validate.conf").is_ok());
        vb("vpath.3", ps::valid_path("/etc/pf.conf").is_ok());
        vb("vpath.4", ps::valid_path("/var/omnid/../../etc/passwd").is_ok());
        vb("vpath.5", ps::valid_path("/var/omnid/x;ls").is_ok());
        vb("vpath.6", ps::valid_path("/var/omnid/tmp/w42-a/b_c.d-e").is_ok());
        vb("vpath.7", ps::valid_path(&format!("/var/omnid/{}", "x".repeat(117))).is_ok());

        vb("vaddr.1", ps::valid_addr("127.0.1.1").is_ok());
        vb("vaddr.2", ps::valid_addr("127.0.1.1;reboot").is_ok());
        vb("vaddr.3", ps::valid_addr("10.0.0.256").is_ok());
        vb("vaddr.4", ps::valid_addr("banana").is_ok());
        vb("vaddr.5", ps::valid_addr("1.2.3.4").is_ok());
        vb("vaddr.6", ps::valid_addr("05.1.2.3").is_ok());
        vb("vaddr.7", ps::valid_addr("1.2.3.04").is_ok());
        vb("vaddr.8", ps::valid_addr("255.255.255.255").is_ok());
        vb("DIV.vaddr.1", ps::valid_addr("+1.2.3.4").is_ok());

        vb("vprefix.1", ps::valid_prefix("10.99.0.0/24").is_ok());
        vb("vprefix.2", ps::valid_prefix("10.99.0.1/32").is_ok());
        vb("vprefix.3", ps::valid_prefix("banana/24").is_ok());
        vb("vprefix.4", ps::valid_prefix("10.0.0.0/33").is_ok());
        vb("vprefix.5", ps::valid_prefix("10.0.0.1/8").is_ok());
        vb("DIV.vprefix.1", ps::valid_prefix("10.0.0.0/024").is_ok());
        vb("DIV.vprefix.2", ps::valid_prefix("+1.2.3.4/8").is_ok());

        vb("vaip.1", ps::valid_aip("10.99.1.1/32").is_ok());
        vb("vaip.2", ps::valid_aip("10.0.0.0/8").is_ok());
        vb("vaip.3", ps::valid_aip("banana/24").is_ok());

        vb("vwgkey.1", ps::valid_wg_b64_key(K).is_ok());
        vb("vwgkey.2", ps::valid_wg_b64_key("bogus").is_ok());
        vb("vwgkey.3", ps::valid_wg_b64_key(&format!("{}=", "A".repeat(43))).is_ok());
        vb("vwgkey.4", ps::valid_wg_b64_key(&"A".repeat(44)).is_ok());
        vb("vwgkey.5", ps::valid_wg_b64_key(&format!("{}==", "A".repeat(43))).is_ok());

        vb("vsname.1", ps::valid_sysctl_name("net.inet.ip.forwarding").is_ok());
        vb("vsname.2", ps::valid_sysctl_name("hw.setperf").is_ok());
        vb("vsname.3", ps::valid_sysctl_name("kern").is_ok());
        vb("vsname.4", ps::valid_sysctl_name("net.inet..forwarding").is_ok());
        vb("vsname.5", ps::valid_sysctl_name("net.inet.ip.forwarding;reboot").is_ok());
        vb("vsname.6", ps::valid_sysctl_name("Kern.Time").is_ok());
        vb("vsname.7", ps::valid_sysctl_name("a_b.c_d").is_ok());
        vb("vsname.8", ps::valid_sysctl_name(&format!("a.{}", "x".repeat(63))).is_ok());

        vb("vsvalue.1", ps::valid_sysctl_value("1").is_ok());
        vb("vsvalue.2", ps::valid_sysctl_value("512").is_ok());
        vb("vsvalue.3", ps::valid_sysctl_value("yes").is_ok());
        vb("vsvalue.4", ps::valid_sysctl_value("r1.example.com").is_ok());
        vb("vsvalue.5", ps::valid_sysctl_value("-1").is_ok());
        vb("vsvalue.6", ps::valid_sysctl_value("a=b").is_ok());
        vb("vsvalue.7", ps::valid_sysctl_value("a b").is_ok());
        vb("vsvalue.8", ps::valid_sysctl_value("a\tb").is_ok());
        vb("vsvalue.9", ps::valid_sysctl_value("").is_ok());
        vb("vsvalue.10", ps::valid_sysctl_value(&"v".repeat(129)).is_ok());

        vb("vdesc.1", ps::valid_desc("uplink to dc1").is_ok());
        vb("vdesc.2", ps::valid_desc("-F /etc/passwd").is_ok());
        vb("vdesc.3", ps::valid_desc("").is_ok());
        vb("vdesc.4", ps::valid_desc("x\ny").is_ok());

        // ---- B. validate() over the request corpus
        vb("val.1", ps::validate(&PrivReq::WgSetKey { iface: "wg0".into(), path: "/var/omnid/tmp/wg-key-t123".into() }).is_ok());
        vb("val.2", ps::validate(&PrivReq::WgSetKey { iface: "wg0".into(), path: "/etc/wg0.key".into() }).is_ok());
        vb("val.3", ps::validate(&PrivReq::WgSetKey { iface: "wg0".into(), path: "/var/omnid/tmp/../etc/master.passwd".into() }).is_ok());
        vb("val.4", ps::validate(&PrivReq::WgSetKey { iface: "wg0;rm".into(), path: "/var/omnid/tmp/wg-key-t123".into() }).is_ok());
        vb("val.5", ps::validate(&PrivReq::WgSetPort { iface: "wg0".into(), port: 51820 }).is_ok());
        vb("val.6", ps::validate(&PrivReq::WgSetPort { iface: "wg0".into(), port: 0 }).is_ok());

        let mk = |psk: bool, ep: Option<(&str, u16)>, aips: Vec<&str>, pka: Option<u32>| PrivReq::WgSetPeer {
            iface: "wg0".into(),
            peer: K.into(),
            psk_path: if psk { Some("/var/omnid/tmp/wg-psk-t123".into()) } else { None },
            endpoint: ep.map(|(a, p)| (a.to_string(), p)),
            aips: aips.into_iter().map(|s| s.to_string()).collect(),
            pka,
        };
        vb("val.7", ps::validate(&mk(true, Some(("203.0.113.9", 51820)), vec!["10.99.0.0/24", "10.99.9.9/32"], Some(25))).is_ok());
        vb("val.8", {
            let r = PrivReq::WgSetPeer { iface: "wg0".into(), peer: K.into(), psk_path: Some("/root/psk".into()), endpoint: None, aips: vec![], pka: None };
            ps::validate(&r).is_ok()
        });
        vb("val.9", ps::validate(&mk(true, None, vec![], None)).is_ok());
        vb("val.10", ps::validate(&mk(true, None, vec!["10.99.1.1/32"], None)).is_ok());
        vb("val.11", ps::validate(&mk(true, Some(("vpn.example.com;rm", 51820)), vec!["10.0.0.0/8"], None)).is_ok());
        vb("val.12", ps::validate(&mk(true, Some(("203.0.113.9", 0)), vec!["10.0.0.0/8"], None)).is_ok());
        vb("val.13", ps::validate(&mk(false, None, vec!["10.0.0.0/8"], None)).is_ok());
        vb("val.14", ps::validate(&mk(true, Some(("upstream.example.org", 51820)), vec!["10.0.0.0/8"], None)).is_ok());
        vb("val.15", ps::validate(&mk(true, Some(("example.org;rm -rf", 51820)), vec!["10.0.0.0/8"], None)).is_ok());
        vb("val.16", ps::validate(&mk(true, Some(("-F", 51820)), vec!["10.0.0.0/8"], None)).is_ok());
        vb("val.17", ps::validate(&mk(true, None, vec!["10.0.0.0/8"], Some(4000))).is_ok());
        vb("val.18", ps::validate(&mk(true, None, vec!["banana/24"], None)).is_ok());

        vb("val.19", ps::validate(&PrivReq::WgPeerRemove { iface: "wg0".into(), peer: K.into() }).is_ok());
        vb("val.20", ps::validate(&PrivReq::WgPeerRemove { iface: "wg0".into(), peer: "bogus".into() }).is_ok());
        vb("val.21", ps::validate(&PrivReq::WgSetDescr { iface: "wg0".into(), peer: K.into(), descr: "dc1 uplink".into() }).is_ok());
        vb("val.22", ps::validate(&PrivReq::WgSetDescr { iface: "wg0".into(), peer: K.into(), descr: "-F /etc/passwd".into() }).is_ok());
        vb("val.23", ps::validate(&PrivReq::WgSetDescr { iface: "wg0".into(), peer: "bogus".into(), descr: "x".into() }).is_ok());

        vb("val.24", ps::validate(&PrivReq::RouteAdd { prefix: "10.99.0.0/24".into(), gw: "127.0.1.1".into(), iface: false }).is_ok());
        vb("val.25", ps::validate(&PrivReq::RouteAdd { prefix: "10.99.0.5/32".into(), gw: "127.0.1.1".into(), iface: false }).is_ok());
        vb("val.26", ps::validate(&PrivReq::RouteAdd { prefix: "10.99.0.5/32".into(), gw: "bogus".into(), iface: false }).is_ok());
        vb("val.27", ps::validate(&PrivReq::RouteGet { prefix: "10.99.0.5/32".into() }).is_ok());
        vb("val.28", ps::validate(&PrivReq::RouteGet { prefix: "10.99.0.0/33".into() }).is_ok());
        vb("val.29", ps::validate(&PrivReq::RouteDelete { prefix: "10.99.0.5/32".into() }).is_ok());
        vb("val.30", ps::validate(&PrivReq::IfMtu { iface: "lo1".into(), mtu: 8000 }).is_ok());
        vb("val.31", ps::validate(&PrivReq::IfMtu { iface: "lo1".into(), mtu: 0 }).is_ok());
        vb("val.32", ps::validate(&PrivReq::IfMtu { iface: "lo1".into(), mtu: 9_999_999 }).is_ok());
        vb("val.33", ps::validate(&PrivReq::IfAlias { iface: "lo1".into(), addr: "10.0.0.1".into(), prefix: 33 }).is_ok());
        vb("val.34", ps::validate(&PrivReq::IfAlias { iface: "lo1".into(), addr: "10.0.0.1".into(), prefix: 24 }).is_ok());

        vb("val.35", ps::validate(&PrivReq::DhcpdTest { path: "/var/omnid/tmp/v.conf".into() }).is_ok());
        vb("val.36", ps::validate(&PrivReq::DhcpdTest { path: "/etc/dhcpd.conf".into() }).is_ok());
        vb("val.37", ps::validate(&PrivReq::DhcpdRunning).is_ok());
        vb("val.38", ps::validate(&PrivReq::DhcpdStop).is_ok());
        vb("val.39", ps::validate(&PrivReq::DhcpdStart { ifaces: vec!["vether0".into()] }).is_ok());
        vb("val.40", ps::validate(&PrivReq::DhcpdStart { ifaces: vec![] }).is_ok());
        vb("val.41", ps::validate(&PrivReq::DhcpdStart { ifaces: vec!["vether0".into(), "vether0".into()] }).is_ok());
        vb("val.42", ps::validate(&PrivReq::DhcpdStart { ifaces: vec!["x;rm".into()] }).is_ok());

        vb("val.43", ps::validate(&PrivReq::UnboundTest { path: "/var/omnid/tmp/v.conf".into() }).is_ok());
        vb("val.44", ps::validate(&PrivReq::UnboundTest { path: "/etc/unbound.conf".into() }).is_ok());
        vb("val.45", ps::validate(&PrivReq::UnboundRunning).is_ok());
        vb("val.46", ps::validate(&PrivReq::UnboundStop).is_ok());
        vb("val.47", ps::validate(&PrivReq::UnboundStart).is_ok());

        vb("val.48", ps::validate(&PrivReq::SysctlSet { name: "net.inet.ip.forwarding".into(), value: "1".into() }).is_ok());
        vb("val.49", ps::validate(&PrivReq::SysctlSet { name: "kern.somaxconn".into(), value: "512".into() }).is_ok());
        vb("val.50", ps::validate(&PrivReq::SysctlSet { name: "kern.hostname".into(), value: "r1.example.com".into() }).is_ok());
        vb("val.51", ps::validate(&PrivReq::SysctlSet { name: "net.inet.ip.forwarding".into(), value: "yes".into() }).is_ok());
        vb("val.52", ps::validate(&PrivReq::SysctlSet { name: "net.inet.ip.forwarding;reboot".into(), value: "1".into() }).is_ok());
        vb("val.53", ps::validate(&PrivReq::SysctlSet { name: "net.inet.ip.forwarding".into(), value: "-1".into() }).is_ok());
        vb("val.54", ps::validate(&PrivReq::SysctlSet { name: "net.inet.ip.forwarding".into(), value: "a=b".into() }).is_ok());
        vb("val.55", ps::validate(&PrivReq::SysctlSet { name: "net.inet.ip.forwarding".into(), value: "a b".into() }).is_ok());
        vb("val.56", ps::validate(&PrivReq::SysctlSet { name: "kern".into(), value: "1".into() }).is_ok());
        vb("val.57", ps::validate(&PrivReq::SysctlSet { name: "net.inet..forwarding".into(), value: "1".into() }).is_ok());
        vb("val.58", ps::validate(&PrivReq::SysctlShow { name: "net.inet.icmp.rediraccept".into() }).is_ok());
        vb("val.59", ps::validate(&PrivReq::SysctlShow { name: "hw.setperf".into() }).is_ok());

        vb("val.60", ps::validate(&PrivReq::IfAutoconf { iface: "em0".into(), on: true }).is_ok());
        vb("val.61", ps::validate(&PrivReq::IfAutoconf { iface: "em0;rm".into(), on: true }).is_ok());
        vb("val.62", ps::validate(&PrivReq::IfWlanApply { iface: "athn0".into(), path: "/var/omnid/artifacts/hostname.athn0".into() }).is_ok());
        vb("val.63", ps::validate(&PrivReq::IfWlanApply { iface: "athn0".into(), path: "/etc/hostname.athn0".into() }).is_ok());

        vb("val.64", ps::validate(&PrivReq::DhcpLeasedRunning).is_ok());
        vb("val.65", ps::validate(&PrivReq::ResolvDeploy { path: "/var/omnid/artifacts/resolv.conf".into() }).is_ok());
        vb("val.66", ps::validate(&PrivReq::ResolvDeploy { path: "/etc/resolv.conf".into() }).is_ok());
        vb("val.67", ps::validate(&PrivReq::ResolvShow).is_ok());

        vb("val.68", ps::validate(&PrivReq::BgpdNeighborReset { peer: "1.2.3.4".into() }).is_ok());
        vb("val.69", ps::validate(&PrivReq::BgpdNeighborReset { peer: "fd00::1".into() }).is_ok());
        vb("val.70", ps::validate(&PrivReq::BgpdNeighborReset { peer: "bogus".into() }).is_ok());
        vb("DIV.val.1", ps::validate(&PrivReq::BgpdNeighborReset { peer: "+1.2.3.4".into() }).is_ok());

        vb("val.71", ps::validate(&PrivReq::IkedTest { content: "ikev2 cfg".into() }).is_ok());
        vb("val.72", ps::validate(&PrivReq::IkedTest { content: "x".repeat(64 * 1024 + 1) }).is_ok());

        // ---- C. live regfile cases
        let dir = format!("/var/omnid/tmp/w42-{}", std::process::id());
        let sockp = format!("{}-sock", dir);
        let _ = std::fs::remove_file(&sockp);
        let _l = UnixListener::bind(&sockp).unwrap();
        vb("reg.socket", ps::valid_regfile(&sockp).is_ok());

        vb("reg.dir", ps::valid_regfile("/var/omnid/tmp").is_ok());

        let real = format!("{}-real", dir);
        let link = format!("{}-link", dir);
        std::fs::write(&real, "x").unwrap();
        let _ = std::fs::remove_file(&link);
        let _ = symlink(&real, &link);
        vb("reg.symlink", ps::valid_regfile(&link).is_ok());

        vb("reg.regular", ps::valid_regfile(&real).is_ok());
        vb("reg.missing", ps::valid_regfile(&format!("{}-nonexistent", dir)).is_ok());

        let _ = std::fs::remove_file(&sockp);
        let _ = std::fs::remove_file(&real);
        let _ = std::fs::remove_file(&link);

        // ---- D. argv builders
        println!("rargv.1={}", argv_line(&ps::route_argv("add", "10.99.0.0/24", Some("127.0.1.1"), false)));
        println!("rargv.2={}", argv_line(&ps::route_argv("add", "10.99.0.5/32", Some("127.0.1.1"), false)));
        println!("rargv.3={}", argv_line(&ps::route_argv("get", "10.99.0.5/32", None, false)));
        println!("rargv.4={}", argv_line(&ps::route_argv("add", "10.99.1.0/24", Some("10.99.9.1"), true)));
        println!("rargv.5={}", argv_line(&ps::route_argv("add", "10.99.3.7/32", Some("10.99.9.1"), true)));
        println!("rargv.6={}", argv_line(&ps::route_argv("delete", "10.99.0.5/32", None, false)));

        let aips = vec!["10.99.0.0/24".to_string(), "10.99.9.7/32".to_string()];
        let w1 = ps::wg_set_peer_argv(
            "wg0",
            K,
            Some("/var/omnid/tmp/wg-psk-t123"),
            Some(("203.0.113.10".to_string(), 51820)),
            &aips,
            Some(25),
        );
        println!("wargv.1={}", argv_line(&w1));
        let aips2 = vec!["10.0.0.0/8".to_string()];
        let w2 = ps::wg_set_peer_argv("wg0", K, None, None, &aips2, None);
        println!("wargv.2={}", argv_line(&w2));

        let art = "# GENERATED BY omnid -- DO NOT EDIT.\n# line two\nnwid AP wpakey 12345678 chan 6 media autoselect mode 11n mediaopt hostap up\n";
        match ps::wlan_apply_argv(art, "athn0") {
            Ok(a) => println!("wlan.1={}", argv_line(&a)),
            Err(_) => println!("wlan.1=err"),
        }
        match ps::wlan_apply_argv("# only comments\n\n", "athn0") {
            Ok(a) => println!("wlan.2={}", argv_line(&a)),
            Err(_) => println!("wlan.2=err"),
        }
        match ps::wlan_apply_argv("", "athn0") {
            Ok(a) => println!("wlan.3={}", argv_line(&a)),
            Err(_) => println!("wlan.3=err"),
        }
        match ps::wlan_apply_argv("nwid -F /etc/passwd\n", "athn0") {
            Ok(a) => println!("wlan.4={}", argv_line(&a)),
            Err(_) => println!("wlan.4=err"),
        }
        match ps::wlan_apply_argv("nwid a\u{e9}b\n", "athn0") {
            Ok(a) => println!("wlan.5={}", argv_line(&a)),
            Err(_) => println!("wlan.5=err"),
        }

        // ---- E. dispatch — the SAFE subset only
        dv("d.bootstrap", ps::dispatch(PrivReq::Bootstrap, 1234, 1235));
        dv("d.ping", ps::dispatch(PrivReq::Ping, 1234, 1235));

        match ps::dispatch(PrivReq::PfRules, 1234, 1235) {
            ps::PrivRsp::Output { code, stdout, .. } => {
                println!("d.pfrules=output,code={},sha={}", code, sys::sha256_hex(&stdout))
            }
            _ => println!("d.pfrules=err"),
        }
        match ps::dispatch(PrivReq::PfInfo, 1234, 1235) {
            ps::PrivRsp::Output { code, .. } => {
                println!("d.pfinfo=output,code={}", code)
            }
            _ => println!("d.pfinfo=err"),
        }
        match ps::dispatch(PrivReq::IfShow { iface: "lo0".into() }, 1234, 1235) {
            ps::PrivRsp::Output { code, stdout, .. } => {
                println!("d.ifshow.lo0=output,code={},sha={}", code, sys::sha256_hex(&stdout))
            }
            _ => println!("d.ifshow.lo0=err"),
        }

        let fix = format!("{}-pf.conf", dir);
        std::fs::write(&fix, "pass all\n").unwrap();
        match ps::dispatch(PrivReq::PfValidate { path: fix.clone() }, 1234, 1235) {
            ps::PrivRsp::Output { code, stderr, .. } => {
                println!("d.pfvalidate=output,code={},err_empty={}", code, if stderr.is_empty() { "yes" } else { "no" })
            }
            _ => println!("d.pfvalidate=err"),
        }
        let fix2 = format!("{}-bgpd.conf", dir);
        std::fs::write(&fix2, "AS 65001\nrouter-id 1.2.3.4\n").unwrap();
        match ps::dispatch(PrivReq::BgpdTest { path: fix2.clone() }, 1234, 1235) {
            ps::PrivRsp::Output { code, stderr, .. } => {
                println!("d.bgpdtest=output,code={},err_empty={}", code, if stderr.is_empty() { "yes" } else { "no" })
            }
            _ => println!("d.bgpdtest=err"),
        }
        let _ = std::fs::remove_file(&fix);
        let _ = std::fs::remove_file(&fix2);

        dv("d.reject.path", ps::dispatch(PrivReq::PfValidate { path: "/etc/pf.conf".into() }, 1234, 1235));
        dv("d.reject.iface", ps::dispatch(PrivReq::IfShow { iface: "em0;rm".into() }, 1234, 1235));
        dv("d.reject.sysctlset", ps::dispatch(PrivReq::SysctlSet { name: "net.inet.ip.forwarding;reboot".into(), value: "1".into() }, 1234, 1235));
        dv("d.reject.wgport0", ps::dispatch(PrivReq::WgSetPort { iface: "wg0".into(), port: 0 }, 1234, 1235));

        match ps::dispatch(PrivReq::SysctlShow { name: "hw.setperf".into() }, 1234, 1235) {
            ps::PrivRsp::Error { detail } if detail == "sysctl requests are served by the sysctl-setter, not this dispatch" => {
                println!("d.sysctlshow=refused")
            }
            _ => println!("d.sysctlshow=OTHER"),
        }

        dv("d.dhcpdrunning", ps::dispatch(PrivReq::DhcpdRunning, 1234, 1235));
        dv("d.unboundrunning", ps::dispatch(PrivReq::UnboundRunning, 1234, 1235));
        dv("d.bgpdrunning", ps::dispatch(PrivReq::BgpdRunning, 1234, 1235));
        dv("d.dhcpleasedrunning", ps::dispatch(PrivReq::DhcpLeasedRunning, 1234, 1235));

        match ps::dispatch(PrivReq::ResolvShow, 1234, 1235) {
            ps::PrivRsp::Output { code, stdout, .. } => {
                println!("d.resolvshow=output,code={},sha={}", code, sys::sha256_hex(&stdout))
            }
            _ => println!("d.resolvshow=output,code=ERR"),
        }
        dv("d.ikedshow", ps::dispatch(PrivReq::IkedShow, 1234, 1235));

        println!("end=privsep");
    }
}

mod store_mode {
    use crate::store::{HistEntry, Pending, StateFile, Store};
    use crate::sys;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    fn b(ok: bool) -> &'static str {
        if ok { "ok" } else { "err" }
    }

    fn mode_of(p: &str) -> i64 {
        std::fs::metadata(p)
            .map(|m| (m.permissions().mode() & 0o777) as i64)
            .unwrap_or(-1)
    }

    fn read_file(p: &str) -> String {
        sys::read_file_capped(PathBuf::from(p).as_path(), 2 * 1024 * 1024)
            .unwrap_or_default()
    }

    pub fn run() {
        println!("start=store");

        let root = format!(
            "/tmp/omnid-store-oracle-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let s = Store::at(PathBuf::from(&root));
        s.ensure();
        println!("s.ensure=ok");
        println!("s.mode.etc={}", mode_of(&format!("{}/etc/omnid", root)));
        println!("s.mode.var={}", mode_of(&format!("{}/var/omnid", root)));
        println!(
            "s.mode.artifacts={}",
            mode_of(&format!("{}/var/omnid/artifacts", root))
        );
        println!(
            "s.mode.secrets={}",
            mode_of(&format!("{}/var/omnid/secrets", root))
        );

        // fresh reads
        match s.read_candidate() {
            Err(_) => println!("s.read.candidate.fresh=absent"),
            Ok(_) => println!("s.read.candidate.fresh=other"),
        }
        match s.read_committed() {
            Err(_) => println!("s.read.committed.fresh=absent"),
            Ok(_) => println!("s.read.committed.fresh=other"),
        }
        println!("s.migrate.fresh={}", if s.migrate() { "yes" } else { "no" });

        // committed write/read/publish
        println!("s.write.committed={}", b(s.write_committed("blob0").is_ok()));
        println!(
            "s.read.committed={}",
            match s.read_committed() {
                Ok(c) => format!("ok,{}", c),
                Err(_) => "err".to_string(),
            }
        );
        println!("s.publish={}", b(s.publish("blob0").is_ok()));
        println!(
            "s.mode.committed={}",
            mode_of(&format!("{}/var/omnid/committed.conf", root))
        );
        println!("s.migrate.after={}", if s.migrate() { "yes" } else { "no" });

        // candidate
        println!(
            "s.write.candidate={}",
            b(s.write_candidate("cand text").is_ok())
        );
        println!(
            "s.read.candidate={}",
            match s.read_candidate() {
                Ok(c) => format!("ok,{}", c),
                Err(_) => "err".to_string(),
            }
        );

        // history roundtrip
        println!("s.next_seq.fresh={}", s.next_seq());
        let e1 = HistEntry {
            seq: 1,
            ts: 1,
            txn_id: "deadbeef".into(),
            comment: "test".into(),
            file: "1.conf".into(),
            sha256: "x".into(),
        };
        println!("s.append.hist1={}", b(s.append_history(&e1, "blob1").is_ok()));
        println!("s.next_seq.after={}", s.next_seq());
        println!(
            "s.hist.len={}",
            s.history().map(|h| h.len().to_string()).unwrap_or("err".into())
        );
        println!(
            "s.hist.blob={}",
            match s.history_blob("1.conf") {
                Ok(c) => format!("ok,{}", c),
                Err(_) => "err".to_string(),
            }
        );
        println!(
            "s.index.bytes={}",
            read_file(&format!("{}/var/omnid/history/index.json", root))
        );

        // escaping round: control char + non-ASCII + quote
        let e2 = HistEntry {
            seq: 2,
            ts: 2,
            txn_id: "beef02".into(),
            comment: "c\u{1}\u{e9}\"x".into(),
            file: "2.conf".into(),
            sha256: "y".into(),
        };
        println!("s.append.hist2={}", b(s.append_history(&e2, "blob2").is_ok()));
        println!(
            "s.index2.bytes={}",
            read_file(&format!("{}/var/omnid/history/index.json", root))
        );
        match s.history() {
            Ok(h) if h.len() == 2 => println!("s.hist.comment2=ok,{}", h[1].comment),
            _ => println!("s.hist.comment2=err"),
        }

        // the traversal fence (v1.0.2)
        println!(
            "s.blob.trav1={}",
            if s.history_blob("../../etc/omnid/evil.toml").is_err() {
                "err"
            } else {
                "other"
            }
        );
        println!(
            "s.blob.trav2={}",
            if s.history_blob("/etc/master.passwd").is_err() { "err" } else { "other" }
        );
        println!(
            "s.blob.trav3={}",
            if s.history_blob("..").is_err() { "err" } else { "other" }
        );
        // poison the whole index at parse time
        let bad = r#"[{"seq":2,"ts":1,"txn_id":"t2","comment":"evil","file":"../../evil","sha256":"x"}]"#;
        std::fs::write(format!("{}/var/omnid/history/index.json", root), bad).unwrap();
        println!("s.hist.poisoned={}", b(s.history().is_ok()));
        println!("s.next_seq.poisoned={}", s.next_seq());
        // append over a poisoned index (unwrap_or_default)
        let e3 = HistEntry {
            seq: 1,
            ts: 1,
            txn_id: "t3".into(),
            comment: "fresh".into(),
            file: "3.conf".into(),
            sha256: "z".into(),
        };
        println!(
            "s.append.after_poison={}",
            b(s.append_history(&e3, "blob3").is_ok())
        );
        println!(
            "s.hist.after_poison_len={}",
            s.history()
                .map(|h| h.len().to_string())
                .unwrap_or("err".into())
        );

        // pending roundtrip (v1.0.2: corrupt is LOUD)
        println!(
            "s.pending.fresh={}",
            match s.read_pending() {
                Ok(None) => "absent",
                _ => "other",
            }
        );
        let p = Pending {
            txn_id: "t".into(),
            deadline: 99,
            prev_state_hash: "h".into(),
            prev_blob: "b".into(),
            ts: 1,
        };
        println!("s.write.pending={}", b(s.write_pending(&p).is_ok()));
        println!(
            "s.pending.bytes={}",
            read_file(&format!("{}/var/omnid/pending.json", root))
        );
        println!(
            "s.pending.read={}",
            match s.read_pending() {
                Ok(Some(p)) => format!("ok,{},{}", p.deadline, p.txn_id),
                _ => "err".to_string(),
            }
        );
        println!("s.clear.pending={}", b(s.clear_pending().is_ok()));
        println!(
            "s.pending.cleared={}",
            match s.read_pending() {
                Ok(None) => "absent",
                _ => "other",
            }
        );
        std::fs::write(format!("{}/var/omnid/pending.json", root), "not json").unwrap();
        println!(
            "s.pending.corrupt={}",
            match s.read_pending() {
                Ok(None) => "ok",
                _ => "err",
            }
        );

        // state roundtrip
        println!(
            "s.state.fresh={}",
            match s.read_state() {
                Ok(None) => "absent",
                _ => "other",
            }
        );
        let st = StateFile {
            txn_id: "tx1".into(),
            state_hash: "sh1".into(),
            blob_sha: "bs1".into(),
            ts: 77,
            universe_ifaces: vec!["lo0".into(), "wg0".into()],
            universe_prefixes: vec![],
            universe_wg: vec!["wg0".into()],
        };
        println!("s.write.state={}", b(s.write_state(&st).is_ok()));
        println!(
            "s.state.bytes={}",
            read_file(&format!("{}/var/omnid/state.json", root))
        );
        println!(
            "s.state.read={}",
            match s.read_state() {
                Ok(Some(sf)) => format!(
                    "ok,{},{},{},{}",
                    sf.txn_id,
                    sf.universe_ifaces.len(),
                    sf.universe_prefixes.len(),
                    sf.universe_wg.len()
                ),
                _ => "err".to_string(),
            }
        );
        std::fs::write(format!("{}/var/omnid/state.json", root), "{oops").unwrap();
        println!(
            "s.state.corrupt={}",
            match s.read_state() {
                Ok(None) => "ok",
                _ => "err",
            }
        );

        // with_lock: the v1.0.1 panic-safety + v0.13.3 deadline
        let mut got1 = 0u64;
        let t0 = Instant::now();
        let r1 = s.with_lock(|| {
            got1 = 7;
            7u64
        });
        println!(
            "s.lock.op1={}",
            if r1.is_ok() && got1 == 7 && t0.elapsed() < Duration::from_secs(1) {
                "ok,fast"
            } else if r1.is_ok() && got1 == 7 {
                "ok,slow"
            } else {
                "err"
            }
        );
        let r2 = s.with_lock(|| -> u64 {
            panic!("pentest: forced panic under lock")
        });
        println!("s.lock.panic={}", if r2.is_err() { "err" } else { "ok_BAD" });
        let mut got2 = 0u64;
        let t1 = Instant::now();
        let r3 = s.with_lock(|| {
            got2 = 9;
            9u64
        });
        println!(
            "s.lock.op2={}",
            if r3.is_ok() && got2 == 9 && t1.elapsed() < Duration::from_secs(1) {
                "ok,fast"
            } else if r3.is_ok() && got2 == 9 {
                "ok,slow"
            } else {
                "err"
            }
        );

        // contention: a forked child holds the lock ~1s
        let lockp = format!("{}/var/omnid/lock", root);
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let fd = unsafe {
                libc::open(
                    std::ffi::CString::new(lockp.as_bytes()).unwrap().as_ptr(),
                    libc::O_RDWR | libc::O_CREAT,
                    0o600,
                )
            };
            if fd >= 0 {
                unsafe {
                    libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB);
                }
                std::thread::sleep(Duration::from_secs(1));
                unsafe {
                    libc::close(fd);
                }
            }
            std::process::exit(0);
        } else {
            std::thread::sleep(Duration::from_millis(300));
            let t2 = Instant::now();
            let mut got3 = 0u64;
            let r = s.with_lock(|| {
                got3 = 5;
                5u64
            });
            let mut status = 0i32;
            unsafe {
                libc::waitpid(pid, &mut status, 0);
            }
            let el = t2.elapsed();
            println!(
                "s.lock.contended={}",
                if r.is_ok() && el >= Duration::from_millis(500)
                    && el < Duration::from_secs(5)
                {
                    "ok,fast"
                } else if r.is_ok() {
                    "ok,other"
                } else {
                    "err"
                }
            );
        }

        // secret_path (the proved core decides the name grammar)
        println!(
            "s.secret.valid={}",
            if s.secret_path("key1").is_ok() { "ok" } else { "err" }
        );
        println!(
            "s.secret.invalid={}",
            if s.secret_path("../evil").is_ok() { "ok_BAD" } else { "err" }
        );

        // the legacy-layout migration (a SECOND store)
        let root2 = format!("{}-legacy", root);
        let s2 = Store::at(PathBuf::from(&root2));
        s2.ensure();
        let _ = sys::atomic_write(
            PathBuf::from(format!("{}/etc/omnid/omnid.conf", root2)).as_path(),
            "legacy",
            0o600,
        );
        println!("s.migrate.legacy={}", if s2.migrate() { "yes" } else { "no" });
        println!(
            "s.migrate.legacy.blob={}",
            match s2.read_committed() {
                Ok(c) => format!("ok,{}", c),
                Err(_) => "err".to_string(),
            }
        );

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&root2);
        println!("end=store");
    }
}


mod iked_mode {
    //  W4.5.6 differential: the VERBATIM src/adapters/iked.rs vs
    //  the Ada Omnid.Iked port (ada/w4_iked_test.adb).  Seams:
    //  running/test fixture-backed (the shared checkconf-result
    //  script, plus the err: RPC arm); show reads the fixture
    //  artifact; deploy/start/stop/reload RECORD ONLY (deploy
    //  writes the fixture artifact — the live in-place install's
    //  analog).  PSK secrets: the REAL /var/omnid/secrets paths
    //  (the path grammar is fixed); run_iked.sh seeds them —
    //  this mode only READS (through the verbatim resolver).
    use crate::model::Config;
    use crate::iked_adapter as ik;
    use crate::sys;
    use std::path::Path;

    fn escape(s: &str) -> String {
        s.replace('\\', "\\\\").replace('\t', "\\t")
         .replace('\n', "\\n")
    }

    fn report(tag: &str, r: Result<(), String>) {
        match r {
            Ok(()) => println!("{}=ok", tag),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    fn report_text(tag: &str, r: Result<String, String>) {
        match r {
            Ok(t) => println!("{}={}", tag, escape(&t)),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    fn full_cfg(enabled: bool) -> Config {
        let c = Config::parse(
            "[iked]\nenabled = true\n\
             globals = [\"set couple\", \"set fragmentation\"]\n\
             [[iked.policies]]\nname = \"site1\"\n\
             from = \"10.99.0.0/24\"\nto = \"10.88.0.0/24\"\n\
             peer = \"203.0.113.10\"\n\
             [[iked.policies]]\nname = \"site2\"\nproto = \"esp\"\n\
             from = \"lan\"\nto = \"dynamic\"\n\
             local = \"192.0.2.1\"\n\
             srcid = \"gw1.example.com\"\n\
             dstid = \"gw2.example.com\"\n\
             extra = [\"tag ipsec-site2\", \"childsa enc aes-256-gcm\"]\n").unwrap();
        let mut c = c;
        c.iked.as_mut().unwrap().enabled = enabled;
        c.check().unwrap();
        c
    }

    //  checked: parse + check() (the live daemon's model-checked
    //  upstream path); parse-only for the path/extra error arms
    //  (check() rejects them before the adapter ever runs)
    fn psk_cfg(path: &str, checked: bool) -> Config {
        let t = format!(
            "[iked]\nenabled = false\n\
             [[iked.policies]]\nname = \"n\"\n\
             from = \"10.0.0.0/8\"\nto = \"10.1.0.0/8\"\n\
             psk_file = \"{}\"\n", path);
        let c = Config::parse(&t).unwrap();
        if checked {
            c.check().unwrap();
        }
        c
    }

    fn order_cfg() -> Config {
        let c = Config::parse(
            "[iked]\nenabled = false\n\
             [[iked.policies]]\nname = \"ord\"\n\
             from = \"any\"\nto = \"any\"\n\
             extra = [\"tag t1\", \"config address 10.0.0.1\", \
                      \"childsa quick\", \"iface em0\", \
                      \"lifetime 3600\", \"tap tap0\", \
                      \"ikesa enc aes-256\"]\n").unwrap();
        c.check().unwrap();
        c
    }

    fn bad_extra_cfg(clause: &str) -> Config {
        //  parse-ONLY parity (check() rejects these): the
        //  adapter's own unknown-position arm
        let t = format!(
            "[iked]\nenabled = false\n\
             [[iked.policies]]\nname = \"x\"\n\
             from = \"10.0.0.0/8\"\nto = \"10.1.0.0/8\"\n\
             extra = [\"{}\"]\n", clause);
        Config::parse(&t).unwrap()
    }

    pub fn run() {
        let root = std::env::args().nth(2).expect("fixture root");
        std::env::set_var("W4_SVC_ROOT", &root);
        let art = format!("{}/iked-artifact.conf", root);
        std::fs::create_dir_all(&root).unwrap();

        let set = |p: &str, c: &str| {
            sys::atomic_write(Path::new(p), c, 0o600).unwrap()
        };
        let clear = |p: &str| { let _ = std::fs::remove_file(p); };

        let cc = format!("{}/checkconf-result.txt", root);
        let svc_down = format!("{}/svc-down", root);
        set(&cc, "ok");

        //  g.* : generate
        report_text("g.empty", ik::generate(&Config::empty()));
        report_text("g.full", ik::generate(&full_cfg(true)));
        report_text("g.stopped", ik::generate(&full_cfg(false)));
        report_text("g.order", ik::generate(&order_cfg()));
        report_text("g.psk",
            ik::generate(&psk_cfg("/var/omnid/secrets/omnid-iked-psk", true)));
        report_text("g.psk_odd",
            ik::generate(&psk_cfg("/var/omnid/secrets/omnid-iked-odd", true)));
        report_text("g.psk_nonhex",
            ik::generate(&psk_cfg("/var/omnid/secrets/omnid-iked-nonhex", true)));
        report_text("g.psk_toolong",
            ik::generate(&psk_cfg("/var/omnid/secrets/omnid-iked-toolong", true)));
        report_text("g.psk_bound",
            ik::generate(&psk_cfg("/var/omnid/secrets/omnid-iked-bound", true)));
        report_text("g.psk_missing",
            ik::generate(&psk_cfg("/var/omnid/secrets/omnid-iked-missing", true)));
        report_text("g.psk_empty",
            ik::generate(&psk_cfg("/var/omnid/secrets/omnid-iked-empty", true)));
        report_text("g.psk_huge",
            ik::generate(&psk_cfg("/var/omnid/secrets/omnid-iked-huge", true)));
        report_text("g.bad_path",
            ik::generate(&psk_cfg("/etc/psk", false)));
        report_text("g.bad_name",
            ik::generate(&psk_cfg("/var/omnid/secrets/../x", false)));
        report_text("g.trail_slash",
            ik::generate(&psk_cfg("/var/omnid/secrets/", false)));
        report_text("g.almost_prefix",
            ik::generate(&psk_cfg("/var/omnid/secretsX", false)));
        report_text("g.bad_extra",
            ik::generate(&bad_extra_cfg("frobnicate x")));
        report_text("g.bad_empty",
            ik::generate(&bad_extra_cfg("")));
        report_text("g.lead_space",
            ik::generate(&bad_extra_cfg(" tag x")));

        //  val.* : validate
        report("val.ok", ik::validate(&full_cfg(true), Path::new(&root)));
        report("val.unmanaged",
            ik::validate(&Config::empty(), Path::new(&root)));
        set(&cc, "fail:iked: line 1: syntax error");
        report("val.fail", ik::validate(&full_cfg(true), Path::new(&root)));
        set(&cc, "failout:stdout cfg error");
        report("val.failout", ik::validate(&full_cfg(true), Path::new(&root)));
        set(&cc, "err:stub refused by harness");
        report("val.rpc", ik::validate(&full_cfg(true), Path::new(&root)));
        set(&cc, "ok");
        report("val.psk_fail",
            ik::validate(&psk_cfg("/var/omnid/secrets/omnid-iked-missing", true),
                         Path::new(&root)));

        //  a.* : apply
        set(&art, "OLD");
        clear(&svc_down);
        report("a.changed", ik::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        report("a.unchanged", ik::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        set(&svc_down, "down");
        report("a.not_running", ik::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        set(&art, "OLD");
        set(&format!("{}/reload-fail", root), "x");
        report("a.reload_fail", ik::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/reload-fail", root));
        report("a.disabled", ik::apply(&full_cfg(false),
            &Config::empty(), Path::new(&art)));
        report("a.teardown", ik::apply(&Config::empty(),
            &full_cfg(true), Path::new(&art)));
        set(&svc_down, "down");
        report("a.teardown_silent", ik::apply(&Config::empty(),
            &full_cfg(true), Path::new(&art)));
        clear(&svc_down);
        set(&svc_down, "down");
        set(&format!("{}/start-fail", root), "x");
        report("a.start_fail", ik::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/start-fail", root));
        clear(&svc_down);
        set(&svc_down, "down");
        set(&format!("{}/no-come-up", root), "x");
        report("a.no_come_up", ik::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/no-come-up", root));
        clear(&svc_down);
        set(&format!("{}/stop-fail", root), "x");
        report("a.stop_fail", ik::apply(&full_cfg(false),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/stop-fail", root));
        set(&art, "OLD");
        set(&format!("{}/deploy-fail", root), "x");
        report("a.deploy_fail", ik::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/deploy-fail", root));
        report("a.psk_fail", ik::apply(
            &psk_cfg("/var/omnid/secrets/omnid-iked-missing", true),
            &Config::empty(), Path::new(&art)));

        //  ver.* : verify
        set(&art, &ik::generate(&full_cfg(true)).unwrap());
        report("ver.ok", ik::verify(&full_cfg(true), Path::new(&art)));
        set(&svc_down, "down");
        report("ver.enabled_stopped",
            ik::verify(&full_cfg(true), Path::new(&art)));
        clear(&svc_down);
        report("ver.disabled_running",
            ik::verify(&full_cfg(false), Path::new(&art)));
        set(&art, "TAMPER");
        report("ver.artifact",
            ik::verify(&full_cfg(true), Path::new(&art)));
        set(&svc_down, "down");
        report("ver.psk_fail", ik::verify(
            &psk_cfg("/var/omnid/secrets/omnid-iked-missing", true),
            Path::new(&art)));
        clear(&svc_down);

        //  sl.* : state_line
        set(&art, "set couple\n");
        println!("sl.present={}",
            ik::state_line(Path::new(&art)).unwrap());
        clear(&art);
        println!("sl.none={}",
            ik::state_line(Path::new(&art)).unwrap());

        //  d.* : drift
        let dv = ik::drift(&Config::empty(), &Config::empty(),
            Path::new(&art));
        println!("d.both_absent={}", serde_json::to_string(&dv).unwrap());
        set(&svc_down, "down");
        set(&art, &ik::generate(&full_cfg(true)).unwrap());
        let dv = ik::drift(&full_cfg(true), &Config::empty(),
            Path::new(&art));
        println!("d.service={}", serde_json::to_string(&dv).unwrap());
        set(&art, "TAMPER");
        let dv = ik::drift(&full_cfg(true), &Config::empty(),
            Path::new(&art));
        println!("d.svc_artifact={}", serde_json::to_string(&dv).unwrap());
        clear(&svc_down);
        set(&art, &ik::generate(&full_cfg(true)).unwrap());
        let dv = ik::drift(&full_cfg(true), &Config::empty(),
            Path::new(&art));
        println!("d.insync={}", serde_json::to_string(&dv).unwrap());
        let dv = ik::drift(&Config::empty(), &full_cfg(true),
            Path::new(&art));
        println!("d.teardown_watch={}", serde_json::to_string(&dv).unwrap());
        let dv = ik::drift(
            &psk_cfg("/var/omnid/secrets/omnid-iked-missing", true),
            &Config::empty(), Path::new(&art));
        println!("d.psk_error={}", serde_json::to_string(&dv).unwrap());
    }
}


mod bgpd_mode {
    //  W4.5.7 differential: the VERBATIM src/adapters/bgpd.rs vs
    //  the Ada Omnid.Bgpd port (ada/w4_bgpd_test.adb).  Seams:
    //  running/test fixture-backed (the shared checkconf script +
    //  the err: RPC arm); the artifact is DIRECT file I/O (the
    //  child-writable one); stop/start/reload/neighbor-reset
    //  RECORD ONLY.  md5 secrets: the REAL /var/omnid/secrets
    //  paths (the path grammar is fixed); run_bgpd.sh seeds them —
    //  this mode only READS.  The rotation syslog goes through
    //  the real sys::syslog on both sides (identical messages).
    use crate::model::Config;
    use crate::bgpd_adapter as bg;
    use crate::sys;
    use std::path::Path;

    fn escape(s: &str) -> String {
        s.replace('\\', "\\\\").replace('\t', "\\t")
         .replace('\n', "\\n")
    }

    fn report(tag: &str, r: Result<(), String>) {
        match r {
            Ok(()) => println!("{}=ok", tag),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    fn report_text(tag: &str, r: Result<String, String>) {
        match r {
            Ok(t) => println!("{}={}", tag, escape(&t)),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    fn full_cfg(enabled: bool) -> Config {
        let c = Config::parse(
            "[bgpd]\nenabled = true\nrouter_id = \"192.0.2.1\"\n\
             local_as = 65000\nfib_update = false\n\
             networks = [\"203.0.113.0/24\"]\n\
             [[bgpd.neighbors]]\nremote = \"203.0.113.10\"\n\
             remote_as = 65010\ndescription = \"transit A\"\n\
             multihop = 2\nlocal_address = \"192.0.2.1\"\n\
             [[bgpd.neighbors]]\nremote = \"198.51.100.7\"\n\
             remote_as = 65020\n\
             [bgpd.policy]\n\
             defines = [\"prefix-set my-imports { 203.0.113.0/24, 198.51.100.0/24 }\", \"rtr 192.0.2.10 port 3323\"]\n\
             rules = [\"allow from 203.0.113.10 prefix-set my-imports\", \"deny from any AS 65020*\"]\n").unwrap();
        let mut c = c;
        c.bgpd.as_mut().unwrap().enabled = enabled;
        c.check().unwrap();
        c
    }

    fn rr_cfg() -> Config {
        let c = Config::parse(
            "[bgpd]\nenabled = true\nrouter_id = \"192.0.2.1\"\n\
             local_as = 65000\nfib_update = true\n\
             [[bgpd.neighbors]]\nremote = \"203.0.113.10\"\n\
             remote_as = 65010\nroute_reflector = true\n\
             extra = [\"max-prefix 1000 restart 5\"]\n\
             [[bgpd.neighbors]]\nremote = \"2001:db8::10\"\n\
             remote_as = 65010\nextra = [\"allow from any\"]\n\
             [[bgpd.neighbors]]\nremote = \"198.51.100.7\"\n\
             remote_as = 65000\nlocal_address = \"192.0.2.1\"\n\
             route_reflector = true\ncluster_id = \"192.0.2.99\"\n").unwrap();
        c.check().unwrap();
        c
    }

    fn md5_n_cfg(key_path: &str, checked: bool) -> Config {
        let t = format!(
            "[bgpd]\nenabled = true\nrouter_id = \"192.0.2.1\"\n\
             local_as = 65000\nfib_update = true\n\
             [[bgpd.neighbors]]\nremote = \"203.0.113.10\"\n\
             remote_as = 65010\nmd5_key_file = \"{}\"\n", key_path);
        let c = Config::parse(&t).unwrap();
        if checked {
            c.check().unwrap();
        }
        c
    }

    fn md5_p_cfg(pass_path: &str, checked: bool) -> Config {
        let t = format!(
            "[bgpd]\nenabled = true\nrouter_id = \"192.0.2.1\"\n\
             local_as = 65000\nfib_update = true\n\
             [[bgpd.neighbors]]\nremote = \"203.0.113.10\"\n\
             remote_as = 65010\nmd5_password_file = \"{}\"\n", pass_path);
        let c = Config::parse(&t).unwrap();
        if checked {
            c.check().unwrap();
        }
        c
    }

    fn no_md5_cfg() -> Config {
        let c = Config::parse(
            "[bgpd]\nenabled = true\nrouter_id = \"192.0.2.1\"\n\
             local_as = 65000\nfib_update = true\n\
             [[bgpd.neighbors]]\nremote = \"203.0.113.10\"\n\
             remote_as = 65010\n").unwrap();
        c.check().unwrap();
        c
    }

    //  parse-ONLY parity (check() rejects both-set): the
    //  adapter's `_ => None` arm
    fn both_md5_cfg() -> Config {
        let c = Config::parse(
            "[bgpd]\nenabled = false\nrouter_id = \"192.0.2.1\"\n\
             local_as = 65000\nfib_update = true\n\
             [[bgpd.neighbors]]\nremote = \"203.0.113.10\"\n\
             remote_as = 65010\n\
             md5_key_file = \"/var/omnid/secrets/omnid-bgpd-key\"\n\
             md5_password_file = \"/var/omnid/secrets/omnid-bgpd-pass\"\n").unwrap();
        c
    }

    pub fn run() {
        let root = std::env::args().nth(2).expect("fixture root");
        std::env::set_var("W4_SVC_ROOT", &root);
        let tmpd = format!("{}/tmpb", root);
        let art = format!("{}/bgpd-artifact.conf", root);
        std::fs::create_dir_all(&tmpd).unwrap();

        let set = |p: &str, c: &str| {
            sys::atomic_write(Path::new(p), c, 0o600).unwrap()
        };
        let clear = |p: &str| { let _ = std::fs::remove_file(p); };

        let cc = format!("{}/checkconf-result.txt", root);
        let svc_down = format!("{}/svc-down", root);
        let sec = "/var/omnid/secrets/";
        set(&cc, "ok");

        //  g.* : generate
        report_text("g.empty", bg::generate(&Config::empty()));
        report_text("g.full", bg::generate(&full_cfg(true)));
        report_text("g.stopped", bg::generate(&full_cfg(false)));
        report_text("g.rr", bg::generate(&rr_cfg()));
        report_text("g.md5key",
            bg::generate(&md5_n_cfg(&format!("{}omnid-bgpd-key", sec), true)));
        report_text("g.md5pass",
            bg::generate(&md5_p_cfg(&format!("{}omnid-bgpd-pass", sec), true)));
        report_text("g.md5pass_bad",
            bg::generate(&md5_p_cfg(&format!("{}omnid-bgpd-pwbad", sec), true)));
        report_text("g.md5pass_long",
            bg::generate(&md5_p_cfg(&format!("{}omnid-bgpd-pwlong", sec), true)));
        report_text("g.md5key_odd",
            bg::generate(&md5_n_cfg(&format!("{}omnid-bgpd-odd", sec), true)));
        report_text("g.md5key_nonhex",
            bg::generate(&md5_n_cfg(&format!("{}omnid-bgpd-nonhex", sec), true)));
        report_text("g.md5key_long",
            bg::generate(&md5_n_cfg(&format!("{}omnid-bgpd-keylong", sec), true)));
        report_text("g.md5key_empty",
            bg::generate(&md5_n_cfg(&format!("{}omnid-bgpd-keyempty", sec), true)));
        report_text("g.md5key_missing",
            bg::generate(&md5_n_cfg(&format!("{}omnid-bgpd-keymiss", sec), true)));
        report_text("g.both_md5", bg::generate(&both_md5_cfg()));
        report_text("g.badpath",
            bg::generate(&md5_n_cfg("/etc/key", false)));

        //  v.md5.* : valid_md5_content (pure)
        report("v.md5.ok", bg::valid_md5_content("deadbeefcafe0102"));
        report("v.md5.odd", bg::valid_md5_content("ABCDE"));
        report("v.md5.nonhex", bg::valid_md5_content("deadbeffzz"));
        report("v.md5.empty", bg::valid_md5_content(""));
        report("v.md5.long", bg::valid_md5_content(&"ab".repeat(65)));

        //  val.* : validate
        report("val.ok", bg::validate(&full_cfg(true),
            Path::new(&tmpd)));
        report("val.unmanaged", bg::validate(&Config::empty(),
            Path::new(&tmpd)));
        set(&cc, "fail:bgpd: line 1: syntax error");
        report("val.fail", bg::validate(&full_cfg(true),
            Path::new(&tmpd)));
        set(&cc, "failout:stdout cfg error");
        report("val.failout", bg::validate(&full_cfg(true),
            Path::new(&tmpd)));
        set(&cc, "err:stub refused by harness");
        report("val.rpc", bg::validate(&full_cfg(true),
            Path::new(&tmpd)));
        set(&cc, "ok");
        report("val.md5fail", bg::validate(
            &md5_n_cfg(&format!("{}omnid-bgpd-keymiss", sec), true),
            Path::new(&tmpd)));

        //  a.* : apply
        set(&art, "OLD");
        clear(&svc_down);
        report("a.changed", bg::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        report("a.unchanged", bg::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        set(&svc_down, "down");
        report("a.not_running", bg::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));

        set(&art, "OLD");
        set(&format!("{}/reload-fail", root), "x");
        report("a.reload_fail", bg::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/reload-fail", root));

        //  a.md5_rotation: old artifact carries key A, new key B
        set(&art, &bg::generate(
            &md5_n_cfg(&format!("{}omnid-bgpd-key", sec), true)).unwrap());
        report("a.md5_rotation", bg::apply(
            &md5_n_cfg(&format!("{}omnid-bgpd-key2", sec), true),
            &Config::empty(), Path::new(&art)));

        //  a.md5_removed: clause gone -> reset
        report("a.md5_removed", bg::apply(&no_md5_cfg(),
            &Config::empty(), Path::new(&art)));

        //  a.md5_form: password form replaces the key form -> reset
        report("a.md5_form", bg::apply(
            &md5_p_cfg(&format!("{}omnid-bgpd-pass", sec), true),
            &Config::empty(), Path::new(&art)));

        //  a.md5_reset_fail: reset exits nonzero -> logged, ok
        set(&art, &bg::generate(
            &md5_p_cfg(&format!("{}omnid-bgpd-pass", sec), true)).unwrap());
        set(&format!("{}/reset-fail", root), "x");
        report("a.md5_reset_fail", bg::apply(
            &md5_n_cfg(&format!("{}omnid-bgpd-key", sec), true),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/reset-fail", root));

        //  a.md5_reset_err: the RPC errors -> logged, ok
        set(&format!("{}/reset-err", root), "x");
        report("a.md5_reset_err", bg::apply(
            &md5_n_cfg(&format!("{}omnid-bgpd-key2", sec), true),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/reset-err", root));

        report("a.disabled", bg::apply(&full_cfg(false),
            &Config::empty(), Path::new(&art)));
        report("a.teardown", bg::apply(&Config::empty(),
            &full_cfg(true), Path::new(&art)));
        set(&svc_down, "down");
        report("a.teardown_silent", bg::apply(&Config::empty(),
            &full_cfg(true), Path::new(&art)));
        clear(&svc_down);
        set(&svc_down, "down");
        set(&format!("{}/start-fail", root), "x");
        report("a.start_fail", bg::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/start-fail", root));
        clear(&svc_down);
        set(&svc_down, "down");
        set(&format!("{}/no-come-up", root), "x");
        report("a.no_come_up", bg::apply(&full_cfg(true),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/no-come-up", root));
        clear(&svc_down);
        set(&format!("{}/stop-fail", root), "x");
        report("a.stop_fail", bg::apply(&full_cfg(false),
            &Config::empty(), Path::new(&art)));
        clear(&format!("{}/stop-fail", root));

        //  a.md5gen_fail: generate fails before any artifact op
        report("a.md5gen_fail", bg::apply(
            &md5_n_cfg(&format!("{}omnid-bgpd-keymiss", sec), true),
            &Config::empty(), Path::new(&art)));

        //  ver.* : verify
        set(&art, &bg::generate(&full_cfg(true)).unwrap());
        report("ver.ok", bg::verify(&full_cfg(true), Path::new(&art)));
        set(&svc_down, "down");
        report("ver.enabled_stopped",
            bg::verify(&full_cfg(true), Path::new(&art)));
        clear(&svc_down);
        report("ver.disabled_running",
            bg::verify(&full_cfg(false), Path::new(&art)));
        set(&art, "TAMPER");
        report("ver.artifact",
            bg::verify(&full_cfg(true), Path::new(&art)));
        report("ver.md5_fail", bg::verify(
            &md5_n_cfg(&format!("{}omnid-bgpd-keymiss", sec), true),
            Path::new(&art)));

        //  sl.* : state_line
        set(&art, "AS 65000\n");
        println!("sl.present={}",
            bg::state_line(Path::new(&art)).unwrap());
        clear(&art);
        println!("sl.none={}",
            bg::state_line(Path::new(&art)).unwrap());

        //  d.* : drift
        let dv = bg::drift(&Config::empty(), &Config::empty(),
            Path::new(&art));
        println!("d.both_absent={}", serde_json::to_string(&dv).unwrap());
        set(&svc_down, "down");
        set(&art, &bg::generate(&full_cfg(true)).unwrap());
        let dv = bg::drift(&full_cfg(true), &Config::empty(),
            Path::new(&art));
        println!("d.service={}", serde_json::to_string(&dv).unwrap());
        set(&art, "TAMPER");
        let dv = bg::drift(&full_cfg(true), &Config::empty(),
            Path::new(&art));
        println!("d.svc_artifact={}", serde_json::to_string(&dv).unwrap());
        clear(&svc_down);
        set(&art, &bg::generate(&full_cfg(true)).unwrap());
        let dv = bg::drift(&full_cfg(true), &Config::empty(),
            Path::new(&art));
        println!("d.insync={}", serde_json::to_string(&dv).unwrap());
        let dv = bg::drift(&Config::empty(), &full_cfg(true),
            Path::new(&art));
        println!("d.teardown_watch={}", serde_json::to_string(&dv).unwrap());
        let dv = bg::drift(
            &md5_n_cfg(&format!("{}omnid-bgpd-keymiss", sec), true),
            &Config::empty(), Path::new(&art));
        println!("d.md5_error={}", serde_json::to_string(&dv).unwrap());
    }
}


mod wg_mode {
    //  W4.5.8 differential: the VERBATIM src/adapters/wg.rs vs
    //  the Ada Omnid.Wg port (ada/w4_wg_test.adb).  Fixtures:
    //  ifaces/<name>.txt live states, samples/*.txt parser
    //  inputs, live/<variant>.txt copied in per case; the
    //  transient tmp handoffs land in <root>/wg-tmp/ and are
    //  normalized in the recordings.  Secrets: the REAL
    //  /var/omnid/secrets paths; run_wg.sh seeds them.
    use crate::model::Config;
    use crate::wg_adapter as wg;
    use crate::crypto;
    use std::path::{Path, PathBuf};

    fn report(tag: &str, r: Result<(), String>) {
        match r {
            Ok(()) => println!("{}=ok", tag),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    const ALICE_PRIV: &str =
        "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
    const ALICE_PUB: &str =
        "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
    const P1: &str = "lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=";
    const P2: &str = "2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=";
    const P3: &str = "3mbmp7C0bOhow5XgYvjq0kM0y6g6Cxq3ePnclVfZ4mA=";
    const PSK_LIT: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn main_toml(strict: bool) -> String {
        let mut t = String::from(
            "[interfaces.wg0]\ncreate = true\nup = true\n\
             [wireguard.wg0]\n\
             private_key = \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\"\n\
             listen_port = 51820\n");
        if strict {
            t.push_str("strict = true\n");
        }
        t.push_str(&format!(
            "[[wireguard.wg0.peers]]\npublic_key = \"{}\"\n\
             allowed_ips = [\"10.99.2.7/32\", \"10.99.1.0/24\"]\n\
             endpoint = \"203.0.113.10:51820\"\n\
             preshared_key = \"{}\"\n\
             persistent_keepalive = 25\n\
             description = \"dc1 uplink\"\n\
             [[wireguard.wg0.peers]]\npublic_key = \"{}\"\n\
             allowed_ips = [\"10.88.0.0/16\"]\n",
            P1, PSK_LIT, P2));
        t
    }

    fn main_cfg(strict: bool) -> Config {
        let c = Config::parse(&main_toml(strict)).unwrap();
        c.check().unwrap();
        c
    }

    fn cfg_over(toml_extra: &str) -> Config {
        let t = format!("{}{}", main_toml(false), toml_extra);
        let c = Config::parse(&t).unwrap();
        c.check().unwrap();
        c
    }

    fn replace_main(mut c: Config, f: impl FnOnce(&mut crate::model::WgCfg))
        -> Config
    {
        f(c.wireguard.get_mut("wg0").unwrap());
        c
    }

    fn key_file_cfg(path: &str) -> Config {
        let c = main_cfg(false);
        replace_main(c, |w| {
            w.private_key = None;
            w.private_key_file = Some(path.to_string());
        })
    }

    pub fn run() {
        let root = std::env::args().nth(2).expect("fixture root");
        std::env::set_var("W4_SVC_ROOT", &root);
        let tmpd = format!("{}/wg-tmp", root);
        let ifd = format!("{}/ifaces", root);
        std::fs::create_dir_all(&tmpd).unwrap();
        std::fs::create_dir_all(&ifd).unwrap();
        let tmp = PathBuf::from(&tmpd);

        let clear = |p: &str| { let _ = std::fs::remove_file(p); };
        let read = |p: &str| {
            std::fs::read_to_string(p).unwrap_or_default()
        };
        let copy_live = |variant: &str| {
            let src = format!("{}/live/{}.txt", root, variant);
            let _ = std::fs::copy(&src, format!("{}/wg0.txt", ifd));
        };
        let list_tmp = || -> String {
            let mut names: Vec<String> = std::fs::read_dir(&tmpd)
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.file_name()
                            .to_string_lossy().to_string())
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            if names.is_empty() {
                "clean".to_string()
            } else {
                names.join(",")
            }
        };

        //  p.* : the parser (pure, over driver-seeded samples)
        println!("p.sample={:?}",
            wg::parse_wg_output(&read(&format!(
                "{}/samples/sample.txt", root))));
        println!("p.jitter={:?}",
            wg::parse_wg_output(&read(&format!(
                "{}/samples/jitter.txt", root))));
        println!("p.crlf={:?}",
            wg::parse_wg_output(&read(&format!(
                "{}/samples/crlf.txt", root))));
        println!("p.dup={:?}",
            wg::parse_wg_output(&read(&format!(
                "{}/samples/dup.txt", root))));
        println!("p.badpka={:?}",
            wg::parse_wg_output(&read(&format!(
                "{}/samples/badpka.txt", root))));
        println!("p.empty={:?}", wg::parse_wg_output(""));

        //  sl.* : state_line
        copy_live("clean");
        println!("sl.present={}",
            wg::state_line("wg0").unwrap());
        clear(&format!("{}/wg0.txt", ifd));
        println!("sl.missing={}",
            wg::state_line("wg0").unwrap());

        //  v.* : the X25519 derivation (KAT-pinned by the driver)
        match crypto::wg_public_from_private(ALICE_PRIV) {
            Some(p) => println!("v.pub.alice={}", p),
            None => println!("v.pub.alice=err"),
        }
        match crypto::wg_public_from_private("not base64!!") {
            Some(p) => println!("v.pub.bad={}", p),
            None => println!("v.pub.bad=err"),
        }

        report("val.ok", wg::validate(&main_cfg(false)));

        //  a.* : apply
        copy_live("clean");
        report("a.clean", wg::apply(&main_cfg(false),
            &main_cfg(false), &tmp));
        std::fs::write(format!("{}/wg-key-999", tmpd), "leftover")
            .unwrap();
        report("a.sweep", wg::apply(&main_cfg(false),
            &main_cfg(false), &tmp));
        println!("tmp.after_sweep={}", list_tmp());

        copy_live("keydiff");
        report("a.keydiff", wg::apply(&main_cfg(false),
            &Config::empty(), &tmp));

        copy_live("keydiff");
        report("a.keyfile", wg::apply(
            &key_file_cfg("/var/omnid/secrets/omnid-wg-privfile"),
            &Config::empty(), &tmp));

        copy_live("portdiff");
        report("a.portdiff", wg::apply(&main_cfg(false),
            &Config::empty(), &tmp));

        copy_live("pkachange");
        report("a.pkachange", wg::apply(&main_cfg(false),
            &Config::empty(), &tmp));
        println!("tmp.after_pkachange={}", list_tmp());

        copy_live("misspeer");
        report("a.misspeer", wg::apply(&main_cfg(false),
            &Config::empty(), &tmp));

        //  a.pskfile: preshared_key_file -> the persistent path
        let psk_file_cfg = replace_main(main_cfg(false), |w| {
            let p = w.peers.first_mut().unwrap();
            p.preshared_key = None;
            p.preshared_key_file =
                Some("/var/omnid/secrets/omnid-wg-pskfile".into());
        });
        copy_live("pkachange");
        report("a.pskfile", wg::apply(&psk_file_cfg,
            &Config::empty(), &tmp));

        //  a.hostep: hostname endpoint -> re-applied EVERY time
        let host_ep_cfg = replace_main(main_cfg(false), |w| {
            w.peers.first_mut().unwrap().endpoint =
                Some("upstream.example.org:51820".into());
        });
        copy_live("hostname");
        report("a.hostep", wg::apply(&host_ep_cfg,
            &Config::empty(), &tmp));

        //  a.twoiface: sorted-map iteration order (wg0 then wg1)
        let two_toml = format!("{}\
            [interfaces.wg1]\ncreate = true\nup = true\n\
            [wireguard.wg1]\n\
            private_key = \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\"\n\
            listen_port = 51822\n\
            [[wireguard.wg1.peers]]\npublic_key = \"{}\"\n\
            allowed_ips = [\"10.88.0.0/16\"]\n",
            main_toml(false), P2);
        let two_cfg = {
            let c = Config::parse(&two_toml).unwrap();
            c.check().unwrap();
            c
        };
        copy_live("keydiff");
        std::fs::copy(format!("{}/live/noport.txt", root),
            format!("{}/wg1.txt", ifd)).unwrap();
        report("a.twoiface", wg::apply(&two_cfg,
            &Config::empty(), &tmp));
        clear(&format!("{}/wg1.txt", ifd));

        copy_live("extrap");
        report("a.extrarem", wg::apply(&main_cfg(true),
            &Config::empty(), &tmp));

        //  a.managedrem: the old config managed p3 -> removed
        let main_p3_cfg = cfg_over(&format!(
            "[[wireguard.wg0.peers]]\npublic_key = \"{}\"\n\
             allowed_ips = [\"10.77.0.0/16\"]\n", P3));
        copy_live("extrap");
        report("a.managedrem", wg::apply(&main_cfg(false),
            &main_p3_cfg, &tmp));

        copy_live("extrap");
        report("a.nomanagedrem", wg::apply(&main_cfg(false),
            &Config::empty(), &tmp));

        copy_live("clean");
        report("a.teardown", wg::apply(&Config::empty(),
            &main_cfg(false), &tmp));

        clear(&format!("{}/wg0.txt", ifd));
        report("a.teardowngone", wg::apply(&Config::empty(),
            &main_cfg(false), &tmp));

        //  a.selfpeer: the resolved self-peer guard
        let self_toml = format!(
            "[interfaces.wg0]\ncreate = true\nup = true\n\
             [wireguard.wg0]\n\
             private_key_file = \"/var/omnid/secrets/omnid-wg-privfile\"\n\
             [[wireguard.wg0.peers]]\npublic_key = \"{}\"\n\
             allowed_ips = [\"10.66.0.0/16\"]\n", ALICE_PUB);
        let self_cfg = {
            let c = Config::parse(&self_toml).unwrap();
            c.check().unwrap();
            c
        };
        copy_live("clean");
        report("a.selfpeer", wg::apply(&self_cfg,
            &Config::empty(), &tmp));

        copy_live("keydiff");
        std::fs::write(format!("{}/wg-key-fail", root), "x").unwrap();
        report("a.keyfail", wg::apply(&main_cfg(false),
            &Config::empty(), &tmp));
        clear(&format!("{}/wg-key-fail", root));
        println!("tmp.after_keyfail={}", list_tmp());

        copy_live("keydiff");
        std::fs::write(format!("{}/wg-key-fail", root), "x").unwrap();
        report("a.keyfilefail", wg::apply(
            &key_file_cfg("/var/omnid/secrets/omnid-wg-privfile"),
            &Config::empty(), &tmp));
        clear(&format!("{}/wg-key-fail", root));

        copy_live("portdiff");
        std::fs::write(format!("{}/wg-port-fail", root), "x").unwrap();
        report("a.portfail", wg::apply(&main_cfg(false),
            &Config::empty(), &tmp));
        clear(&format!("{}/wg-port-fail", root));

        copy_live("misspeer");
        std::fs::write(format!("{}/peer-add-fail", root), "x").unwrap();
        report("a.peeraddfail", wg::apply(&main_cfg(false),
            &Config::empty(), &tmp));
        clear(&format!("{}/peer-add-fail", root));
        println!("tmp.after_peeraddfail={}", list_tmp());

        copy_live("pkachange");
        std::fs::write(format!("{}/peer-del-err", root), "x").unwrap();
        report("a.peerdelerr", wg::apply(&main_cfg(false),
            &Config::empty(), &tmp));
        clear(&format!("{}/peer-del-err", root));

        copy_live("pkachange");
        std::fs::write(format!("{}/peer-descr-fail", root), "x").unwrap();
        report("a.descrfail", wg::apply(&main_cfg(false),
            &Config::empty(), &tmp));
        clear(&format!("{}/peer-descr-fail", root));

        //  parse-only error arms (check() rejects these)
        let neither_cfg =
            replace_main(main_cfg(false), |w| { w.private_key = None; });
        copy_live("clean");
        report("a.neither", wg::apply(&neither_cfg,
            &Config::empty(), &tmp));

        let both_cfg = {
            let c = key_file_cfg("/var/omnid/secrets/omnid-wg-privfile");
            replace_main(c, |w| {
                w.private_key = Some(ALICE_PRIV.into());
            })
        };
        report("a.bothkey", wg::apply(&both_cfg,
            &Config::empty(), &tmp));

        let psk_both_cfg = replace_main(main_cfg(false), |w| {
            w.peers.first_mut().unwrap().preshared_key_file =
                Some("/var/omnid/secrets/omnid-wg-pskfile".into());
        });
        report("a.pskboth", wg::apply(&psk_both_cfg,
            &Config::empty(), &tmp));

        let bad_ep_cfg = replace_main(main_cfg(false), |w| {
            w.peers.first_mut().unwrap().endpoint =
                Some("bad".into());
        });
        report("a.badep", wg::apply(&bad_ep_cfg,
            &Config::empty(), &tmp));

        report("a.secretmiss", wg::apply(
            &key_file_cfg("/var/omnid/secrets/omnid-wg-miss"),
            &Config::empty(), &tmp));

        //  ver.* : verify
        copy_live("clean");
        report("ver.ok", wg::verify(&main_cfg(false)));
        copy_live("keydiff");
        report("ver.key", wg::verify(&main_cfg(false)));
        copy_live("portdiff");
        report("ver.port", wg::verify(&main_cfg(false)));
        copy_live("noport");
        report("ver.portnone", wg::verify(&main_cfg(false)));
        copy_live("misspeer");
        report("ver.misspeer", wg::verify(&main_cfg(false)));
        copy_live("pkachange");
        report("ver.mismatch", wg::verify(&main_cfg(false)));
        copy_live("extrap");
        report("ver.strict", wg::verify(&main_cfg(true)));
        copy_live("clean");
        report("ver.secret", wg::verify(
            &key_file_cfg("/var/omnid/secrets/omnid-wg-miss")));

        //  d.* : drift
        copy_live("clean");
        let dv = wg::drift(&main_cfg(false), &Config::empty());
        println!("d.ok={}", serde_json::to_string(&dv).unwrap());
        clear(&format!("{}/wg0.txt", ifd));
        let dv = wg::drift(&main_cfg(false), &Config::empty());
        println!("d.iferr={}", serde_json::to_string(&dv).unwrap());
        copy_live("diverged");
        let dv = wg::drift(&main_cfg(false), &Config::empty());
        println!("d.issues={}", serde_json::to_string(&dv).unwrap());
        copy_live("extrap");
        let dv = wg::drift(&main_cfg(true), &Config::empty());
        println!("d.strict={}", serde_json::to_string(&dv).unwrap());
        let dv = wg::drift(&Config::empty(), &Config::empty());
        println!("d.emptywg={}", serde_json::to_string(&dv).unwrap());
    }
}

mod iface_mode {
    //  W4.5.9 — the iface differential (oracle side): the VERBATIM
    //  src/adapters/iface.rs driven over seeded fixtures.  The Ada
    //  harness (ada/w4_iface_test.adb) implements the IDENTICAL
    //  case protocol — same seeds, same calls, same print formats.
    //  Recorded liberty: parse_addr_prefix's plen '+'/leading-zero
    //  forms (u8::from_str accepts them; the PROVED core's grammar
    //  does not) are outside the corpus — a documented protocol
    //  limit, the dhcpd/route precedent.
    use crate::iface_adapter as ifc;
    use crate::model::{resolve_wireless, Config, InterfaceCfg, WirelessCfg};
    use crate::sys;
    use std::path::{Path, PathBuf};

    fn read(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap_or_default()
    }

    fn write(p: &Path, t: &str) {
        std::fs::write(p, t).unwrap();
    }

    fn report(tag: &str, r: Result<(), String>) {
        match r {
            Ok(()) => println!("{}=ok", tag),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    fn icfg(addrs: &[&str]) -> InterfaceCfg {
        let mut i = InterfaceCfg::default();
        i.ips = addrs.iter().map(|s| s.to_string()).collect();
        i
    }

    fn wcfg(
        nwid: &str,
        wpakey: Option<&str>,
        wpakey_file: Option<&str>,
        chan: u16,
        mode: Option<&str>,
        hostap: bool,
    ) -> WirelessCfg {
        WirelessCfg {
            nwid: nwid.to_string(),
            wpakey: wpakey.map(|s| s.to_string()),
            wpakey_file: wpakey_file.map(|s| s.to_string()),
            chan,
            mode: mode.map(|s| s.to_string()),
            hostap,
        }
    }

    fn cfg_of(entries: Vec<(&str, InterfaceCfg)>) -> Config {
        let mut c = Config::empty();
        for (n, i) in entries {
            c.interfaces.insert(n.to_string(), i);
        }
        c
    }

    pub fn run() {
        let r: PathBuf = std::env::args().nth(2).expect("fixture root").into();
        let art = r.join("artifacts");
        std::fs::create_dir_all(&art).unwrap();
        let sam = r.join("samples");
        let ifd = r.join("ifaces");

        let seed = |name: &str, text: &str| {
            write(&ifd.join(format!("{}.txt", name)), text)
        };
        let hide = |name: &str| {
            write(&ifd.join(format!("{}.HIDDEN", name)), "")
        };
        let unhide = |name: &str| {
            let _ = std::fs::remove_file(ifd.join(format!("{}.HIDDEN", name)));
        };
        let flag = |op: &str| write(&r.join(format!("if-{}-fail", op)), "");
        let unflag = |op: &str| {
            let _ = std::fs::remove_file(r.join(format!("if-{}-fail", op)));
        };
        let art_path = |name: &str| art.join(format!("hostname.{}", name));
        let art_del = |name: &str| {
            let _ = std::fs::remove_file(art_path(name));
        };
        let artcat = |case: &str, name: &str| {
            println!(
                "a.{}.art={:?}",
                case,
                sys::read_file_or_default(&art_path(name))
            );
        };

        //  ---- p.* : parse_ifconfig_output over the sample corpus
        for case in [
            "sample", "vio", "wlan", "nwidq", "nesc", "nwidqopen",
            "nwidchan", "nwidcut", "ptp", "hostile", "crlf",
            "noncontig", "zeromask", "mediaonly", "medianoval",
            "chandrop", "mtuzero", "mtuover", "mtunone", "descempty",
            "uponly", "wlan2",
        ] {
            println!(
                "p.{}={:?}",
                case,
                ifc::parse_ifconfig_output(&read(
                    &sam.join(format!("{}.txt", case))))
            );
        }
        println!("p.empty={:?}", ifc::parse_ifconfig_output(""));

        //  ---- h.* : state_line (hash_line + the artifact suffix)
        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 10.0.0.1 netmask 0xffffff00\n\tinet 10.0.0.2 netmask 0xffffff00\n");
        seed("ax0", "ax0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,AUTOCONF4> mtu 1500\n\tinet 45.1.2.3 netmask 0xfffffe00\n\tinet 45.9.8.7 netmask 0xfffffe00\n");
        seed("ath0", "athn0: flags=8943<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tmedia: IEEE802.11 autoselect mode 11n hostap\n\tieee80211: nwid AP chan 6 wpakey\n");
        art_del("em0");
        println!("h.static={}", ifc::state_line("em0", &art).unwrap());
        println!("h.auto={}", ifc::state_line("ax0", &art).unwrap());
        println!("h.wlan={}", ifc::state_line("ath0", &art).unwrap());
        write(&art_path("em0"), "inet 10.0.0.5/24\n");
        println!("h.art={}", ifc::state_line("em0", &art).unwrap());
        println!("h.miss={}", ifc::state_line("em8", &art).unwrap());
        art_del("em0");

        //  ---- g.* : generate_hostname (resolved configs only)
        let gfull = wcfg("AP", Some("VeryLongPassword"), None, 6, Some("11n"), true);
        println!("g.full={:?}", ifc::generate_hostname(&gfull));
        let gplain = wcfg("x", Some("12345678"), None, 1, None, false);
        println!("g.plain={:?}", ifc::generate_hostname(&gplain));
        let gunres = wcfg("x", None, None, 1, None, false);
        println!("g.unres={:?}", ifc::generate_hostname(&gunres));

        //  ---- s.* : resolve_wireless (the secret resolver)
        println!("s.literal={:?}", resolve_wireless(&gfull));
        let sfile = wcfg("AP", None, Some("/var/omnid/secrets/omnid-if-wpakey"), 6, None, false);
        println!("s.file={:?}", resolve_wireless(&sfile));
        let sboth = wcfg("AP", Some("a1234567"), Some("/var/omnid/secrets/omnid-if-wpakey"), 6, None, false);
        println!("s.both={:?}", resolve_wireless(&sboth));
        let sneither = wcfg("AP", None, None, 6, None, false);
        println!("s.neither={:?}", resolve_wireless(&sneither));
        let sshort = wcfg("AP", None, Some("/var/omnid/secrets/omnid-if-short"), 6, None, false);
        println!("s.short={:?}", resolve_wireless(&sshort));
        let slong = wcfg("AP", None, Some("/var/omnid/secrets/omnid-if-long"), 6, None, false);
        println!("s.long={:?}", resolve_wireless(&slong));
        let sspace = wcfg("AP", None, Some("/var/omnid/secrets/omnid-if-space"), 6, None, false);
        println!("s.space={:?}", resolve_wireless(&sspace));
        let smiss = wcfg("AP", None, Some("/var/omnid/secrets/omnid-if-miss"), 6, None, false);
        println!("s.miss={:?}", resolve_wireless(&smiss));
        let sbad = wcfg("AP", None, Some("/etc/passwd"), 6, None, false);
        println!("s.badpath={:?}", resolve_wireless(&sbad));

        //  ---- val.* : validate (em9 is fixture-backed + HIDDEN)
        report("val.ok", ifc::validate(&cfg_of(vec![("em0", icfg(&["192.168.1.1/24"]))])));
        report("val.nocreate", ifc::validate(&cfg_of(vec![("em9", icfg(&["10.9.0.1/32"]))])));
        let mut c9 = cfg_of(vec![("em9", icfg(&["10.9.0.1/32"]))]);
        c9.interfaces.get_mut("em9").unwrap().create = true;
        report("val.create", ifc::validate(&c9));

        //  ---- a.* : apply (the diff-apply matrix)
        let hdr = "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n";
        let downhdr = "em0: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 1500\n";

        seed("em0", hdr);
        art_del("em0");
        report("a.add", ifc::apply(
            &cfg_of(vec![("em0", icfg(&["192.168.1.1/24"]))]),
            &Config::empty(), &art));

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.1.1 netmask 0xffffff00\n");
        report("a.nochange", ifc::apply(
            &cfg_of(vec![("em0", icfg(&["192.168.1.1/24"]))]),
            &Config::empty(), &art));

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 10.0.0.1 netmask 0xffffff00\n\tinet 192.168.1.1 netmask 0xffffff00\n");
        report("a.rem", ifc::apply(
            &cfg_of(vec![("em0", icfg(&["192.168.1.1/24"]))]),
            &cfg_of(vec![("em0", icfg(&["10.0.0.1/24"]))]), &art));

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.1.1 netmask 0xffffff00\n\tinet 10.9.9.9 netmask 0xffffff00\n");
        let mut cstrict = cfg_of(vec![("em0", icfg(&["192.168.1.1/24"]))]);
        cstrict.interfaces.get_mut("em0").unwrap().strict = true;
        report("a.strict", ifc::apply(&cstrict, &Config::empty(), &art));
        report("a.keep", ifc::apply(
            &cfg_of(vec![("em0", icfg(&["192.168.1.1/24"]))]),
            &Config::empty(), &art));

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.1.1 netmask 0xfffffe00\n");
        report("a.readd", ifc::apply(
            &cfg_of(vec![("em0", icfg(&["192.168.1.1/24"]))]),
            &Config::empty(), &art));

        hide("em9");
        let mut ccreate = cfg_of(vec![("em9", icfg(&["10.9.0.1/32"]))]);
        ccreate.interfaces.get_mut("em9").unwrap().create = true;
        report("a.create", ifc::apply(&ccreate, &Config::empty(), &art));

        hide("em9");
        flag("create");
        report("a.createfail", ifc::apply(&ccreate, &Config::empty(), &art));
        unflag("create");

        report("a.nocreate", ifc::apply(
            &cfg_of(vec![("em8", icfg(&["10.8.0.1/32"]))]),
            &Config::empty(), &art));

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 10.0.0.1 netmask 0xffffff00\n");
        flag("deladdr");
        report("a.delfail", ifc::apply(
            &cfg_of(vec![("em0", icfg(&[]))]),
            &cfg_of(vec![("em0", icfg(&["10.0.0.1/24"]))]), &art));
        unflag("deladdr");

        seed("em0", hdr);
        flag("alias");
        report("a.addfail", ifc::apply(
            &cfg_of(vec![("em0", icfg(&["192.168.1.1/24"]))]),
            &Config::empty(), &art));
        unflag("alias");

        seed("em0", hdr);
        let mut cmtu = cfg_of(vec![("em0", icfg(&[]))]);
        cmtu.interfaces.get_mut("em0").unwrap().mtu = Some(8000);
        report("a.mtu", ifc::apply(&cmtu, &Config::empty(), &art));
        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 8000\n");
        report("a.mtusame", ifc::apply(&cmtu, &Config::empty(), &art));

        seed("em0", hdr);
        let mut cdesc = cfg_of(vec![("em0", icfg(&[]))]);
        cdesc.interfaces.get_mut("em0").unwrap().description = Some("edge link".to_string());
        report("a.desc", ifc::apply(&cdesc, &Config::empty(), &art));
        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tdescription: edge link\n");
        report("a.descsame", ifc::apply(&cdesc, &Config::empty(), &art));

        seed("em0", downhdr);
        let mut cup = cfg_of(vec![("em0", icfg(&[]))]);
        cup.interfaces.get_mut("em0").unwrap().up = Some(true);
        report("a.up", ifc::apply(&cup, &Config::empty(), &art));
        seed("em0", hdr);
        let mut cdown = cfg_of(vec![("em0", icfg(&[]))]);
        cdown.interfaces.get_mut("em0").unwrap().up = Some(false);
        report("a.down", ifc::apply(&cdown, &Config::empty(), &art));
        seed("em0", hdr);
        report("a.upnone", ifc::apply(
            &cfg_of(vec![("em0", icfg(&[]))]), &Config::empty(), &art));
        seed("em0", hdr);
        report("a.upok", ifc::apply(&cup, &Config::empty(), &art));

        seed("em0", hdr);
        let mut cdhcp = cfg_of(vec![("em0", icfg(&[]))]);
        cdhcp.interfaces.get_mut("em0").unwrap().dhcp = true;
        report("a.dhcparm", ifc::apply(&cdhcp, &Config::empty(), &art));

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,AUTOCONF4> mtu 1500\n");
        report("a.dhcpdis", ifc::apply(
            &cfg_of(vec![("em0", icfg(&[]))]),
            &cfg_of(vec![("em0", {
                let mut i = icfg(&[]); i.dhcp = true; i
            })]), &art));
        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,AUTOCONF4> mtu 1500\n");
        report("a.dhcpkeep", ifc::apply(
            &cfg_of(vec![("em0", icfg(&[]))]), &Config::empty(), &art));

        //  wireless block
        let mut iwl = icfg(&[]);
        iwl.wireless = Some(wcfg("AP", Some("12345678"), None, 6, None, false));
        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tieee80211: nwid other chan 1 wpakey\n");
        art_del("em0");
        report("a.wlanapply", ifc::apply(
            &cfg_of(vec![("em0", iwl.clone())]), &Config::empty(), &art));
        artcat("wlanapply", "em0");

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tieee80211: nwid AP chan 6 wpakey\n");
        let wok = wcfg("AP", Some("12345678"), None, 6, None, false);
        write(&art_path("em0"),
              &ifc::generate_hostname(&resolve_wireless(&wok).unwrap()).unwrap());
        report("a.wlansame", ifc::apply(
            &cfg_of(vec![("em0", iwl.clone())]), &Config::empty(), &art));
        artcat("wlansame", "em0");

        seed("em0", hdr);
        art_del("em0");
        report("a.wlannonradio", ifc::apply(
            &cfg_of(vec![("em0", iwl.clone())]), &Config::empty(), &art));
        artcat("wlannonradio", "em0");

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tieee80211: nwid other chan 1 wpakey\n");
        art_del("em0");
        flag("wlanapply");
        report("a.wlanfail", ifc::apply(
            &cfg_of(vec![("em0", iwl.clone())]), &Config::empty(), &art));
        unflag("wlanapply");

        let mut ioldwl = icfg(&[]);
        ioldwl.wireless = Some(wcfg("AP", Some("12345678"), None, 6, None, false));
        seed("em0", hdr);
        write(&art_path("em0"), "stale bytes\n");
        report("a.wlanteardown", ifc::apply(
            &cfg_of(vec![("em0", icfg(&[]))]),
            &cfg_of(vec![("em0", ioldwl.clone())]), &art));
        artcat("wlanteardown", "em0");

        //  leaving-config block
        seed("lo9", "lo9: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 32768\n");
        let mut iold9 = icfg(&["10.1.0.1/32"]);
        iold9.create = true;
        report("a.leavecreate", ifc::apply(
            &Config::empty(), &cfg_of(vec![("lo9", iold9)]), &art));

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,AUTOCONF4> mtu 1500\n\tinet 10.0.0.1 netmask 0xffffff00\n");
        let mut ioldkeep = icfg(&["10.0.0.1/24"]);
        ioldkeep.dhcp = true;
        report("a.leavekeep", ifc::apply(
            &Config::empty(), &cfg_of(vec![("em0", ioldkeep)]), &art));

        report("a.leavegone", ifc::apply(
            &Config::empty(), &cfg_of(vec![("em7", icfg(&["10.7.0.1/32"]))]), &art));

        seed("em0", hdr);
        write(&art_path("em0"), "stale bytes\n");
        report("a.leavewlan", ifc::apply(
            &Config::empty(), &cfg_of(vec![("em0", ioldwl.clone())]), &art));
        artcat("leavewlan", "em0");

        seed("em0", hdr);
        seed("eth5", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n");
        report("a.order", ifc::apply(
            &cfg_of(vec![("eth5", icfg(&["10.0.0.2/24"])), ("em0", icfg(&["10.0.0.1/24"]))]),
            &Config::empty(), &art));

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 10.0.0.1 netmask 0xffffff00\n");
        seed("eth5", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 10.0.0.2 netmask 0xffffff00\n");
        report("a.leaveorder", ifc::apply(
            &Config::empty(),
            &cfg_of(vec![("eth5", icfg(&["10.0.0.2/24"])), ("em0", icfg(&["10.0.0.1/24"]))]),
            &art));

        //  ---- v.* : verify
        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.1.1 netmask 0xffffff00\n");
        report("v.ok", ifc::verify(&cfg_of(vec![("em0", icfg(&["192.168.1.1/24"]))]), &art));

        seed("em0", hdr);
        report("v.missaddr", ifc::verify(
            &cfg_of(vec![("em0", icfg(&["192.168.1.1/24"]))]), &art));

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.1.1 netmask 0xffffff00\n\tinet 10.9.9.9 netmask 0xffffff00\n");
        let mut vstrict = cfg_of(vec![("em0", icfg(&["192.168.1.1/24"]))]);
        vstrict.interfaces.get_mut("em0").unwrap().strict = true;
        report("v.strict", ifc::verify(&vstrict, &art));

        seed("em0", hdr);
        report("v.mtu", ifc::verify(&cmtu, &art));

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tdescription: old text\n");
        report("v.desc", ifc::verify(&cdesc, &art));

        seed("em0", downhdr);
        report("v.linkup", ifc::verify(&cup, &art));

        seed("em0", hdr);
        report("v.linkdown", ifc::verify(&cdown, &art));

        seed("em0", hdr);
        report("v.dhcp", ifc::verify(&cdhcp, &art));

        let mut vwl = icfg(&[]);
        vwl.wireless = Some(wcfg("AP", Some("12345678"), None, 6, Some("11n"), true));
        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tieee80211: nwid AP chan 6 wpakey\n");
        write(&art_path("em0"), "wrong artifact\n");
        report("v.wlanart", ifc::verify(&cfg_of(vec![("em0", vwl.clone())]), &art));

        write(&art_path("em0"),
              &ifc::generate_hostname(&resolve_wireless(&vwl.wireless.clone().unwrap()).unwrap()).unwrap());
        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tieee80211: nwid other chan 1 wpakey\n");
        report("v.wlanstate", ifc::verify(&cfg_of(vec![("em0", vwl.clone())]), &art));

        report("v.gone", ifc::verify(&cfg_of(vec![("em8", icfg(&["10.8.0.1/32"]))]), &art));

        let mut vfile = icfg(&[]);
        vfile.wireless = Some(wcfg("AP", None, Some("/var/omnid/secrets/omnid-if-miss"), 6, None, false));
        seed("em0", hdr);
        art_del("em0");
        report("v.wlanfile", ifc::verify(&cfg_of(vec![("em0", vfile.clone())]), &art));

        //  ---- d.* : drift
        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.1.1 netmask 0xffffff00\n");
        println!("d.ok={}", serde_json::to_string(&ifc::drift(
            &cfg_of(vec![("em0", icfg(&["192.168.1.1/24"]))]),
            &Config::empty(), &art)).unwrap());

        println!("d.iferr={}", serde_json::to_string(&ifc::drift(
            &cfg_of(vec![("em8", icfg(&["10.8.0.1/32"]))]),
            &Config::empty(), &art)).unwrap());

        seed("em0", hdr);
        println!("d.missaddr={}", serde_json::to_string(&ifc::drift(
            &cfg_of(vec![("em0", icfg(&["192.168.1.1/24", "10.0.0.1/24"]))]),
            &Config::empty(), &art)).unwrap());

        println!("d.mtumismatch={}", serde_json::to_string(&ifc::drift(
            &cmtu, &Config::empty(), &art)).unwrap());

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tdescription: old text\n");
        println!("d.desco={}", serde_json::to_string(&ifc::drift(
            &cdesc, &Config::empty(), &art)).unwrap());

        seed("em0", hdr);
        println!("d.combo={}", serde_json::to_string(&ifc::drift(
            &cfg_of(vec![("em0", {
                let mut i = icfg(&["192.168.1.1/24", "10.0.0.1/24"]);
                i.mtu = Some(8000);
                i
            })]), &Config::empty(), &art)).unwrap());

        println!("d.dhcp={}", serde_json::to_string(&ifc::drift(
            &cdhcp, &Config::empty(), &art)).unwrap());

        let dwl = cfg_of(vec![("em0", vwl.clone())]);
        write(&art_path("em0"), "wrong artifact\n");
        println!("d.wlandrift={}", serde_json::to_string(&ifc::drift(
            &dwl, &Config::empty(), &art)).unwrap());

        write(&art_path("em0"),
              &ifc::generate_hostname(&resolve_wireless(&vwl.wireless.clone().unwrap()).unwrap()).unwrap());
        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tieee80211: nwid other chan 1 wpakey\n");
        println!("d.wlanstate={}", serde_json::to_string(&ifc::drift(
            &dwl, &Config::empty(), &art)).unwrap());

        println!("d.wlansecret={}", serde_json::to_string(&ifc::drift(
            &cfg_of(vec![("em0", vfile.clone())]),
            &Config::empty(), &art)).unwrap());

        let dold = cfg_of(vec![("em0", ioldwl.clone())]);
        write(&art_path("em0"), "stale bytes\n");
        println!("d.torn={}", serde_json::to_string(&ifc::drift(
            &cfg_of(vec![("em0", icfg(&[]))]), &dold, &art)).unwrap());

        seed("em0", "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tieee80211: nwid AP chan 6 wpakey\n");
        write(&art_path("em0"),
              &ifc::generate_hostname(&resolve_wireless(&vwl.wireless.clone().unwrap()).unwrap()).unwrap());
        println!("d.cleanart={}", serde_json::to_string(&ifc::drift(
            &dwl, &Config::empty(), &art)).unwrap());

        unhide("em9");
    }
}

mod pf_mode {
    //  W4.5.10 — the pf differential (oracle side): the VERBATIM
    //  src/pf.rs over seeded fixtures (pfctl never executes; the
    //  pf_validate/pf_load seams record, pf_rules/pf_info are
    //  fixture-backed).  The Ada harness (ada/w4_pf_test.adb)
    //  implements the IDENTICAL protocol.
    use crate::model::Config;
    use crate::pf;
    use std::path::PathBuf;

    fn root() -> PathBuf {
        std::env::args().nth(2).expect("fixture root").into()
    }

    fn report(tag: &str, r: Result<(), String>) {
        match r {
            Ok(()) => println!("{}=ok", tag),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    fn write(p: &std::path::Path, t: &str) {
        std::fs::write(p, t).unwrap();
    }

    fn flag(root: &std::path::Path, name: &str) {
        write(&root.join(name), "");
    }

    fn unflag(root: &std::path::Path, name: &str) {
        let _ = std::fs::remove_file(root.join(name));
    }

    pub fn run() {
        let r = root();
        let tmp = r.join("tmp");
        let art = r.join("artifacts");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::create_dir_all(&art).unwrap();
        let boot = art.join("pf-boot.conf");

        //  ---- g.* : generate (Config::parse builds the model)
        let c_rules = Config::parse(
            "[firewall]\nrules = [\"block all\", \"pass out quick on egress\"]\n",
        ).unwrap();
        println!("g.rules={:?}", pf::generate(&c_rules, "dead0000beef"));
        let c_tables = Config::parse(
            "[firewall]\nrules = [\"block all\"]\n[firewall.tables]\nmartians = [\"10.0.0.0/8\", \"192.168.0.0/16\"]\nrfc1918 = [\"192.168.0.0/16\"]\n",
        ).unwrap();
        println!("g.tables={:?}", pf::generate(&c_tables, "ab12"));
        let c_mgmt = Config::parse(
            "[management]\nports = [22, 2222]\nnets = [\"10.0.0.0/8\", \"192.168.0.0/16\"]\n",
        ).unwrap();
        println!("g.mgmt={:?}", pf::generate(&c_mgmt, "cd34"));
        let c_one = Config::parse(
            "[management]\nports = [443]\nnets = [\"10.1.0.0/16\"]\n",
        ).unwrap();
        println!("g.one={:?}", pf::generate(&c_one, "ef56"));
        let c_np = Config::parse(
            "[management]\nprotect = false\n",
        ).unwrap();
        println!("g.noprotect={:?}", pf::generate(&c_np, "0078"));
        let c_def = Config::parse("").unwrap();
        println!("g.defaults={:?}", pf::generate(&c_def, "default00"));

        //  ---- v.* : validate (pfctl -n through the seam)
        let text = pf::generate(&c_rules, "dead0000beef");
        report("v.ok", pf::validate(&text, &tmp));
        flag(&r, "pf-validate-fail");
        report("v.reject", pf::validate(&text, &tmp));
        unflag(&r, "pf-validate-fail");

        //  ---- sh.* : state_hash (the marker filter + the PROVED
        //  sha underneath)
        write(&r.join("pf-rules.txt"),
            "pass quick from <omnid_m_dead0000beef> to <omnid_m_dead0000beef>\nblock drop out on egress\npass in quick proto tcp\n");
        println!("sh.ok={}", pf::state_hash().unwrap());
        flag(&r, "pf-rules-fail");
        println!("sh.fail={:?}", pf::state_hash());
        unflag(&r, "pf-rules-fail");

        //  ---- e.* : is_enabled
        write(&r.join("pf-info.txt"),
            "Status: Enabled\nSince: 2026-12-05 00:00:00\n");
        println!("e.on={}", pf::is_enabled().unwrap());
        write(&r.join("pf-info.txt"), "Status: Disabled\n");
        println!("e.off={}", pf::is_enabled().unwrap());
        flag(&r, "pf-info-fail");
        println!("e.fail={:?}", pf::is_enabled());
        unflag(&r, "pf-info-fail");

        //  ---- a.* : apply (atomic artifact + the pf_load seam)
        report("a.ok", pf::apply_cfg(&c_rules, "dead0000beef", &boot));
        println!("a.ok.art={:?}",
            std::fs::read_to_string(&boot).unwrap_or_default());
        flag(&r, "pf-load-fail");
        report("a.fail", pf::apply_cfg(&c_rules, "dead0000beef", &boot));
        unflag(&r, "pf-load-fail");

        //  ---- ver.* : verify (enabled + the marker live)
        write(&r.join("pf-info.txt"), "Status: Enabled\n");
        write(&r.join("pf-rules.txt"),
            "block drop out on egress\npass quick from <omnid_m_dead0000beef> to <omnid_m_dead0000beef>\n");
        report("ver.ok", pf::verify("dead0000beef"));
        write(&r.join("pf-info.txt"), "Status: Disabled\n");
        report("ver.disabled", pf::verify("dead0000beef"));
        write(&r.join("pf-info.txt"), "Status: Enabled\n");
        write(&r.join("pf-rules.txt"), "block drop all\n");
        report("ver.nomarker", pf::verify("dead0000beef"));
        flag(&r, "pf-rules-fail");
        report("ver.srfail", pf::verify("dead0000beef"));
        unflag(&r, "pf-rules-fail");
        unflag(&r, "pf-rules.txt");
    }
}

mod registry_mode {
    //  W4.5.10b — the registry differential (oracle side): the
    //  VERBATIM src/adapters/mod.rs (mounted as crate::registry,
    //  children = the real adapters) over seeded fixtures.  The
    //  dependency order of the recorded RPC calls IS the proof.
    //  The Ada harness (ada/w4_registry_test.adb) implements the
    //  IDENTICAL protocol.  The sysctl knob is read via the REAL
    //  sysctl(8) both sides (the sysctl-suite precedent; the
    //  mutating half records only, so the live value is stable
    //  across both runs).
    use crate::model::Config;
    use crate::registry as reg;
    use std::path::{Path, PathBuf};

    fn root() -> PathBuf {
        std::env::args().nth(2).expect("fixture root").into()
    }

    fn report(tag: &str, r: Result<(), String>) {
        match r {
            Ok(()) => println!("{}=ok", tag),
            Err(e) => println!("{}=err:{}", tag, e),
        }
    }

    fn write(p: &Path, t: &str) {
        std::fs::write(p, t).unwrap();
    }

    fn flag(root: &Path, name: &str) {
        write(&root.join(name), "");
    }

    fn unflag(root: &Path, name: &str) {
        let _ = std::fs::remove_file(root.join(name));
    }

    fn composite_toml() -> String {
        let mut t = String::new();
        t.push_str("[sysctl]\n\"net.inet.ip.forwarding\" = \"1\"\n");
        t.push_str("[interfaces.em0]\nips = [\"192.168.1.1/24\"]\nup = true\n");
        t.push_str("[interfaces.wg0]\ncreate = true\nup = true\n");
        t.push_str("[wireguard.wg0]\nprivate_key = \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\"\nlisten_port = 51820\n");
        t.push_str("[[wireguard.wg0.peers]]\npublic_key = \"lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\"\nallowed_ips = [\"10.99.1.0/24\"]\nendpoint = \"203.0.113.10:51820\"\n");
        t.push_str("[firewall]\nrules = [\"block all\"]\n");
        t.push_str("[routing.static]\n\"10.99.0.0/24\" = { gateway = \"10.99.7.2\" }\n");
        t
    }

    fn composite() -> Config {
        let c = Config::parse(&composite_toml()).unwrap();
        c.check().unwrap();
        c
    }

    fn old_toml() -> String {
        let mut t = String::new();
        t.push_str("[interfaces.lo9]\nips = [\"10.9.0.1/32\"]\nup = true\n");
        t.push_str("[interfaces.wg0]\ncreate = true\nup = true\n");
        t.push_str("[wireguard.wg0]\nprivate_key = \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\"\nlisten_port = 51820\n");
        t.push_str("[routing.static]\n\"10.88.0.0/16\" = { gateway = \"10.88.7.2\" }\n");
        t
    }

    fn old_cfg() -> Config {
        let c = Config::parse(&old_toml()).unwrap();
        c.check().unwrap();
        c
    }

    fn store_paths(r: &Path) -> reg::StorePaths {
        let art = r.join("artifacts");
        reg::StorePaths {
            artifacts: art.clone(),
            boot_artifact: art.join("pf-boot.conf"),
            dhcpd_boot_artifact: art.join("dhcpd.conf"),
            unbound_boot_artifact: art.join("unbound.conf"),
            bgpd_boot_artifact: art.join("bgpd.conf"),
            iked_boot_artifact: art.join("iked.conf"),
            sysctl_boot_artifact: art.join("sysctl.boot"),
            dhcpleased_artifact: art.join("dhcpleased.conf"),
            resolv_artifact: art.join("resolv.conf"),
            resolv_seed: r.join("resolv-seed"),
            tmp: r.join("tmp"),
        }
    }

    fn seed_ifaces(r: &Path) {
        let ifd = r.join("ifaces");
        std::fs::create_dir_all(&ifd).unwrap();
        write(&ifd.join("em0.txt"),
            "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n");
        write(&ifd.join("wg0.txt"),
            "wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420\n");
        write(&ifd.join("wg0.HIDDEN"), "");
    }

    pub fn run() {
        let r = root();
        std::fs::create_dir_all(r.join("artifacts")).unwrap();
        std::fs::create_dir_all(r.join("tmp")).unwrap();
        std::fs::create_dir_all(r.join("routes")).unwrap();
        let sp = store_paths(&r);
        let cfg = composite();
        let old = old_cfg();

        //  ---- r.universe : the union+sort over (cfg, old)
        let (i, w, p) = reg::universe(&cfg, &old);
        println!("r.universe=({:?}, {:?}, {:?})", i, w, p);

        //  ---- r.apply : the dependency-ordered composite
        seed_ifaces(&r);
        report("r.apply", reg::apply(&cfg, &Config::empty(),
                                     "txn0123", &sp));

        //  ---- r.applyerr : pf fails mid-sequence — everything
        //  before it recorded, nothing after
        seed_ifaces(&r);
        flag(&r, "pf-load-fail");
        report("r.applyerr", reg::apply(&cfg, &Config::empty(),
                                        "txn0123", &sp));
        unflag(&r, "pf-load-fail");

        //  ---- r.validate / r.validateerr
        seed_ifaces(&r);
        report("r.validate", reg::validate(&cfg, &sp.tmp));
        flag(&r, "pf-validate-fail");
        report("r.validateerr", reg::validate(&cfg, &sp.tmp));
        unflag(&r, "pf-validate-fail");

        //  ---- r.verifyempty : an empty config verifies clean
        write(&r.join("pf-info.txt"), "Status: Enabled\n");
        write(&r.join("pf-rules.txt"),
            "pass quick from <omnid_m_empty00> to <omnid_m_empty00>\n");
        report("r.verifyempty", reg::verify(&Config::empty(),
                                            "empty00", &sp));

        //  ---- r.verifyerr : the composite with em0 missing its
        //  address — the iface verify fails first
        seed_ifaces(&r);
        report("r.verifyerr", reg::verify(&cfg, "txn0123", &sp));

        //  ---- r.hashpre / r.hash : over the (cfg, old) universe
        seed_ifaces(&r);
        println!("r.hashpre={:?}",
            reg::hash_universe_preimage(&i, &w, &p, &sp));
        println!("r.hash={:?}",
            reg::combined_hash_universe(&i, &w, &p, &sp));

        //  ---- r.drift : the combined JSON report
        seed_ifaces(&r);
        println!("r.drift={}",
            serde_json::to_string(&reg::drift_report(&cfg, &old, &sp)).unwrap());

        //  ---- r.prune : the audit-M10 archive sweep
        let art = &sp.artifacts;
        write(&art.join("pf-t00dead.conf"), "x\n");
        write(&art.join("dhcpd-tff.conf"), "x\n");
        write(&art.join("unbound-t1234567890abcdef.conf"), "x\n");
        write(&art.join("pf-tX.conf"), "x\n");
        write(&art.join("pf-t0.conf"), "x\n");
        write(&art.join("pf-boot.conf"), "x\n");
        write(&art.join("unbound-t2G.conf"), "x\n");
        reg::prune_txn_archives(art);
        let mut left: Vec<String> = std::fs::read_dir(art)
            .unwrap().flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        left.sort();
        println!("r.prune={:?}", left);
    }
}

mod toml_mode;   // W4.7a — the TOML render differential (toml_mode.rs)

mod event_mode {
    //  W4.6.1 — the event + diff differential (oracle side): the
    //  VERBATIM src/event.rs and src/diff.rs over per-side
    //  fixture logs (OMNID_EVENT_LOG).  The ts values are masked
    //  IN-MODE (identical masking both sides); the syslog mirror
    //  case greps /var/log/messages (the sys-suite precedent).
    use crate::diff;
    use crate::event_adapter as event;
    use crate::event_adapter::Sev;
    use serde_json::json;
    use std::path::{Path, PathBuf};

    fn root() -> PathBuf {
        std::env::args().nth(2).expect("fixture root").into()
    }

    fn write(p: &Path, t: &str) {
        std::fs::write(p, t).unwrap();
    }

    fn mask(line: &str) -> String {
        match line.find("\"ts\":\"") {
            None => line.to_string(),
            Some(i) => {
                let rest = &line[i + 6..];
                match rest.find('"') {
                    Some(j) => format!("{}TS{}", &line[..i + 6], &rest[j..]),
                    None => line.to_string(),
                }
            }
        }
    }

    fn dump(tag: &str, path: &Path) {
        for line in std::fs::read_to_string(path).unwrap_or_default().lines() {
            if line.trim().is_empty() {
                continue;
            }
            println!("{}.log={}", tag, mask(line));
        }
    }

    pub fn run() {
        let r = root();
        let logdir = r.join("log");
        std::fs::create_dir_all(&logdir).unwrap();
        let evlog = logdir.join("events.jsonl");

        //  ---- rfc.* : the published known answers
        println!("rfc.k0={}", event::rfc3339(0));
        println!("rfc.k1={}", event::rfc3339(1794281090));
        println!("rfc.k2={}", event::rfc3339(1709208000));
        println!("rfc.k3={}", event::rfc3339(1735689600));

        //  ---- sev.* : the matrix
        println!("sev.debug={}/{}", Sev::Debug.as_str(), Sev::Debug.syslog_level());
        println!("sev.info={}/{}", Sev::Info.as_str(), Sev::Info.syslog_level());
        println!("sev.note={}/{}", Sev::Note.as_str(), Sev::Note.syslog_level());
        println!("sev.warn={}/{}", Sev::Warn.as_str(), Sev::Warn.syslog_level());
        println!("sev.err={}/{}", Sev::Err.as_str(), Sev::Err.syslog_level());
        println!("sev.crit={}/{}", Sev::Crit.as_str(), Sev::Crit.syslog_level());
        println!("sev.bogus={}",
            match Sev::from_name("bogus") {
                Some(_) => "some",
                None => "none",
            });

        //  ---- e.* : emit variants (compact_data coverage)
        event::emit(Sev::Note, "W46TEST1", "str val case", json!({"key": "val"}));
        event::emit(Sev::Info, "W46TEST2", "num case", json!({"seq": 7}));
        event::emit(Sev::Warn, "W46TEST3", "null and empty", json!({"a": null, "b": "", "c": "x"}));
        event::emit(Sev::Err, "W46TEST4", "spaces quoted", json!({"k": "a b", "d": 12}));
        event::emit(Sev::Crit, "W46TEST5", "empty object", json!({}));
        event::emit(Sev::Debug, "W46TEST6", "not an object", json!([1, 2]));
        dump("e", &evlog);

        //  ---- e.syslog : the mirror line reaches the system log
        event::emit(Sev::Note, "W46TEST7", "mirror ok", json!({"seq": 9}));
        std::thread::sleep(std::time::Duration::from_secs(1));
        let found = std::fs::read_to_string("/var/log/messages")
            .map(|m| m.contains("EV=W46TEST7 mirror ok seq=9"))
            .unwrap_or(false);
        println!("e.syslog={}", if found { "yes" } else { "no" });

        //  ---- rot.* : the 1 MiB rotation, keep 5
        for f in ["events.jsonl", "events.jsonl.1", "events.jsonl.2",
                  "events.jsonl.3", "events.jsonl.4", "events.jsonl.5"] {
            let _ = std::fs::remove_file(logdir.join(f));
        }
        let pad = "x".repeat(1000);
        let mut big = String::new();
        for i in 0..1100 {
            big.push_str(&format!("{{\"seq\":{},\"pad\":\"{}\"}}\n", i, pad));
        }
        write(&evlog, &big);
        write(&logdir.join("events.jsonl.1"), "{\"old\":1}\n");
        write(&logdir.join("events.jsonl.2"), "{\"old\":2}\n");
        event::emit(Sev::Info, "W46ROT", "rotation", json!({"n": 1}));
        let mut names: Vec<String> = std::fs::read_dir(&logdir)
            .unwrap().flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        for n in &names {
            let p = logdir.join(n);
            let sz = std::fs::metadata(&p).unwrap().len();
            println!("rot.file={} size={}", n, sz);
        }
        for gen in ["events.jsonl.1", "events.jsonl.2", "events.jsonl.3"] {
            let first = std::fs::read_to_string(logdir.join(gen))
                .unwrap_or_default().lines().next()
                .unwrap_or("").to_string();
            println!("rot.{}.first={}", gen, first);
        }
        dump("rot.live", &evlog);

        //  ---- t.* : tail over a seeded log
        let tp = logdir.join("tail.jsonl");
        std::env::set_var("OMNID_EVENT_LOG", &tp);
        write(&tp, concat!(
            "{\"data\":{\"seq\":1},\"ev\":\"A\",\"msg\":\"first\",\"sev\":\"note\",\"ts\":\"2026-01-01T00:00:00Z\"}\n",
            "{\"data\":{},\"ev\":\"B\",\"msg\":\"second\",\"sev\":\"info\",\"ts\":\"2026-01-01T00:00:01Z\"}\n",
            "{\"ts\": \"t\", \"sev\": \"note\"\n",
            "\n",
            "{\"data\":{\"k\":\"v v\",\"n\":null},\"ev\":\"C\",\"msg\":\"third\",\"sev\":\"warn\",\"ts\":\"2026-01-01T00:00:02Z\"}\n",
            "{\"data\":{\"x\":\"\"},\"ev\":\"D\",\"msg\":\"fourth\",\"sev\":\"crit\",\"ts\":\"2026-01-01T00:00:03Z\"}\n",
        ));
        println!("t.all={:?}", event::tail(10, None, false).unwrap());
        println!("t.warn={:?}", event::tail(10, Some(Sev::Warn), false).unwrap());
        println!("t.raw={:?}", event::tail(10, None, true).unwrap());
        println!("t.two={:?}", event::tail(2, None, false).unwrap());
        println!("t.zero={:?}", event::tail(0, None, false).unwrap());
        std::env::set_var("OMNID_EVENT_LOG", logdir.join("missing.jsonl"));
        println!("t.absent={:?}", event::tail(10, None, false).unwrap());
        std::env::set_var("OMNID_EVENT_LOG", &evlog);

        //  ---- dif.* : the LCS diff
        println!("dif.remadd={:?}", diff::unified("a\nb\nc\n", "a\nc\nd\n"));
        println!("dif.same={:?}", diff::unified("x\n", "x\n"));
        println!("dif.aempty={:?}", diff::unified("", "a\nb\n"));
        println!("dif.bempty={:?}", diff::unified("a\nb\n", ""));
        println!("dif.tie={:?}", diff::unified("a\nx\nb\n", "a\ny\nb\n"));
        println!("dif.crlf={:?}", diff::unified("a\r\nb\r\n", "a\r\nc\r\n"));
        println!("dif.multi={:?}", diff::unified("l1\nl2\nl3\nl4\nl5\n", "l1\nl9\nl3\nl4\nl5\n"));
    }
}
