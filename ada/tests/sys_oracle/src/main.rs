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
    } else {
        println!("unknown mode");
    }
}
