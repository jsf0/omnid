# omnid ada/ — the W4 shell port (all-Ada end state, module 1)

`src/sys.rs` (853 LOC, v1.0.4 bd1694b) ported function-for-function to
plain Ada: **W4.1, the syscall layer** — the first W4 module in the
plan-of-record's riskiest-first order ("`pragma Import` bindings +
assumed contracts; the oracle-pattern from the study").

## Units

| Unit | Role |
|---|---|
| `src/omnid-csys.ads` | the thin C binding layer: `pragma Import` declarations + **probe-verified constants** (extracted from r1's own headers with a cc-compiled probe, cross-checked against the 8.0 source tree; `struct stat` laid out with explicit rep clauses + compile-time size checks — OpenBSD puts `st_mode` FIRST, st_uid at 20, st_size at 80, sizeof 128).  Unproven by design (Tier-2). |
| `src/omnid-sys.ad[sb]` | the sys.rs transcription: Now/Now_Ms, Run (the `Command::output` fork/pipe/execv/waitpid dance with a CLOEXEC sync pipe for the exec-failure path), **Sha256_Hex over the PROVED Omnid.Sha256 core** (the first in-language W1→W4 integration — the daemon's live hash path stops depending on the sha2 crate), Read_Line_Capped over a buffered `Conn_State` (the BufRead analog: internal buffer, Take(cap) semantics, a two-lines-at-once read returns the lines in order), socket timeouts, Peer_Is_Root, Read_File_Capped (take(cap+1)), Read_Regfile (the v1.0.2 planted-FIFO refusal, live-proven), Read_File_Or_Default, Sweep_Tmpnew, Atomic_Write (unique per-process tmp names via an atomic counter, O_EXCL create with the final mode up front — no create→chmod window, fsync-before-rename + dir fsync, stale-tmp unlink-and-retry), Syslog, Sysctl_Get/Set (stderr is the authority: unknown knobs exit 0 with the error text on stderr — verified-on-8.0 semantics), Resolv_Read/Write, the iked parent-owned artifact write/read (check_secrecy ownership rules), Harden_Child/Harden_Parent (the daemon's exact unveil sets and promise strings, transcribed with their audit comments). |

## Build (on r1 — no gprbuild on the target)

```sh
sh build_r1.sh     # gnatmake closure incl. ../spark-core/src, bind + link
```

## Differential (the runtime check for an unprovable layer)

```sh
sh tests/run_sys.sh   # as root on r1
```

Builds the **verbatim Rust oracle** — `tests/sys_oracle/src/main.rs`
mounts the daemon's real `src/sys.rs` via `#[path = "../../../../src/sys.rs"]`
(no copy can drift; `crate::sys` references inside it resolve because the
module sits at the crate root) with cargo `--offline` against the cached
libc/sha2 crates — and runs both binaries in three modes, diffing stdout:

* `main` — ~35 cases: sha256 KATs (`abc`, empty, the 1 MiB million-a
  cross-check of the **proved SPARK core against the sha2 crate**),
  Run/sysctl exec capture (code + stdout, empty stderr, missing-binary
  error, printf with invalid UTF-8 → lossy capture byte-identical),
  capped reads (exact/one-over/missing/not-UTF-8/small), read_regfile
  (missing/regular/**planted-FIFO refused in < 5 s, live**/directory),
  atomic_write (replace, **mode 0644 verified via stat**, stale-tmp
  collision retried, zero leftovers), sweep, read_line_capped over
  socketpairs (two-lines-at-once buffering, exact-cap-with-LF, cap-no-LF,
  over-cap, EOF-partial), socket timeouts read back via getsockopt,
  peer credentials, sysctl get/set (unknown knob only — **no knob is
  ever set**), resolv.conf hashed, one syslog round-trip through
  /var/log/messages.
* `harden-child` — pledge/unveil LIVE: a non-unveiled path
  (/etc/master.passwd) is EPERM-blocked, /dev/null write succeeds,
  exec of /bin/sh is refused.
* `harden-parent` — the daemon's exact 31-entry unveil set + full
  promise string take effect live; /dev/pf opens rw.

**Result: 4 pass / 0 fail** (three-mode parity + the asserted divergence).

## Recorded divergences and notes (the honest list)

* **Sha256 1 MiB bound** — the wrapper over the proved core inherits
  `Max_Hash_Input`; just-over is refused where Rust hashes.  Asserted
  per side in the harness (the established recorded-liberty pattern).
  If W6 ever needs unbounded hashing, revisit with a public streaming
  API in the SPARK module (chunked re-proof).
* **Now_Ms returns Unsigned_64, not u128** — Ada has no u128 in
  Interfaces; ms-since-epoch fits 64 bits for ~584 Myr.
* **Run drains stdout then stderr sequentially** — a child emitting
  > 64 KiB on stderr while the parent blocks on stdout could stall.
  The daemon's helper outputs are tiny; switch to poll(2) if a W4.6
  adapter ever needs megabyte captures.
* **read_file_capped at Cap = 2⁶⁴−1** is refused (Too_Big) rather than
  Rust's u64-wrap empty-string.  Every real caller passes a small
  constant; not differentially tested by design.
* **Bare-filename atomic_write ("a") fails at the final fsync_dir**
  exactly like the Rust (`File::open("")` → ENOENT) — recorded, kept.
  Double-slash path runs are not normalized lexically (same files;
  the daemon never passes such paths).
* **peer_is_root is tested for parity over socketpair endpoints**, not
  accepted-socket semantics; the W4.2 privsep harness will own the
  latter (getpeereid over a listening control socket).
* Error TEXT is shell territory and intentionally not compared — the
  differential compares kinds/flags/content, exactly like the W1(b)
  decision-boundary contract.

## Safety of the harness on a production router

Fixtures live in `/tmp/w4sys-<pid>` and are removed; the sysctl SET
case uses an unknown knob (the kernel refuses); `/dev/pf` is opened
rw and closed with no ioctl; pledge/unveil only ever run inside the
probe process; `/etc/resolv.conf` is READ only; nothing under
`/etc/omnid`, `/var/omnid`, or any managed artifact is touched, and
the daemon keeps running throughout (verified: `omnid(ok)`,
`live == committed: true` after the suite).
