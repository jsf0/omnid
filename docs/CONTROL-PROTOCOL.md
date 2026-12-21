# omnid control protocol — W5.1 request core + W5.2 transport

This document specifies the Ada-native control protocol implemented by
`spark-core/src/omnid-control.ad[sb]` and
`ada/src/omnid-controlsrv.ad[sb]`. It is the fixed-text replacement for
the retired gNMI gateway, not a second privileged dispatch path. The W5.2
listener validates these frames and translates accepted operations through
the existing Ada CLI's daemon call and renderer.

## 1. Request framing

A request is:

```text
OMNID/1 LF
FIELD FIELD [FIELD ...] END LF
```

There is no LF after `OMNID/1` other than the one shown, and no other
separator between fields. Each `FIELD` is a netstring:

```text
<decimal byte length>:<exactly that many raw bytes>,
```

The length is canonical decimal: `0`, or a nonzero digit followed by
digits. Signs, leading zeroes, overflow, truncation, a missing comma, and
trailing bytes are protocol errors. Raw field bytes may include LF, CR,
colon, comma, NUL, and arbitrary binary data; no escaping or quoting is
applied.

The first field is the presented token and the second is the operation.
The operation determines the exact number of remaining fields. Fewer or
more arguments are rejected. The complete frame is capped at
**4,198,400 bytes** (`4 MiB + 4096`). At most four operation arguments
exist in version 1.

Example, annotated without implying that the annotation bytes are present:

```text
OMNID/1\n
16:aaaaaaaaaaaaaaaa,
6:status,
END\n
```

The actual frame is the single byte sequence
`OMNID/1\n16:aaaaaaaaaaaaaaaa,6:status,END\n`.

## 2. Authentication and rejection order

- A presented token is 16 through 256 bytes inclusive.
- Authentication uses `Omnid.Auth.Authenticate`, whose full-buffer,
  fixed-iteration compare has no content- or length-dependent branch.
- A malformed frame is `Rejected`.
- A well-framed request with a missing, short, overlong, or unequal token
  is `Denied`.
- After syntactic framing, authentication precedes operation-specific
  scalar validation. An unauthenticated caller therefore cannot probe
  integer, flag, or severity validation. Syntactic framing errors are not
  authentication oracles and may be rejected immediately.
- `Accepted` is returned only for a known operation with the exact
  argument count and valid wire-level arguments. Evaluation is pure:
  denial cannot dispatch or mutate anything.

The token is never an argv value and must never be logged. It appears in
the request frame by design. The listener loads the stored token once at
startup from a root-owned regular 0600 file, using both `lstat` and
`fstat`; symlinks, non-root ownership, group/other permission bits,
non-regular files, missing files, invalid UTF-8, and wrong-length tokens
all refuse service before binding.

`Accepted` does not bypass daemon semantics. TOML parsing, secret-name
validation, model checks, commit-confirm behavior, and every privileged
parent validation still run downstream. The forwarder separately checks
text/UTF-8 requirements before constructing daemon JSON.

## 3. Version 1 operation table

An empty optional scalar is encoded as `0:,`. Binary flags are exactly
`0` or `1`. Unsigned integers use the same strict L1 grammar as the
proved model: canonical decimal only, with the full `u64` range accepted
and overflow rejected.

| Operation | Arguments after the operation field | Meaning |
|---|---|---|
| `status` | none | Committed/pending/live status |
| `check` | none | Validate the current candidate |
| `diff` | none | Candidate versus committed diff |
| `confirm` | none | Confirm a pending commit |
| `history` | none | List configuration history |
| `debug_hash` | none | State-hash preimage; maps CLI `debug-hash` |
| `secret_ls` | none | List secret names only |
| `load` | `content` | Raw TOML candidate content; empty content is grammatically valid and is left for TOML semantics to reject or accept |
| `rollback` | `n-or-empty` | Empty selects the pending path; otherwise a canonical `u64` rollback count |
| `commit` | `confirm-secs-or-empty`, `comment` | Empty timer omits `confirm_secs` and selects the daemon default; empty comment omits the comment field |
| `secret_rm` | `name` | Remove a secret; the proved name/path validators still run downstream |
| `secret_set` | `name`, `content` | Store a secret; content is capped at **4096 bytes**, empty content is preserved, and text validity is checked before JSON construction |
| `audit` | `fix`, `quiet` | Binary flags; `quiet` retains the CLI's rendering/cron distinction |
| `log` | `n`, `json`, `min-severity`, `follow` | Canonical `u64` count, binary JSON and follow flags, and empty/`warn`/`err`/`crit` severity |

Version 1 deliberately uses the daemon's operation spellings where they
differ from CLI syntax: `debug_hash`, `secret_ls`, `secret_rm`, and
`secret_set` are wire operations, not shell argv strings.

The empty-commit-comment encoding means that an explicitly supplied empty
comment cannot be distinguished from an omitted comment in version 1. This
is a recorded representational limit; nonempty comments round-trip exactly.

The local administrative forms `omnid history prune` and `omnid history
restore` are deliberately absent from this table. They require root and are
not forwarded as daemon or control-listener mutation operations. Wire
`history` with no arguments retains its read-only listing behavior.

## 4. Response framing (W5.2)

A response uses the same prefix, netstrings, and terminator:

```text
OMNID/1 LF
<outcome> <operation> <exit-code> <stdout> <stderr> END LF
```

The angle-bracket names describe the five fields, not literal bytes.
`exit-code` is a canonical nonnegative decimal integer. `stdout` and
`stderr` are raw length-prefixed bytes and exactly match the existing Ada
CLI for forwarded operations. No token or request field is echoed.

Outcomes are:

- `ok`: accepted operation with exit code 0.
- `error`: accepted operation with a nonzero operator/transport exit code.
- `deny`: authentication failed; exit code 1 and no daemon connection.
- `reject`: malformed, oversized, unsupported, or otherwise invalid
  request; normally exit code 2 and no daemon connection.

A daemon-unreachable result preserves the CLI's exit code 3. Operator
failures preserve codes 1 and 4, including the auto-revert failure text.
For every operation other than `log` with `follow=1`, there is exactly one
request and one response per connection. The client must half-close its
write side after sending the request; the server reads up to the frame cap,
evaluates, writes the response, and closes. A client that does not finish
the request reaches the 30-second socket read timeout and is rejected rather
than holding a worker forever.

A successful `status` reply includes `history_status` and `history_len` as a
matched observation. `present` means a readable index exists, including a
readable empty index, and carries an integer length. `absent` means the index
does not exist and requires length zero. `unreadable` means the index exists
but cannot be read or fails validation, and requires a null length; it never
becomes a fabricated zero-entry history. The listener rejects missing,
unknown, or inconsistent combinations. The local CLI renders an absent index
as `absent (0 entries)`, renders unreadable history explicitly, and exits 1
for the unreadable observation. The `history` operation itself remains an
error when its index is unreadable.

### 4.1 Streaming `log follow=1` (W5.4)

An accepted follow request uses the same half-closed request and the same
five-field response grammar, but the server keeps the connection open and
emits one response frame per poll. Polling is one second apart plus the
bounded daemon-call time. Every poll frame has outcome `ok`, operation
`log`, and exit code `0`; a transient daemon failure is instead the same
retrying stderr note produced by local `omnid log -f`, not a terminal stream
error.

`stdout` contains only lines not previously emitted on that connection, using
the same `Omnid.Cli.Poll_Log_Follow` state and renderer as the local CLI. A
poll with no new lines carries empty `stdout` and `stderr`; this empty frame
is a heartbeat and lets clients distinguish a live idle stream from a dead
connection. Clients must parse successive frames by their netstring lengths,
not by searching for `END\n` inside raw payloads, and must not wait for EOF
before rendering a frame.

Authentication occurs once while accepting the initial request. A write
failure, including client disconnect/SIGPIPE, terminates only that stream and
frees its worker; it does not terminate the listener. The reference client
streams indefinitely by default. Its test-only `CONTROL_MAX_FRAMES=N`
environment bound exits cleanly after N frames so disconnect behavior is
deterministically testable.

The listener validates operation-specific reply shapes and field values before encoding a response. Transaction IDs, hashes, comments, secret names, nested rows, adapter issue objects, and terminal/report text must satisfy their public grammars. An internally invalid daemon reply is not emitted as trusted output; the listener returns the bounded `omnid-control: invalid public reply` protocol error instead. Unreadable or malformed event logs are errors, not successful empty log replies.

## 5. Listener security and CLI reuse

Production defaults are:

```text
listener:    /var/omnid-control/sock
stored token:/var/omnid-control/token
daemon:      /var/omnid/sock
```

`/var/omnid-control` is a root-owned `0700` sibling of the child-writable
`/var/omnid` tree. Keeping both authentication paths outside that tree
prevents the `_omnid` child from unlinking/replacing the listener and
harvesting an operator token, or renaming a parent directory to achieve the
same result. `install.sh` creates and normalizes this directory and preserves
the control token across upgrades. Through v1.4.0 it also restored the
legacy gNMI token after the recursive `/var/omnid` chown; W6.1 instead
removes that retired gateway credential and its production artifacts.

`OMNID_CONTROL_SOCKET`, `OMNID_CONTROL_TOKEN`, and `OMNID_SOCKET` are
isolated-fixture overrides; production defaults are unchanged once installed.
Startup diagnostics project environment-selected paths and load errors through
`Omnid.Cli.Display_Text`, so terminal control bytes cannot become listener
control sequences.

The listener:

- sets `umask(077)` before binding;
- refuses an existing socket path instead of unlinking it, with an
  impersonation/stale-socket diagnostic;
- makes socket `chmod(0600)` failure fatal;
- checks `getpeereid == 0` on every accepted connection;
- applies 30-second send/receive timeouts and a hard request-size cap;
- after token load and bind, unveils only the daemon socket `rw`, token
  file `r`, and `/dev/log` `rw`, locks the veil, and pledges
  `stdio unix rpath` (no `inet`, `proc`, `exec`, or write promises);
- uses eight persistent workers and a bounded 64-fd pending queue rather than
  allocating a task per connection; long-lived follows consume workers but do
  not serialize the listener, and excess queued connections are refused;
- forwards finite operations only through `Omnid.Cli.Daemon_Call`, then uses
  `Omnid.Cli.Render_Response` for operator output and exit status;
- handles follow through the same daemon call plus
  `Omnid.Cli.Poll_Log_Follow`, so filtering, retry text, and seen-line
  deduplication have one implementation in both client surfaces.

## 6. Assurance and current scope

`Omnid.Control` is SPARK code with bounded indices and arithmetic,
explicit no-gap/frame preconditions, parser-span postconditions, loop
invariants, byte-identity field accessors, and the contract that
`Accepted` implies a known operation. The parser assurance target is
**Silver: absence of runtime errors on bounded inputs**, not a claim that
the entire protocol has a language-level Gold proof.

`spark-core/tests/run_control.sh` covers every operation shape, field
access, malformed and truncated frames, non-canonical and overflowing
lengths, wrong/missing/short/overlong tokens, unknown verbs,
authentication-before-scalar-validation, `u64` boundaries, 256/257-byte
tokens, 4096/4097-byte secrets, the total frame cap, and deterministic
arbitrary-byte robustness inputs.

This is a new protocol, so there is no older Rust function to copy as a
verbatim oracle. `ada/tests/run_controlsrv.sh` supplies the behavioral
differential instead: **16 operation cases** compare direct Ada CLI versus
control-client stdout, stderr, exit status, and canonical outgoing daemon
JSON. Attack cases cover wrong tokens (including follow), bad token
mode/owner/symlink/missing file, bind conflict, malformed and oversized
frames, invalid UTF-8, oversized secrets, and token disclosure in
output/logs. Rejection cases run without a daemon fixture, so an attempted
forward would fail the test.

W5.4's `ada/tests/run_control_follow.sh` drives both the local Ada CLI and
the streaming reference client against a dynamic daemon fixture. It proves
four-poll stdout/stderr and request parity, JSON/severity propagation,
deduplication, continuation through an empty middle frame, the exact retry
note and recovery after a one-poll daemon EOF, status service during an active
follow, and listener survival/reuse after client disconnect. The suite is
invoked by `run_controlsrv.sh`, so the existing 23-suite battery includes it.

W5.3 adds production build/install and rc enablement. The installer creates
the root-owned `/var/omnid-control` authentication island after normalizing
the legacy store, generates the token only when absent, preserves its bytes
across upgrades, and rejects symlink/non-regular token paths before writing.
After a confirmed stop the rc script removes the root-owned socket. Automatic
stale-socket recovery is restricted to boot (`INRC=1`); a failed or manual
start never unlinks bind-conflict evidence. `ada/tests/run_control_live.sh`
is the post-install read-only verification path. On r1 it passed **24/24
checks both before and after an actual cold boot**; token and committed-config
hashes survived, audit stayed clean, and fresh daemon/watchdog JSONL records
plus TCP/DNS health were verified.

W5.4 adds streaming follow and the 26-check live verification path: three
frames through the installed service, status during an active follow, and
status after client disconnect, in addition to the original 23 other checks.
On r1 all 26 checks pass before and after an actual cold boot; the control
token and committed-config hashes are preserved, and fresh boot JSONL records
are present. Native ssh remains the remote path; TCP/TLS stay deferred under
YAGNI.
