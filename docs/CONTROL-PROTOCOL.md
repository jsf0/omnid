# omnid control protocol — W5.1 request core

This document specifies the Ada-native control request grammar implemented
by `spark-core/src/omnid-control.ad[sb]`. It is the fixed-text replacement
for the retired gNMI gateway, not a second privileged dispatch path. A
later W5 transport increment will accept these frames and translate them
to the existing CLI-over-Unix-socket operations.

## 1. Framing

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
**4,198,400 bytes** (`4 MiB + 4096`), enforced by the caller before the
SPARK entry point. At most four operation arguments exist in version 1.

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
  argument count and valid wire-level arguments. The evaluation function
  is pure: denial cannot dispatch or mutate anything.

The token is never an argv value and must never be logged. It appears in
the request frame by design. The token file remains a root-owned regular
0600 file, loaded once by the future listener; transport/file-stat checks
are W5.2 work and are not claimed by this core-only increment.

`Accepted` does not bypass daemon semantics. TOML parsing, text/UTF-8
requirements, secret-name validation, model checks, commit-confirm
behavior, and every privileged parent validation still run downstream.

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
| `commit` | `confirm-secs-or-empty`, `comment` | Empty timer selects the daemon default; comment is raw field content |
| `secret_rm` | `name` | Remove a secret; the proved name/path validators still run downstream |
| `secret_set` | `name`, `content` | Store a secret; content is capped at **4096 bytes**, empty content is preserved, and text validity is checked downstream |
| `audit` | `fix`, `quiet` | Binary flags; `quiet` retains the CLI's rendering/cron distinction |
| `log` | `n`, `json`, `min-severity`, `follow` | Canonical `u64` count, binary JSON and follow flags, and empty/`warn`/`err`/`crit` severity |

Version 1 deliberately uses the daemon's operation spellings where they
differ from CLI syntax: `debug_hash`, `secret_ls`, `secret_rm`, and
`secret_set` are wire operations, not shell argv strings.

## 4. Assurance and current scope

`Omnid.Control` is SPARK code with bounded indices and arithmetic,
explicit no-gap/frame preconditions, parser-span postconditions, loop
invariants, and the contract that `Accepted` implies a known operation.
The assurance target for this parser is **Silver: absence of runtime
errors on all bounded inputs**, not a claim that the entire protocol has a
formal language-level Gold proof.

`spark-core/tests/run_control.sh` is a specification-golden conformance
suite. It covers every operation shape, malformed and truncated frames,
non-canonical and overflowing lengths, wrong/missing/short/overlong
tokens, unknown verbs, authentication-before-scalar-validation, `u64`
boundaries, 256/257-byte tokens, 4096/4097-byte secrets, the total frame
cap, and deterministic arbitrary-byte robustness inputs. This is a new
protocol, so there is no older Rust function to copy as a verbatim oracle;
the required behavioral differential against the current CLI-over-UDS
path belongs to the W5.2 listener/forwarder increment.

Not included in W5.1: a listener, token-file `stat` checks, response
framing, CLI rendering, forwarding, TCP, TLS, installer changes, or live
deployment. Native ssh remains the remote path; TCP/TLS stay deferred
under YAGNI.
