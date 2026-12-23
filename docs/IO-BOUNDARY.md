# SPARK I/O boundary

The production rule is that OS-facing Ada code exchanges **owned, admitted values** with the SPARK core. The core decides identity, grammar, comparison, and public-output policy; the plain-Ada adapters perform descriptor-bound file operations, process execution, native syntax checks, and read-back. A proved decision is not proof that the OS applied it.

## Filesystem authority

`Omnid.Sys` binds managed operations to opened directories rather than validating a pathname and then using an unrelated raw-path syscall:

- regular managed reads traverse parents with `openat(O_NOFOLLOW)` and verify the opened file;
- exact trusted-anchor directories are opened directly, while descendants use descriptor-anchored traversal; traversal never requires an always-denied open of `/` under unveil;
- effective UID 0 is trusted for root-run operator CLI operations on `_omnid` files; every non-root operation requires the opened object's owner to match its effective UID;
- atomic writes create a bounded temporary sibling, fsync it, and commit with `renameat` on the opened parent;
- durable deletion uses `unlinkat`; managed directory creation uses `mkdirat`;
- event-log rename/append and daemon socket cleanup use the same managed-directory rules;
- directory enumeration uses the pinned OpenBSD `getdents` layout and then opens candidate files to verify regular type, effective-UID ownership, link count, size, and inode;
- secret listings and WAL recovery reject an invalid entry instead of silently treating it as an empty store. Temporary cleanup deletes only admitted temporary names; deleting a symlink removes the link, never its target.

`Omnid.Boundary.Directory_Entries` proves the name/action policy. The syscalls, descriptor lifetime, fsync/rename behavior, and OpenBSD ABI are adapter obligations and are exercised on the OpenBSD target. A same-UID process that can already modify a private managed tree is not a separate privilege boundary; the protection here is against pathname confusion, non-managed UIDs, and accidental trust of filesystem shape.

Watcher descriptors use the same no-follow traversal and retain the verified regular file for kqueue monitoring. Bootstrap ownership changes use `Chown_Exec` with exact SPARK-admitted `chown` plans for the managed tree, IKED artifact, and legacy GNMI token; `Daemon` no longer passes a caller-selected owner/path directly to `Sys.Run`.

`Omnid.Artifact_Read` has exactly three observations: `Present`, `Absent`, and `Unreadable`. Only genuine absence has empty content. Apply refuses unreadable artifacts before writes, verification reports an error, drift emits an unreadable observation, and audit/repair refuses to infer desired state from unknown bytes. The old empty-on-error behavior has been removed. A fail-closed compatibility shim remains solely for older differential fixtures: it raises on unreadable input and is forbidden in production source by the dependency/source gate.

## History and rollback

`Omnid.Boundary.Restore` binds the history sequence, canonical `<seq>.conf` filename, recorded lowercase SHA-256, and exact owned configuration bytes. The digest is computed from the payload being admitted, not supplied independently by the caller. `Txn.Rollback` cannot call deployment until this admission succeeds. `Store.Append_History` checks the same identity when recording a blob. Rejected or unreadable blobs expose no payload to the deploy path.

`Store.History` distinguishes a missing index, a readable present index (including `[]`), and an unreadable or invalid index. `Txn.Status` projects these as `history_status = absent | present | unreadable`; only the unreadable state has a null `history_len`, while absence has length zero. `Public_Wire` enforces that correlation before a control response can be emitted. Unknown history is therefore never treated as a fresh store.

Manual retention is a separate local root operation, not a new wire verb. `History_Admin` submits only fixed `History_Prune`/`History_Restore` plans to `/usr/local/libexec/omnid/history-retention`; store paths are pinned by `Boundary.Processes`, and the helper runs for at most 120 seconds with bounded output. Its exclusive store lock excludes writers. Opened no-follow directory descriptors bind reads, writes, metadata, and `renameat` swaps. A root-only journal in `/var/omnid-priv` records original/replacement identities so interrupted prepared, displaced, and installed states can be recovered without deleting either generation.

## Observation types

- `Boundary.Ifconfig` and `Boundary.Ifconfig.Replies` retain the exact private `IfShow`/`IfAlias` plan and named interface evidence contracts.
- `Boundary.Routes` validates the requested destination **and mask**, typed gateway/interface/address fields, and exact absence diagnostics. A default or covering route is not the requested route. Failed expected-address discovery is unknown, never an empty address that compares equal to missing live data.
- `Boundary.Wireguard` validates keys, native endpoints, allowed-IPs, bounded decimals, and descriptions. The adapter rejects duplicate peers, duplicate scalar details, malformed details, unknown configuration-bearing details, and malformed present port/public-key values. Absent port/public-key values are valid initial or unconfigured lifecycle states, not malformed observations. Native `HOST PORT`, repeated `" (sec)"`, and `tx`/`rx`/handshake telemetry retain their wire behavior.
- `Boundary.Logs` plus `Public_Event` require complete JSON records with exactly `data`, `ev`, `msg`, `sev`, and `ts`; a known severity, valid timestamp shape, safe public message, and recursively public data. Unknown severity never becomes `Debug`. Only an absent log is a successful empty tail; unreadable, torn, malformed, or non-public records are errors.
- `Boundary.Observations.Pgrep` supplies the service stop/query evidence rule: exit 1 is absence only with empty stdout/stderr and a completed transport. Nonempty output, malformed PID text, unexpected status, or RPC failure is unknown.

## Prepared native artifacts

`Registry.Validate_Prepared` binds a configuration identity and transaction ID to:

- the actual PF text and both exact transaction marker lines;
- the exact DHCPD text checked by `dhcpd -n` when DHCPD is configured; an absent DHCPD configuration never invokes its validator;
- the Unbound text and companion-file configuration;
- the existing private BGP snapshot and opaque native bytes;
- the exact IKED text checked by `iked -n`.

`Txn.Deploy_Snapshot` and drift repair use `Apply_Prepared` and `Verify_Prepared`; a different configuration or transaction is rejected before adapter invocation. Unbound has two intentional validation stages: preflight may omit interfaces that the same transaction will create, then the **installed full artifact** is checked by `unbound-checkconf` after interfaces and published companion files exist but before service convergence. Native syntax checkers remain trusted external validators, not SPARK-proven parsers.

## Audit state-identity refresh

A recorded state hash can become stale without semantic drift—for example after an observation or hash implementation changes. When `audit --fix` obtains a valid fresh live hash and every artifact and per-adapter drift flag is false, it updates only the recorded `State_File_T.State_Hash`; it does not invoke PF or any other adapter effect. Any actual semantic drift still uses `Repair_Locked`. An unknown live observation still fails closed, and a missing recorded state still requires full repair rather than a hash-only refresh.

## Public and privileged protocols

Authenticated control requests use owned bounded values. Public replies additionally check:

- exact operation-specific fields and nested row shapes;
- `t` plus 12 lowercase hexadecimal transaction IDs;
- 64-digit lowercase SHA-256 values;
- bounded UTF-8 comments with mandatory sink escaping, and validated secret names;
- bounded adapter issue strings and recursively public issue objects, with safe terminal/report projections.

CLI and control-listener diagnostics use one terminal-safe text projection. JSON encoding alone is not treated as terminal sanitization.

`Boundary.Rpc_Schema` closes every privileged request payload per operation and closes `Bootstrap`, `Output`, and `Error` response payloads. Required values and numeric ranges are still checked by the existing RPC decoder and `Privsep.Validate`. Unknown fields are not silently ignored.

Stored history, pending, and state readers validate transaction IDs, hashes, comments, history filenames, and universe interface/prefix values. Unknown fields in these on-disk formats retain their documented forward-compatibility behavior; duplicate required fields and malformed required values are rejected.

## What the proof does not cover

GNATprove covers the pure boundary closure: index arithmetic, bounded copies, private plan/result construction, identity comparisons, and the stated contracts. It does not prove the plain-Ada JSON/TOML implementations, external daemons, native syntax checkers, syscalls, kernel convergence, or the absence of every semantic configuration error. Runtime assertion evaluation is not enabled for the large quantified proof contracts; tests use release-style fixtures instead.

## Reproduce

- In `spark-core/`:

  ```sh
  alr -n gnatprove --level=3 -j16 --timeout=120 --checks-as-errors
  ```

  Inspect `obj/development/gnatprove/gnatprove.out` and require **zero unproved checks**, not merely exit 0.

- From the repository root:

  ```sh
  sh tests/run_io_boundary.sh
  ```

  The host run compiles all three mains, checks the compiled dependency closure, exercises pure and adapter fixtures, and includes compile-refusal tests. On OpenBSD it additionally links the target syscalls and runs managed-file, rollback-store, log, artifact, RPC, and native read-only observation fixtures in private temporary roots.

- On the OpenBSD target, inside the prepared chroot/jail with private fixture sockets and roots (not directly on the host root filesystem):

  ```sh
  sh ada/build_release_r1.sh
  sh tests/run_io_boundary.sh
  sh ada/tests/runall.sh
  ```

  These commands build and test only. They do not install omnid, enable or restart a service, or intentionally mutate live router configuration. Stock golden fixtures use their documented isolated sockets/roots; the WireGuard fixtures require their established secret-store staging discipline. `native_syntax` additionally requires the staged daemon to be running with a clean, converged baseline; it refuses to load any candidate otherwise.

Captured goldens are not regenerated to make semantic changes disappear. Intentional fail-closed differences must have a separate executable assertion and a documented reason.
