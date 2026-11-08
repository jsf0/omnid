# omnid — design (v0.3)

A transactional, unified control plane for OpenBSD: one canonical config
file, atomic works-or-reverts commits, health-verified applies, verified
rollback with an escalation ladder, continuous drift enforcement
(kqueue watcher + audit), adapters for pf, interfaces, and static
routes, and OpenSSH-style privilege separation. `mgd`-shaped, built on
OpenBSD primitives.

## The five requirements (from the product discussion, Nov 2026)

1. **No config drift.** One canonical TOML file is the only source of
   truth; per-daemon configs are generated artifacts (banner, atomic
   tmp+rename writes), regenerated at every boot via rc ordering; drift
   is detectable with `omnid audit` and reverted with `--fix`.
2. **Instantly verified changes + auto rollback.** Commit pipeline:
   parse -> validate (`pfctl -n`) -> snapshot (live ruleset hash) -> WAL
   -> apply (`pfctl -f`, in-kernel two-phase swap) -> verify (marker
   table + enabled check) -> record. `commit --confirm N` arms an
   on-box timer whose deadline lives in `pending.json` — it survives SSH
   loss *and* daemon restarts.
3. **Single, simple config file, one language.** `/etc/omnid/omnid.conf`
   (TOML). Backup = copy the file. `rollback N` and `history` are free
   because every commit is archived (`/var/omnid/history/`).
4. **Protection against hand modifications.** Artifacts are disposable:
   `audit` compares `/etc/pf.conf` against a regeneration of the
   committed config (file drift) and the live kernel ruleset hash
   against the hash recorded at commit time (running drift) and
   reverts both with `--fix`. Hand edits to the canonical file are
   adopted only as the *candidate* — nothing reaches the running system
   without an explicit verified commit.
5. **Works-or-reverts, with a verified revert.** Failure at apply or
   verify triggers the revert ladder: **target rung** (previous config,
   expected to hash-match the pre-transaction snapshot), then **rescue
   rung** (default-deny + management pass — the only bottom rung that
   cannot fail to exist). Every revert re-runs the verify pipeline; a
   revert is only "successful" if the live hash matches the snapshot.

## Why each design choice

- **pf adapter first** because pfctl already gives the atomicity
  primitives: `pfctl -n` (acceptance test without loading), `-f`
  (two-phase in-kernel swap — pf never runs a partial ruleset), and
  deterministic `-sr`/`-sT` dumps for state comparison. The adapter
  pattern (`generate/validate/apply/verify/state_hash`) is the contract
  every later adapter (ifaces, rdomains, static routes, bgpd, iked)
  implements.
- **Marker table** (`table <omnid_m_<txn>>`): verification needs proof
  that *this exact* ruleset is live. A unique, transaction-bound no-op
  table checked via `pfctl -sT` gives that without parsing dumps.
- **WAL per transaction**: a leftover WAL at daemon startup means a
  commit died between apply and record; the kernel may hold an
  unrecorded ruleset, so startup reverts to the committed LKG.
- **flock** (`/var/omnid/lock`) serializes all mutations; the CLI is a
  thin client over the daemon's Unix socket, so CLI == API == one code
  path.
- **Management protection by construction**: the adapter *always*
  injects the `[management]` pass rule ahead of operator rules, so a
  commit cannot sever SSH unless `management.protect = false` is set
  explicitly.

## Layout

```
/etc/omnid/omnid.conf           user-facing canonical mirror (published
                                by the daemon; hand edits are quarantined
                                by the watcher and stashed)
/etc/omnid/omnid.conf.candidate working candidate (never auto-applied)
/var/omnid/committed.conf       THE committed blob (daemon-owned,
                                authoritative; the mirror is published
                                from it — see v0.2 note below)
/etc/pf.conf                     SYMLINK -> /var/omnid/artifacts/pf-boot.conf
                                (created by install.sh; boot parity preserved)
/var/omnid/history/             every committed blob + index.json
/var/omnid/artifacts/           pf-boot.conf (live+boot artifact) + per-txn archives
/var/omnid/quarantine/          stashes of hand-edited canonical files
/var/omnid/wal/                 in-flight transaction journals
/var/omnid/pending.json         commit-confirm deadline (survives restarts)
/var/omnid/state.json           txn id + combined state hash + hashed universe
/var/omnid/sock                 root-only Unix socket (0600)
```

**v0.2 design fix — committed blob vs canonical mirror:** in v0.1 the
committed config lived *only* at `/etc/omnid/omnid.conf`, which made
hand-edit detection structurally impossible (the watcher compared the
file to itself). The authoritative committed blob is now
`/var/omnid/committed.conf`; the user-facing file is a published mirror
the watcher reverts (with the hand copy stashed to quarantine, so a
human edit is never lost — adopt it via `omnid load <stash>` +
`commit`).

## Privilege separation (v0.3)

Three processes, arranged around the key OpenBSD semantics that **pledge
and unveil are inherited across `fork()` and can only be tightened**:

```
supervisor (root, unpledged; only fork/waitpid/reap)
└─ server-parent (root; forked from clean supervisor, THEN pledged)
    pledged: stdio rpath wpath exec proc inet route unix
    unveil:  /dev/pf and /dev/null are the ONLY writable paths
└─ child (_omnid user; forked from clean server-parent, THEN hardened)
    pledged: stdio rpath wpath cpath unix flock fattr
             — NO exec, NO inet, NO route
    unveil:  only /etc/omnid and /var/omnid (plus /dev/null, /dev/log)
```

**Why the tree is shaped this way:** the child is forked from the
server-parent *before* the parent pledges/unveils — a child forked from
an already-hardened process inherits its locked-down set and could
never establish the child's wider unveil (the first respawn attempt
died at `setuid`: privilege drop requires the `setid` promise). So
respawning is a supervisor concern: when the child dies, the
server-parent (which served it over a socketpair) exits too, and the
supervisor forks a fresh, clean server-parent, which forks a clean
child. Crash-rate limiting lives in the supervisor.

**Threat model:**
- All untrusted parsing — TOML, client JSON, tool output — happens in
  the child, which **cannot exec anything** (no `exec` promise, no
  `/sbin` in its unveil). A memory-corruption bug in any parser can
  crash the child but cannot run code.
- The parent accepts only typed, field-validated messages — never raw
  argv. `PrivReq` validation enforces: interface names
  `[a-z0-9]{1,15}`, paths strictly under `/var/omnid/` with no `..`,
  addresses parsed as IPv4, descriptions printable-ASCII and never
  flag-leading, MTU bounds. Everything else is rejected and logged.
- The parent's unveil makes `/dev/pf` and `/dev/null` its only
  writable paths: **a compromised parent cannot rewrite the committed
  config or the artifacts it loads** — worst case is network
  misconfiguration by loading artifacts it was told to load.
- The child drops to `_omnid` (created by install.sh); the data
  directories are owned by that user, so the child manages all store
  state (history, WAL, pending, artifacts) without privilege.
- The commit-confirm guarantee is preserved across child crashes:
  the pending deadline is on disk, and the respawned child re-arms
  it during startup.

**Signal lifecycle:** the supervisor forwards SIGTERM down the tree
(async-signal-safe handler: `kill()` + `_exit(0)`); the child pings the
parent every second and exits when the parent dies, so rcctl stop never
orphans anything. The client socket is 0600 owned by `_omnid`; root
clients connect by bypassing DAC checks.

## Adapters (v0.2)

Every adapter is a **declarative diff-applier**: given the desired
config section and the previously-reflected config, it computes the
minimal action set against live state and executes it. Rollback is
therefore just deploying the old config through the same machinery —
no imperative inverse-op journals to maintain.

Apply order (dependency order): **interfaces -> static routes -> pf**.

- **pf**: generate artifact (banner + marker rule + injected management
  protection + operator rules) -> `pfctl -n` (validate) -> atomic
  artifact write + `pfctl -f` (in-kernel two-phase swap) -> verify the
  txn-bound marker rule is live.
- **interfaces** (`[interfaces.<name>]`): addresses (`alias`/`delete`),
  MTU, description, link state. **Managed-subset semantics**: addresses
  managed in the previous committed config but absent now are removed;
  addresses omnid never managed are left alone (`strict = true` makes
  `ips` authoritative). `create = true` creates missing interfaces
  (loN/vlanN/gifN) and destroys them when they leave the config.
- **static routes** (`[routing.static]`): gateway routes via
  `route -n add/delete -net`. Verification form is
  `route -n get -net <prefix>` (exit 1 + "not in table" when absent —
  note it prints that on STDOUT). Managed-subset: routes previously in
  the committed config but absent now are deleted; foreign routes are
  never touched. Interface routes (`-iface`) and /32 host routes are
  rejected at validate for now (unverified semantics do not ship).

**Combined state hash**: the snapshot used for verified reverts hashes
the pf ruleset dump (marker-filtered) plus the parsed state of every
interface and route get in the **universe** (union of desired+old —
symmetric, so a commit's pre-hash and its expiry-revert post-hash cover
identical universes). The universe is persisted in the state file so
status/audit comparisons reproduce it exactly.

## The five requirements, as enforced in v0.2

1. **No config drift.** The committed blob is authoritative; the
   canonical mirror and the pf artifact are published artifacts. The
   kqueue watcher content-checks both at least every 3 seconds and
   auto-repairs artifact drift / quarantines canonical hand edits
   (stash + restore). `omnid audit` reports four drift layers (pf
   file, pf running, interfaces, routes); `--fix` re-deploys.
2. **Instantly verified changes + auto rollback.** Unified pipeline:
   parse -> validate (ALL adapters, e.g. pfctl -n + interface
   existence) -> snapshot -> WAL -> apply (iface -> route -> pf) ->
   verify (per adapter) -> record. `commit --confirm N` arms an
   on-box timer whose deadline lives in `pending.json` — it survives
   SSH loss *and* daemon restarts.
3. **Single, simple config file, one language.** TOML. `rollback N`,
   `history`, and backup are all the same operation because every
   committed blob is archived.
4. **Protection against hand modifications.** Artifacts are
   disposable and watched; canonical hand edits are quarantined
   (never lost, never silently applied — adopt via `omnid load` +
   `commit`).
5. **Works-or-reverts, with a verified revert.** Failure at apply or
   verify triggers the revert ladder: **previous/LKG rung** (deployed
   through the same pipeline, with the expected-hash comparison when
   known), then **rescue rung** (default-deny + management pass, zero
   managed interfaces — the bottom rung that cannot fail to exist).
   Every revert re-runs the full verify pipeline; a revert only counts
   if the combined state hash matches the pre-transaction snapshot.
   Note: if only the rescue rung succeeds, rescue becomes the
   committed config (the system converged to a verified known-good);
   the operator's intended config remains in history for reload.

## As-built hardening notes (pledge + unveil lessons, OpenBSD 8.0)

The daemon runs pledged to `stdio rpath wpath cpath unix exec fattr
proc flock inet route` with a locked unveil set. Hard-won details,
recorded so later versions do not rediscover them:

- `flock` is a *pledge promise of its own* — the transaction lock was
  the first SIGABRT. `proc` is required because `Command::output()`
  forks before exec. `inet` is required by ifconfig(8) children
  (AF_INET control sockets). `route` is required by route(8) children
  (routing socket) — without it the child dies to a signal with EMPTY
  stderr, which looks like an exec failure, not a security kill
  (detect: `status.code()` is None -> mapped to -1).
- The atomic tmp+rename write pattern needs write permission on the
  *containing directory* (the temp file is a sibling). That forced the
  design move: `/etc/pf.conf` is a symlink to the managed artifact in
  `/var/omnid/artifacts/`, so the daemon never writes into `/etc` at
  all — unveil-tight by construction, and the boot path is unchanged.
- Do NOT `unveil("/etc/pf.conf", "r")`: unveil resolves the symlink and
  pins the artifact file to read-only, clobbering its rwc inherited
  from the parent path — atomic rename onto it then gets EPERM.
  Unveil `/etc` read-only for traversal instead.
- pf prunes *unreferenced* tables at load, so the verification marker
  must be referenced by a rule (`pass quick from <omnid_m_X> to
  <omnid_m_X>` — loopback traffic is skipped, so it never matches).
  Marker lines are filtered from `state_hash` so hashes are
  transaction-id independent: a config and its verified revert hash
  identically.
- `atomic_write` must not `mkdir` parent directories at runtime — all
  parents are pre-created by `Store::ensure()` before pledge applies;
  `mkdir /etc` under unveil is a spurious EPERM.
- route(8) prints `get net X: not in table` on **stdout** with exit 1
  (stderr empty) — parse for it on both streams. Host-form
  `route get <addr>` legitimately falls through to the default route;
  always use `route -n get -net <prefix>` for verification.
- kqueue/kevent need no pledge promise, but a watch loop that closes
  its vnode fds before acting has a blind window — an event arriving
  during the action is lost forever. Poll with a short kevent timeout
  and content-check every cycle; content comparison (not events) is
  the real drift detector, and the daemon's own writes compare equal.

## Deliberately NOT in v0.3

- interface routes (`-iface`), /32 host routes, rdomain management
- bgpd/iked adapters (imsg/`*ctl` live push for minimal-action applies)
- YANG/OpenConfig, gNMI northbound, HA config sync
- supervisor is unpledged (documented compromise: it only forks, reaps,
  and chowns; OpenSSH's listener makes the same tradeoff)
