# omnid — design (v0.1)

A transactional, unified control plane for OpenBSD: one canonical config
file, atomic works-or-reverts commits, health-verified applies, verified
rollback with an escalation ladder, and drift audit. `mgd`-shaped, built
on OpenBSD primitives.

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
/etc/omnid/omnid.conf           canonical committed config (the one file)
/etc/omnid/omnid.conf.candidate working candidate (never auto-applied)
/etc/pf.conf                    SYMLINK -> /var/omnid/artifacts/pf-boot.conf
                                (created by install.sh; boot parity preserved)
/var/omnid/history/             every committed blob + index.json
/var/omnid/artifacts/           pf-boot.conf (live+boot artifact) + per-txn archives
/var/omnid/wal/                 in-flight transaction journals
/var/omnid/pending.json         commit-confirm deadline (survives restarts)
/var/omnid/state.json           txn id + live ruleset hash at commit time
/var/omnid/sock                 root-only Unix socket (0600)
```

## As-built hardening notes (pledge + unveil lessons, OpenBSD 8.0)

The daemon runs pledged to `stdio rpath wpath cpath unix exec fattr
proc flock` with a locked unveil set. Hard-won details, recorded so
v0.2 does not rediscover them:

- `flock` is a *pledge promise of its own* — the transaction lock was
  the first SIGABRT. `proc` is required because `Command::output()`
  forks before exec.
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

## Deliberately NOT in v0.1

- privsep split (front/back daemon processes; today: one root process
  with unveil+pledge active from boot)
- kqueue artifact watcher (audit is manual/scheduled for now)
- interface/rdomain/route/bgp/iked adapters
- YANG/OpenConfig, gNMI northbound, HA config sync

## Roadmap

v0.2: privsep split (pledge fatal), kqueue watcher, interface + static
route adapters. v0.3: bgpd + iked adapters (imsg/`*ctl` live push for
minimal-action applies). v0.4: gNMI/REST northbound, YANG behind the
same frontends. Fleet layer (the fwctl-style controller) drives the
socket; Ansible is unnecessary against a transactional northbound.
