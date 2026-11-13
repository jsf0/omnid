# Changelog

All notable changes to omnid. One section per release; the git
history carries the full detail.

## 1.0.1 — 2026-11-13

Second live pentest pass (r1, OpenBSD 8.0): gateway round 2, daemon
protocol fuzzing, regressions. Two daemon findings fixed, one test
race fixed; the gateway needed no changes (16 auth-bypass attempts
denied, malformed input fail-closed everywhere, connection-flood
resistant, hostile sample_interval values handled by saturating
Instant arithmetic).

- **Fixed: rollback u64 wraparound panic.** `rollback` with
  `n >= 2^63` wrapped `len-1-n as i64` back to a POSITIVE
  out-of-bounds index that passed the `< 0` guard and panicked the
  handler thread (live-proven: rollback n=u64::MAX returned an empty
  response). Bounds are now compared in u64 before any cast.
- **Fixed: with_lock flock leak on panic.** A panic inside any
  with_lock closure never reached `flock(LOCK_UN)`/`close(fd)` — the
  leaked fd held the control-plane flock process-wide, wedging every
  mutating op (commit/rollback/audit/watcher repair) with LOCK-HELD
  until daemon restart, while lockless reads (status/diff/check)
  kept the box looking healthy. Live-proven as a chain with the
  rollback panic. with_lock now uses catch_unwind: the lock is
  released on the unwind path and the client gets an actionable
  error instead of a silently closed connection.
- **Fixed: rollback `n` type discipline.** A present-but-invalid `n`
  (string, negative, float) silently became the None path — "revert
  the pending commit" — instead of failing loud; same class as the
  v0.13.3 confirm_secs fix.
- **Fixed: integration-suite drift-event race** (test-only): the
  pf-drift wait loop matched ANY stale DRIFT_DETECTED from suite
  churn and the unscoped tail-grep raced the 3s watcher (observed
  live: PASS 390 / FAIL 2 with the event verifiably present seconds
  later). The wait now scopes to THIS test's pf drift by counting
  pf-scoped events before/after.
- Tests: +3 unit (rollback bounds across the full u64 range,
  with_lock panic-releases-lock, dispatch rejects wrong-typed n),
  +4 integration (T41: hostile rollbacks → clean predates-history
  errors, write plane alive after).

## 1.0.0 — 2026-11-11

First stable release. No code changes over 0.14.0 — this is the
release pass: man pages (omnid(8), omnidd(8), omnid.conf(5),
omnid-gnmi(8), installed by install.sh), this changelog, DESIGN.md
header refresh, version bump.

The original contract is complete and verified: every adapter of the
original plan, privilege separation, drift enforcement, verified
rollback, event logging, gNMI northbound — and four adversarial
verification tracks plus two pentests, all findings fixed and
replay-verified.

## 0.14.0

Gateway pentest. CRITICAL root-equivalent auth bypass found and
fixed: an unauthenticated probe-user Set changed the committed config
through the v0.13.5 gateway (bypassing the daemon's two-gate socket
auth). Every RPC now requires a token from a root-owned 0600 file
(never argv, constant-time compare, refuse-to-serve on bad token file
state) and the supervisor restores the iked artifact's root ownership
after its recursive chown (ownership-island fix). All attacks now
PERMISSION_DENIED. 112 unit / 392 suite green.

## 0.13.5

gNMI northbound (Track D): omnid-gnmi gateway — separate pledged
crate/process, vendored canonical proto (no protoc on targets),
Get/Set/Subscribe over the omnid-native path tree, Set mapped to
`load` + `commit --confirm` (revert-on-lockout for automation pushes),
secret-redacted reads. 112 unit / 381 suite green.

## 0.13.4

The 3am reach (Track C): syslogd forwarding verified end-to-end
(EV= mirror datagrams observed at a remote collector), `audit
--quiet` cron semantics (silent exit 0 when clean; report + exit 1
on drift), fixed-line display regression restored. 112 unit / 374
suite green.

## 0.13.3

Live pentest against the running daemon — four findings fixed, all
replay-verified: FIFO parent wedge (valid_regfile class fix,
self-healing), lock deadline, confirm-timer validation, WAL file
discipline. 112 unit / 367 suite green.

## 0.13.2

Self security audit (Track B): two-gate socket auth, privsep surface
and argv exposure live-probed (probes kept as permanent tests); three
findings fixed (seed mode, no-op peer gate fallback, anchor
writability invariant). 111 unit / 356 suite green.

## 0.13.1

Cold-start verification (Track A): clean-boot convergence gap fixed
(startup converge sweep + 30s live sweep), state-hash resolver lie
fixed (artifact-only hashing + `omnid debug-hash`), resolvd war fixed
(validate gate). Two power cycles verified live. 111 unit / 337 suite
green.

## 0.13.0

Event logging — the 3am contract: stable tokens, one-line human
messages, next-action hints, dual sink (structured JSONL + syslog
EV= mirror), secrets never logged (suite-asserted), no heartbeats.
`omnid log [N] [-f] [-j] [-w|-e|-c]`.

## 0.12.0

iked adapter — IKEv2 policy management, the last daemon of the
original adapter contract: typed traffic selectors with raw extras,
PSKs from the secret store, parent-owned artifact (check_secrecy
contract), `iked -n` gate, `ikectl reload` (established SAs survive).
316/316 suite green on r1.

## 0.11.1

bgpd completion: IPv6 neighbors, md5 password form (exactly one of
key/password file), md5 rotation auto-resets the affected sessions
via bgpctl (veil-verified live), route-reflector cluster ID, raw
neighbor extras. Every bgpd.conf(5) construct expressible. Suite 293
/ unit 104 green.

## 0.11.0

bgpd raw policy surface: `[bgpd.policy]` defines + filter rules,
`bgpd -n` gated, merged after generated defaults (last-match-wins),
md5sig banned from raw lines, owned clauses stay typed. Contract:
syntax + loads + rollback guaranteed; policy intent is the
operator's (vendor parity). Suite 275 / unit 100 green.

## 0.10.2

Second man-page/usage sweep of base daemons: rename-dir fsync
durability, WAL fail-closed for primary deploys, independent kqueue
watch arming, ifconfig point-to-point parser fix, resolver
double-write removal, RFC7748 ×1000 test. Route `-net` fall-through
disproven in kernel source and documented. 97 unit / 257 suite
green.

## 0.10.1

Man-page audit fixes: bgpd default-deny filter emitted by the
generator, unbound RFC5011 anchor ownership.

## 0.10.0

bgpd adapter: BGP in the transactional control plane — typed
neighbors (md5 from the secret store, hex key form), originated
networks, `bgpd -n` gate, SIGHUP reload (sessions survive),
chown-to-root artifact pattern.

## 0.9.1

Security review findings fixed (M-1, L-1/L-2, I-1..I-4; I-5..I-7
documented): includes 0750 modes on /var/omnid trees (no filename
disclosure), secret size cap with loud overflow error.

## 0.9.0

Managed secret store: `omnid secret set/ls/rm`, 0600 files under
/var/omnid/secrets, referenced as private_key_file /
preshared_key_file / wpakey_file — key material never enters the
config blob or transaction history. The last audit residual closed.

## 0.8.0

WireGuard hostname endpoints (resolved at apply, address-family
checked), dhcpd shared networks, unbound DNSSEC (RFC5011 anchor,
seeded by install.sh with correct _unbound ownership) and
DNS-over-TLS with per-forwarder TLS names (bare-IP forwarders
rejected — no silent MITM downgrade).

## 0.7.3

Wireless changes apply immediately on live radios — netstart's
per-line action executed directly from the hostname.if artifact (no
shell, tokens re-validated).

## 0.7.2

Wireless applied at boot via the managed /etc/hostname.<if> artifact
(the wpakey never crosses a runtime RPC surface or resting argv —
closes the audit H1 residual).

## 0.7.1

Security-audit hardening: H2/M4/M5/M6/M7/M8/M9/M10 — includes the
pre-fork 077 umask (no 0666 window on the socket), bounded socket
timeouts and capped response reads, SIGPIPE hygiene.

## 0.7.0

WireGuard via wg(8): secrets travel in files, never argv (ps(1)
exposes argv to every local user on OpenBSD). WireGuard key material
is verified against the kernel's reported public key (RFC 7748,
dependency-free derivation).

## 0.6.1

Arbitrary sysctl entries via setter-exec of sysctl(8) — any knob
sysctl can resolve, applied live and at boot via the managed
artifact.

## 0.6.0

One-file router: sysctls, WAN DHCP (dhcpleased), wireless, box
resolver (resolv.conf + dhcpleased.conf managed in place).

## 0.5.0

unbound DNS forwarder adapter: listen ACLs, upstream forwarders,
static LAN records (authoritative local-zone), service control,
restart-only-on-change semantics.

## 0.4.1

Interface routes, /32 host routes, dhcpd host reservations.

## 0.4.0

WireGuard and DHCP server adapters — the Tier-1 daily-driver edge
surface.

## 0.3.0

OpenSSH-style privilege separation: three-process tree (root
supervisor, pledged _omnid child owning the state, privileged
setter for what the pledge forbids).

## 0.2.0

Multi-adapter transactions, continuous drift watcher, interface and
static route adapters.

## 0.1

Transactional unified control plane for OpenBSD: the pf adapter —
candidate/commit/rollback, WAL, marker-table verification, works-or-
reverts with the verified revert ladder.
