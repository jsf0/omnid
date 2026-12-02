# Feasibility study: porting omnid to SPARK

**Date:** 2026-12-01
**Scope:** Can omnid's reliability/security be materially improved by
reimplementing (parts of) it in SPARK — the formally analyzable Ada subset
provable by GNATprove — and what would that cost?
**Method:** static analysis of the omnid v1.0.4 codebase + a live proof
spike (`../spark-spike/`, GNATprove 13.2.1, all 35 checks proved) +
toolchain investigation for the OpenBSD target.

---

## 1. Verdict (executive summary)

**Feasible for the transaction core; not feasible (and not worth it) as a
full port.** Roughly 40% of the omnid daemon — the part where the
historic bug density actually is — can be rewritten in SPARK and proved
free of runtime errors plus several key functional properties. The other
60% (the OS interaction shell, the TOML front end, the async gNMI
gateway) is outside practical proof reach, and half of omnid's real
security findings (pentest passes 3–5) were *deployment/trust-boundary*
issues that no proof can address.

The recommended path is **not** a rewrite today:

1. **Now:** adopt Rust-native formal checking (Kani property harnesses)
   on the pure core; keep the pentest discipline that is demonstrably
   working.
2. **Gate decision:** run a 1–2 week toolchain spike on r1 — GNAT is
   buildable on OpenBSD (ports `lang/gcc/16` `-ada` switch, verified
   Oct 2026) but is not a package; you would own that toolchain forever.
3. **Only if the gate passes:** a bounded SPARK pilot (rollback/seq/
   ladder/validation core linked into the Rust daemon via C ABI).
4. **Strategic:** track Verus (AdaCore + CMU, announced Nov 2026) —
   SPARK-grade proof *without leaving Rust*. If that matures, it gives
   the same guarantees for omnid's pure core at a fraction of the cost,
   which removes most of the case for the port.

---

## 2. What "porting to SPARK" actually means

SPARK is not a transpiler target. It is a *subset of Ada* with contracts
(pre/postconditions, type invariants, `Global`/side-effect contracts)
that GNATprove discharges statically with SMT provers (CVC5, Z3,
Alt-Ergo). "Porting" = **rewriting by hand in Ada/SPARK** and proving it.
There is no Rust→SPARK path.

What a proof buys, in SPARK's assurance ladder:

| Level | Guarantee | Cost multiplier* |
|-------|-----------|------------------|
| Bronze | Valid SPARK subset, sound foundations, flow analysis | ~1.0–1.2× |
| Silver | **Absence of all runtime errors** for all inputs (overflow, range, index, divide-by-zero, uninitialized reads) | ~1.5–2× |
| Gold | Functional correctness against formal contracts | 2–3×+ |
| Platinum | Correctness incl. compiler/runtime trusted base (seL4-class) | out of reach here |

\* vs. writing the same logic without contracts; from SPARK literature
and case studies (Tokeneer: ~10 KLOC security-critical app, ~260
person-days total including a team new to Ada).

Key implications for omnid:

- The code is the cheap part. **The specs are the work**: "a rollback
  always lands on a recorded entry", "redaction never emits a secret
  substring", "a commit requires a verified run" must be written as
  formal contracts before anything is proved.
- Proofs cover *all inputs forever* — a 1.8 s proof replaces the
  u64-range test class permanently (see §6).
- Proofs say nothing about: the OS, the network, other processes, or
  misconfiguration by the operator. omnid's pentest history is half
  in-scope, half out (§5).

## 3. omnid today, through a provability lens

Measured on v1.0.4 (`bd1694b`): **15,839 lines of Rust** in 29 files,
five direct dependencies in the daemon (serde, serde_json, toml, libc,
sha2) + a tokio/axum/prost stack in the gateway crate; ~40 raw `unsafe`
sites, all confined to the syscall layer; 117 unit / 410 suite tests.

| Tier | Modules | LOC | Provable in SPARK? |
|------|---------|----|--------------------|
| **1. Pure core** | `model` (2218), `txn` logic (~800 of 1162), `diff` (73), `event` (338), `crypto` (498), `pf` (183), adapter *render/validation* halves (~2000 of ~4000), `ops` logic (~300), `store` logic (~200) | **≈ 6,500** | **Yes** — string→typed-model validation, config text rendering, transaction state machine, seq/epoch arithmetic, redaction, hashing. No I/O needed to prove. |
| **2. OS shell** | `sys` (853), `privsep` (1120), `watcher` (124), `store` fs ops, `bin/omnidd` (877), adapter *exec* halves | ≈ 3,500 | **No** (pledge/unveil, kqueue, flock, fork/socketpair, exec of ifconfig/pfctl/bgpd… are runtime effects). Port to plain Ada with `pragma Import` bindings + runtime checks, unproven. |
| **3. Front/gateway** | TOML parsing (`toml`/`serde`), `gateway` gNMI over HTTP/2+TLS (2263) | ≈ 2,400 | **No.** No proven TOML parser exists anywhere; gRPC/HTTP2/TLS has no Ada/SPARK story (RecordFlux can prove a protobuf *codec*, not the stack). |

**Feeder caveat:** Tier 1 today is written Rust-idiomatically —
`serde_json::Value` plumbing, `String` everywhere, `HashMap` — while
easy SPARK proof prefers bounded arrays, explicit types, and the
2020-pointer/ownership model (which raises proof burden). Expect a
rewrite, not a translation, and expect ~1.5× code growth plus contracts.

## 4. Toolchain reality (the deciding constraint)

### Development host (Linux, this box) — **works today, verified live**

- `apt`: gnat-13 13.4.0, gprbuild, alire 1.2.1.
- `alr with gnatprove` → binary gnatprove **13.2.1** (GNAT-FSF-builds)
  with bundled CVC5/Z3/Alt-Ergo. Current SPARK is 25.x (AdaCore,
  commercial SPARK Pro); the free binary lags but is fully usable —
  the spike proved in **1.8 s** at `--level=2 -j8`.
- `gnatprove` runs only on Linux x86-64 / Windows / macOS. **Proofs are
  made on the dev box; the target only needs to compile.** This is the
  normal aviation-style two-toolchain discipline.

### Target (OpenBSD 8.0) — **buildable, unsupported, you own it**

- No Ada in base; no binary GNAT package (`pkg_add` has nothing; Rust is
  a package, Ada is not).
- OpenBSD ports `lang/gcc/16` Makefile carries an **`-ada` switch** (rev
  1.32, referenced Oct 2026 on the Ada forum) — i.e. GNAT can be
  *built from ports*, it is not shipped. Community bootstrap precedent:
  GNAT 8.3 on OpenBSD 6.6 (thierr26, 2019), and an active effort to
  package gprbuild on OpenBSD (ada-lang.io, 2026). By contrast FreeBSD
  maintains `lang/gnat12`/`gnat15` packages with an `ada@` team.
- Consequence: every OpenBSD release, you rebuild GNAT; every GNAT
  update, you re-verify the runtime on OpenBSD (tasking, TLS support are
  the usual rough edges). This is a **permanent tax**, not a one-time
  cost, on a single-maintainer project.
- Alternative: cross-compile from Linux (`x86_64-unknown-openbsd`),
  which its own users describe as painful for Ada; native-from-ports is
  the proven route.

**Conclusion:** the proof tooling is excellent on Linux; the deployment
toolchain is the weakest link and is exactly where a 1–2 week r1 spike
should focus before any commitment (§8, Phase 1).

## 5. Would SPARK have caught omnid's real bugs?

The honest test: map every live-proven pentest finding to SPARK's reach.

| Finding (live-proven) | Class | In proof reach? |
|---|---|---|
| v1.0.1 rollback u64 wraparound panic | arithmetic/state | **Yes — proved in this spike.** GNATprove rejects the bug shape with a concrete counterexample and proves the fix for the full u64 range. |
| v1.0.2 history-index traversal → privileged deploy | input validation | **Yes** — the "index is a recorded entry" property is a contract; `Seq` range type makes bad indices unrepresentable at the type level. |
| v1.0.2 child FIFO wedge (watcher + confirm-timer dying, flock held) | liveness/OS | **Partly.** "Revert reachable from every pre-commit phase" is provable (spike: `Revert_Reachable`); thread death by external signal is not. |
| v1.0.2 expiry-ladder pending re-fire | state machine | **Yes** — at-most-once transitions are exactly what ghost counters and postconditions prove. |
| v0.13.1 state-hash resolver lie (artifact-only hashing) | functional spec | **Yes** — hash-over-full-state is a functional contract; the lie was a spec violation, invisible to tests, visible to proof. |
| v0.13.2 two-gate socket auth (getpeereid) | trust boundary + logic | **Half.** The gate logic is provable; getpeereid semantics are runtime. |
| v0.14.0 gateway unauth config write (CRITICAL) | authorization logic | **Yes, in principle** (Global contracts: "no path mutates committed state without the auth context"), **but** the gateway is Tier 3 — the check would have to move into a proven core called by the gateway. |
| v1.0.3 gateway port impersonation → token harvest | deployment (unpriv-bindable port) | **No.** Fixed by bind-refusal hardening + docs; a proof changes nothing. |
| v1.0.4 syslog-mirror forgery (/dev/log world-writable) | external trust boundary | **No.** Documented ADVISORY precisely because no code proof could fix it. |
| v1.0.4 disk-full fail-closed | OS behavior + logic | **Half** — fail-closed *logic* provable, disk-full is runtime. |

**Score: ~5.5 of 10 findings substantially provable, all in Tier 1.**
The unprovable half is not a SPARK weakness — it's the general truth
that proofs cover the program, not the planet. But it bounds the
security payoff: SPARK would harden the arithmetic/state half of
omnid's risk, not the trust-boundary half.

## 6. Empirical evidence: the spike (`../spark-spike/`)

Three SPARK packages mirroring real omnid logic; **35/35 checks proved**
(level 2, 8 cores, 1.8 s), Silver on everything plus functional
properties:

- `Omnid.Rollback` — the v1.0.1 arithmetic, proved for the full u64
  range (functional contract, Gold-lite). The identical contract on the
  *unguarded* v1.0.1 shape **fails with the generated counterexample**
  `Current = 2147483646 → Target = Seq'Last` (`counterexample/`) — the
  exact bug, found statically, with the witness.
- `Omnid.Cidr` — model.rs-style octet parsing: total over *all* strings
  (no runtime error on any input); prefix containment pinned to a
  bit-level specification (implementation cannot silently disagree with
  "is A inside the prefix").
- `Omnid.Ladder` — commit is unreachable unless the run was verified
  (enforced *twice*: as a postcondition and as a type predicate that
  makes the "committed but unverified" state unrepresentable); revert is
  reachable from every pre-commit phase (the v1.0.2 wedge class).

Development friction observed (real data, useful for estimating):
naming rules (`omnid-rollback.ads`), parent package requirement,
`use type` visibility clauses, and — instructively — **three rounds of
spec-correction where GNATprove found my *contracts* were wrong**
(over-strong postconditions), i.e. the tool does its job: it forces the
spec to be exactly right, which is the actual work.

## 7. Port strategy (if pursued): the only sane shape

**Never big-bang.** The viable architecture is a proven core behind a
thin C ABI, everything else unchanged:

```
┌─────────────────────────────────────────────┐
│ gateway (Rust, tokio/axum/prost) — Tier 3    │  unproven, unchanged
├─────────────── C ABI (JSON strings) ─────────┤
│ omnid-core (SPARK, proved) — Tier 1          │  ~6.5 KLOC:
│  model validation · txn state machine ·      │  AoRTE + functional
│  seq/ladder invariants · rendering · hash ·  │  contracts;
│  redaction · event schema                    │  Gold where specs exist
├──────────────────────────────────────────────┤
│ omnid-shell (plain Ada, runtime-checked)     │  unproven bindings:
│  pledge/unveil · kqueue · flock · privsep ·  │  Tier 2
│  exec(ifconfig, pfctl, bgpd, …)              │
└─────────────────────────────────────────────┘
```

Key decisions inside that shape:

- **TOML front end:** keep outside the proof boundary. Either translate
  operator TOML→JSON with an untrusted tool then parse with a proven
  JSON core (prior art: `json-spark`, Silver-level, ownership model), or
  parse TOML with unproven Ada and prove only the *semantic validation*
  of the resulting typed model. The trust boundary moves from "TOML
  parser is correct" to "validator rejects everything invalid", which is
  the property that matters.
- **Secrets:** redaction (`redact_secrets`) and secret-file resolution
  get functional contracts — "no output contains any secret substring"
  is provable and is omnid's most security-sensitive pure function.
- **Crypto:** sha2/wg pubkey derivation port cleanly (prior art:
  embedded-crypto-unit, spark-nacl). WireGuard x25519 needs a proven
  curve25519 (exists in academic SPARK; budget for verification, not
  writing).
- **Authorization:** move the v0.14.0-class gate into the proven core so
  the gateway can only reach committed state through a function whose
  precondition requires the auth context. This is the one Tier-3↔Tier-1
  interface that repays proof.
- **DECISION (2026-12-01, Joseph): the all-Ada endgame — gNMI is
  dropped.** The gateway is not ported and not kept: it is replaced by
  a small Ada-native authenticated control interface. Spec inputs are
  omnid's own hardened precedents (v0.14.0 mandatory file-token auth,
  v0.13.2 two-gate getpeereid socket auth), with the authorization
  gate moved INSIDE the proven core. Remote management rides the
  interface or native ssh. This deletes ~2.3 KLOC of Rust plus the
  entire tokio/axum/prost dependency tree, removes the interop seam
  in the end state, and turns the v0.14.0 CRITICAL finding class into
  a proof obligation. The C-ABI bridge built in `spark-core/` remains
  the MIGRATION path while the Rust daemon still exists.
- Honest wording for the end state: **not "100% SPARK"** — SPARK is
  the provable subset; the C-ABI glue, imported syscalls, and buffer
  overlays are plain Ada by design. The commitment is: all-Ada
  codebase, everything provable proven (Silver floor, Gold on the
  core), unproven code reduced to thin, explicitly-contracted
  bindings.

## 8. Effort, risks, and roadmap

### Estimates (single maintainer, Rust/C fluent, Ada-new)

| Work package | Size | Calendar (part-time) |
|---|---|---|
| OpenBSD GNAT bring-up on r1 (ports `-ada` switch, hello-daemon with pledge, static link, boot test) | spike | **1–2 weeks** ← go/no-go gate |
| Tier 1 core in SPARK, Silver everywhere + Gold on rollback/ladder/redaction/validation | ~6.5 KLOC Rust → ~9–12 KLOC SPARK incl. contracts | 4–8 months |
| Tier 2 shell in plain Ada with bindings (or **keep it in Rust**, see below) | ~3.5 KLOC | 2–4 months |
| Interop: C ABI, JSON marshaling, dual build (cargo+gprbuild), CI proof step | — | 2–4 weeks + permanent friction |
| Re-run the pentest program against the hybrid (non-negotiable: proofs don't replace it) | 5 passes exist | ~1 month |

A hybrid v2 that ships the proven core is a **6–12 month part-time
project**. A full port (incl. gateway) is not on the table.

### Risk register (top items)

1. **OpenBSD toolchain rot** (permanent rebuild tax; worst risk — it can
   strand the shipped artifact per release).
2. **Spec cost is the real cost** — Gold-level contracts for bgpd/iked/
   unbound semantics formalize what "correct config" means; this is
   genuinely hard and is where overrun lives.
3. **Interop friction** — string/JSON marshaling at the C ABI erodes the
   proof boundary unless the boundary is chosen ruthlessly.
4. **Single-maintainer bus factor** — SPARK knowledge is rare; omnid's
   auditability to *future Joseph* is currently excellent (Rust);
   it becomes mediocre (Ada is fine, tooling assumptions are not).
5. **Proof-time growth** — 1.8 s now, but whole-core Gold proof can hit
   tens of minutes; needs CI budget and `--level` discipline.
6. **Opportunity cost** — the same 6–12 months buys a lot of pentest
   passes and Kani harnesses (see §9), which address the *other* half of
   the risk too.

### Phased roadmap (gated)

- **Phase 0 (done):** this study + `spark-spike/` committed.
- **Decision (2026-12-01, Joseph): ALL-ADA ENDGAME, gNMI dropped** —
  daemon goes fully Ada/SPARK (proven core + plain-Ada shell); the
  gNMI gateway is replaced by a small Ada-native authenticated control
  interface with the auth gate inside the proven core (see §7).
  End state is not "100% SPARK" but "all-Ada, everything provable
  proven."  Verus relevance drops from strategic to optional.
- **Status update (2026-12-01):** the port is GO. Phase 1 is running
  (GNAT 16.1 + Ada building on r1 from ports `lang/gcc/16`
  `SUBPACKAGE=-ada`; 4 GB swapfile added). Phase 2's first production
  module is DONE: `spark-core/` — `Omnid.Redact`, the `redact_secrets`
  port, 149/149 checks proved + 20/20 differential parity with the
  verbatim Rust function. Notably, GNATprove caught a real crash bug
  (null-string actual subtype) during the port that tests would only
  have surfaced at runtime — recorded in `spark-core/README.md`.
- **Phase 1 — toolchain gate (1–2 weeks, on r1):** build GNAT from
  ports, run a minimal pledged Ada daemon with unveil, kqueue watcher,
  and a C-ABI callback; boot-cycle it. **No-go → stop; adopt §9 instead.**
- **Phase 2 — pilot (4–6 weeks part-time, only on go):** port
  `rollback/seq/ladder + redaction + CIDR validation` (≈600 LOC) into a
  proved `omnid-core` linked into the *existing* Rust daemon via C ABI.
  Measure: proof maintenance pain, interop pain, one pentest pass.
- **Phase 3 — decide:** expand core to full model+txn (the 6–12 month
  path) **only if** Phase 2's friction numbers are small and Verus
  hasn't made the whole question moot.

## 9. Alternatives (and why they beat a port today)

| Option | What it proves | Cost | Verdict |
|---|---|---|---|
| **Status quo** (pentest program) | What testing can: found 10/10 real bugs so far | already sunk | Keep regardless of anything else. |
| **Kani harnesses on the pure core** (model.rs validators, rollback bounds, redaction) | Exhaustive *bounded* model checking per function — catches the v1.0.1/v1.0.2-in-core classes | days | **Do now.** No rewrite, no toolchain risk, same bug classes for the core. |
| **Prusti / Creusot** | SPARK-style contracts in Rust (research-grade maturity) | weeks, uncertain | Evaluate after Kani. |
| **Verus** (CMU; **AdaCore collaboration announced 2026-11-03**) | Full functional proof of Rust, no runtime cost; the announcement explicitly targets high-integrity Rust alongside SPARK | today: pure modules only (no tokio); tomorrow: the mainstream path | **The strategic bet.** If it lands, omnid gets SPARK-grade proof with zero rewrite. |
| **SPARK hybrid core** (this study, §7–8) | Strongest available guarantees today on the core | 6–12 months part-time | Only behind a successful Phase 1 gate. |
| **Full SPARK port** | — | 12+ months, gateway impossible | **Not feasible.** |

## 10. References

- SPARK User's Guide 25.1 — docs.adacore.com (GNATprove install: Alire
  `gnatprove` crate / GNAT-FSF-builds GitHub releases)
- AdaCore–CMU/Verus collaboration press release, 2026-11-03
- Tokeneer project (SPARK case study, ~10 KLOC / ~260 person-days)
- `json-spark` (Silver-proven JSON parser, ownership model)
- RecordFlux (AdaCore) — generated provable binary parsers (protobuf
  codec only; not the gRPC/HTTP2/TLS stack)
- Muen separation kernel (SPARK at OS scale) — existence proof for
  "small provable core, thin trusted shell"
- OpenBSD ports `lang/gcc/16` Makefile `-ada` switch (cvsweb rev 1.32);
  thierr26 OpenBSD GNAT bootstrap notes; ada-lang.io "Packaging gprbuild
  on OpenBSD" (2026); FreeBSD `lang/gnat12`/`gnat15`
- Evidence artifact: `spark-spike/README.md` (reproduction commands,
  full proof summary)
