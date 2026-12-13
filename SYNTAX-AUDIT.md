# omnid native syntax generation audit

- **Audit date:** 2026-12-11; Unbound managed-file and BGP native
  follow-up evidence dated 2026-12-12
- **Audited base:** `d138451` on `fix/security-audit-v2`, plus the native
  Unbound whole-document, managed-resource, BGP native, and BGP
  managed-resource follow-up increments
- **Target:** dedicated r1 lab, OpenBSD 8.0, GNAT 16.1
- **Native validators exercised:** pf, dhcpd, unbound-checkconf, OpenBGPD 9.3,
  and OpenIKED 7.4. Command-side checks additionally used `ifconfig`, `route`,
  `wg`, sysctl, and omnid's own apply/verify/drift pipeline.

## Scope and guarantee

This audit asked whether omnid generates valid native syntax for every option
it can express. The resulting guarantee is deliberately precise:

1. **Every source-derived semantic field is covered.** The matrix reads
   `ada/src/omnid-cfg.ads` and requires every non-`Present` component of the
   configuration records to appear in at least one case. Adding a future
   field without adding coverage makes the suite fail. The current inventory
   is **104/104 fields**.
2. **Every file-backed adapter goes through the production path.** Cases run
   `omnid load` followed by `omnid check`, reaching the same registry and
   native validation calls used before a real commit. No test candidate is
   committed by the native matrix.
3. **Documented raw construct classes have representative valid cases.** pf
   rules/tables/management; BGP sets, RTR/ASPA/ROA definitions, filter rules,
   neighbor extras, and a native document with restricted words confined to
   comments/quoted descriptions plus an inline managed neighbor resource; IKE
   globals plus every accepted policy-extra position; and Unbound whole native
   documents with IPv6, AAAA local data,
   stub/forward zones, remote control, comments, two managed include
   resources in quoted and unquoted forms, and a managed external zone file
   are exercised. Raw text remains an open-ended native-language surface, not
   a finite set of omnid-owned options. BGP native mode is explicitly a first
   self-contained subset, not whole-language coverage.
4. **Negative controls are mandatory.** Deliberately invalid pf, typed and
   native bgpd, iked, and native Unbound statements must pass omnid's lexical
   load stage and then fail at native validation. This prevents a vacuous
   matrix that never reaches the native parsers.
5. **Command-side construction is verified live.** A separate transactional
   lab test proves interface, route, WireGuard, strict-mode, and wireless
   artifact behavior, then restores the original committed blob and checks
   its SHA-256 and audit state.

A successful check proves that the generated syntax is accepted and that the
tested apply paths converge. It does not prove that an arbitrary raw rule has
the operator's intended policy semantics, that every possible value is
meaningful on every hardware device, or that every valid statement in a native
configuration language is represented by a typed field or accepted by the
documented native subset.

## Permanent coverage

### Native/model matrix

Run on the dedicated target as root, after installing the audited build:

```sh
sh ada/tests/run_native_syntax.sh
```

`native_syntax_matrix.py` covers:

- management protection, ports/nets, protected and unprotected forms, and the
  empty-network rejection;
- pf tables, macros, options, filter/NAT rules, and native rejection;
- interface addresses, descriptions, MTU, up/down, create, DHCP, and strict
  ownership;
- wireless embedded and secret-file passphrases, channel, every renderer
  position, hostap, and the five accepted modes;
- gateway, host, and interface static routes;
- plain and DNS-over-TLS Unbound configurations, ACLs, DNSSEC, multiple local
  zones, native loopback duplication avoidance, and a whole native document
  with IPv6, AAAA data, a stub zone, remote control, managed include resources,
  quoted references, a managed external zone file, and unknown, nested,
  unmanaged, malformed, and traversal-reference rejection plus mode negative
  controls;
- DHCP globals, leases, plain/shared subnets, per-subnet options, ranges, host
  reservations, and independent lease-field boundaries;
- IKE globals, ESP/AH policies, selectors, IDs, secret-file PSKs including the
  2048-hex-character boundary, and `ikesa`, `childsa`, `lifetime`, `config`,
  `iface`, `tag`, and `tap` positions;
- BGP AS bounds, IPv4/IPv6 neighbors, both MD5 secret forms, multihop,
  route-reflector/cluster forms, originated networks, valid neighbor extras,
  prefix/AS/origin/ROA/ASPA sets, RTR, and filters;
- BGP whole-document native generation with restricted words in comments and
  quoted descriptions, typed/native conflicts, missing native `config`,
  `config` without native mode, managed include resources, unknown/nested/
  invalid-name and typed-mode resource rejection, rejection of unmanaged
  `include`, `md5sig`, `ipsec`, `socket`, and `dump`, and native-parser
  rejection of invalid native text in both the primary document and a resource;
- WireGuard embedded and secret-file private keys and PSKs, strict mode,
  listen ports, multiple peers, allowed IPs, literal/hostname endpoints,
  keepalives, and descriptions;
- representative arbitrary sysctl knobs with native read-back validation.

Final result: **65/65 cases**, **104/104 source-derived fields**, clean
restoration. The managed-resource increment adds the 104th field; the focused
BGP native suite additionally covers canonical triple-double-quote
round-trips, exact rendering/final-LF behavior, explicit empty/default typed
conflicts, unknown modes, restricted tokens in model and generation paths,
staged validation, native/typed restart transitions, unchanged-content
convergence, repeated/single-quoted includes, resource-only restarts, nested
and malformed resource rejection, raw-source preservation, expansion limits,
and artifact drift repair. Independent review of the original native-document
slice drove additional escape, macro, expansion-sentinel, trailing-quote, and
positional-compatibility regressions; its final read-only release review
passed with no security or logic findings.

The runner rebuilds the production entry points and requires the installed
CLI/daemon hashes to match that build. This prevents accidentally certifying a
stale daemon. It also refuses pre-existing test-secret collisions.

### Live command matrix

Run only on the dedicated reversible lab, never concurrently with another
operator or validation workload:

```sh
sh ada/tests/run_command_syntax_live.sh
```

The live matrix makes a real candidate commit containing unique test-owned
interfaces and routes. It verifies:

- interface address, description, and non-default MTU application;
- WireGuard listen ports, embedded/file private keys and PSKs, peers,
  allowed IPs, endpoints, keepalives, and descriptions;
- gateway, `/32`, and interface routes;
- byte-exact embedded and secret-file wireless artifacts with 0600 modes;
- `strict = true` removal of a deliberately added foreign interface alias and
  foreign WireGuard peer;
- final convergence and clean audit.

Final result: **19/19 assertions**, followed by exact transactional restore.
The wrapper waits a bounded interval for the post-restore audit to converge
rather than treating an immediate transient audit failure as a product bug.

## Findings and remediations

### S1 — protected management with no networks generated invalid pf

- **Before:** `protect = true`, `ports = [22]`, and `nets = []` passed load but
  `pfctl -n` rejected the generated rule.
- **Fix:** require a non-empty network list whenever management protection is
  enabled, matching the existing non-empty-port requirement.
- **Regression:** `management-protected-empty-nets-rejected`.

### S2 — DHCP lease values exceeded the native parser range

- **Before:** values above `4294967295`, up to TOML's signed-64-bit maximum,
  passed load but `dhcpd -n` rejected the artifact. Independently supplied
  values below ten also bypassed the existing both-fields-present check.
- **Fix:** enforce `10..4294967295` for each supplied lease field and retain
  `default <= max` when both are present.
- **Regression:** independent lower/upper cases for both fields, the
  `4294967295` acceptance boundary, `4294967296`, and `9223372036854775807`.

### S3 — BGP multihop accepted a native-invalid lower boundary

- **Before:** the model accepted `multihop = 1`; `bgpd -n` reported `invalid
  multihop distance 1`.
- **Fix:** enforce the native `2..255` range. The full matrix separately
  accepts two and 255 and the existing model already rejected zero and values
  above 255.
- **Regression:** `bgpd-multihop-1-rejected`.

### S4 — wireless mode accepted arbitrary alphanumeric strings

- **Before:** any 1–8 character alphanumeric mode passed the model, although
  OpenBSD 8.0 documents only `11a`, `11b`, `11g`, `11n`, and `11ac`. The man
  page also incorrectly suggested `hostap` as a `mode` example.
- **Fix:** accept exactly the five native modes; keep `hostap` as the separate
  boolean controlling `mediaopt hostap`.
- **Regression:** reject both `banana` and `hostap` as `mode`; accept all five
  native values explicitly (`11a`, `11b`, `11g`, `11n`, and `11ac`).

### S5 — IKE policy names could escape into invalid quoted syntax

- **Before:** a policy name ending in a backslash passed load. The renderer
  placed it unescaped inside quotes and `iked -n` reported `reached end of
  file while parsing quoted string`.
- **Fix:** reject backslashes in policy names, consistent with the existing
  quote exclusion and BGP description handling.
- **Regression:** `iked-policy-name-backslash-rejected`.

### Documentation corrections

- Added interface and WireGuard `strict` semantics to `omnid.conf(5)`.
- Documented management non-empty preconditions, DHCP lease ranges, exact
  wireless modes, and IKE policy-name restrictions.
- Removed the unsupported claim that bgpd neighbor blocks accept
  `allow/deny/match` filter clauses; top-level filters belong in
  `[bgpd.policy]`. Both attempted neighbor-local forms were rejected by the
  native parser.
- Corrected the overbroad design statement that every `bgpd.conf(5)` construct
  is expressible. Typed `networks` are literal prefixes; at that typed-field
  audit, `network connected/static/priority/rtlabel` forms were not exposed.
  The later whole-document native subset can carry those forms subject to its
  lexical guards; it still does not claim whole-language coverage.

## RED → GREEN evidence

The audit used production-path failing cases before each validator change:

1. The initial matrix exposed native failures for oversized DHCP leases and
  `multihop = 1`; fixture-only pf/Unbound/IKE/BGP errors were corrected
  separately rather than misreported as product defects.
2. The expanded boundary matrix reached **22/29**, with exactly seven
  intended DHCP/BGP rejection failures. The first two fixes produced
  **29/29**.
3. Additional typed-edge probes produced **29/33**, with the intended
  management, wireless-mode, and IKE-name failures. Native output confirmed
  the pf and IKE syntax defects directly.
4. The final matrix and both packaged runners pass, with no committed-config
  hash change and a clean audit.
5. The Unbound native increment began with a failing `enabled but no
   forwarders` model result, then added separate failing round-trip,
   typed-conflict, malformed-mode, unmanaged-include, and triple-double-quote
   cases before their fixes. Its focused suite, unchanged legacy Unbound and
   TOML oracles, and the 37-case production matrix are green.
6. Managed includes began with the expected unmanaged-include rejection.
   Subsequent RED cases required declared-name validation, typed-mode resource
   rejection, and an expanded-size cap; seventeen 1 MiB expansions are now
   rejected at the 15 MiB boundary. Unknown and nested references have
   explicit fail-closed controls, and the production matrix reaches 40 cases.
7. Managed external files first committed without publishing the referenced
   zone file. The staged-validation and closed-parent publication increments
   made that live probe green. A later comparison exposed a file-blind commit
   hash because transactions called `Combined_Hash_Universe` directly; all
   deploy/status/audit/repair/debug-hash paths now use the config-aware
   preimage. The final live commit hash differed, deliberate published-file
   tampering produced running plus Unbound drift, `audit --fix` restored the
   exact bytes, and baseline restoration deleted both managed copies.
8. The BGP native increment used RED cases for parser/model exclusivity,
   canonical document preservation, exact generation, staged native
   validation, restricted-token handling, restart transitions, and drift
   repair before the focused suite and expanded 59-case production matrix
   went green. Independent review then identified unquoted `$` macro
   references as a way to synthesize restricted keywords; rejection is now
   part of the documented first-slice contract, with quoted/comment
   occurrences allowed. Final independent read-only release review passed
   with no security or logic findings.
9. BGP managed resources began RED on r1: a valid include was left unexpanded
   and all unmanaged-include generation controls failed until `Bgpd.Generate`
   used the shared expander. A second RED proved that lexer-based reconstruction
   changed unrelated escaped/comment bytes; raw-span splicing restored exact
   preservation. The focused suite now covers repeated and single-quoted
   references, missing resource-final LFs, canonical resource round-trips,
   malformed/unknown/nested/restricted/macro content, typed-mode tables,
   resource-only restarts, and expansion-cap rejection in model and generation.

## Validation limits

- **Raw languages:** no finite test can enumerate every arbitrary string
  accepted by pf, bgpd, or iked. Their raw lines are gated by native parsers;
  the matrix covers each documented injection position and representative
  valid construct classes.
- **BGP native subset:** `mode = "native"` carries a complete document but is
  not whole-`bgpd.conf(5)` support. Literal statement-start
  `include "{{resource:name}}"` directives (single quotes also accepted) are
  inlined from `[bgpd.resources]`; unknown, nested, malformed/non-initial,
  escaped, and unmanaged includes are rejected. Expanded text is capped at
  15 MiB and participates in the primary artifact hash and rollback. Native
  `md5sig`, `ipsec`, `socket`, and `dump` tokens outside comments/quoted
  strings remain rejected until secret/session handling and output/control
  paths are managed. Unquoted `$` macro references are rejected because
  expansion is deferred; expansion-sentinel bytes `0x01` and `0x02` are
  rejected everywhere because bgpd discards them before tokenization. Other
  quoted/comment occurrences are allowed. Inline ROA/ASPA and
  non-authenticated RTR remain expressible. `bgpd -n -f` is the staged syntax
  authority, not a hermetic check or a proof of policy/runtime behavior.
  RTR caches/sessions, rpki-client output, isakmpd state, MRT output, and
  other runtime dependencies are outside artifact drift coverage.
- **Unbound native resources:** managed `{{resource:name}}` includes are
  inlined into the primary artifact and capped at 15 MiB; nested includes and
  external include paths are deliberately rejected. Managed
  `{{file:name}}` content is staged for native validation, published through
  closed derived paths, hashed, verified, repaired, and removed when stale.
  It is deliberately non-secret because published files are root-owned `0644`.
  Other literal external filenames in native text (certificates, private keys,
  trust anchors, and similar paths) remain outside omnid's transactional
  staging/hash/rollback coverage. Native parser acceptance is not an attestation
  for those unmanaged resources.
- **Wireless hardware:** r1 has no physical radio. The audit verifies the
  exact `hostname.if` bytes, allowed modes against the native manual, and the
  existing netstart/artifact integration path. It does not claim a live WPA
  radio apply in this run.
- **Hardware-dependent values:** interface MTU/channel and similar settings
  can be syntactically valid but inappropriate for a particular device.
- **Raw semantics:** native parser acceptance is not a policy proof. Review
  `omnid diff` and test the actual service after every commit.

## Full regression evidence

Beyond the two new matrices, the audited build completed all of the following:

| Gate | Result |
|---|---|
| Real `./install.sh` on r1 | Passed; committed config and control-token hashes preserved; clean audit |
| r1 conformance battery | **26/26 suites**, `ALL-SUITES-GREEN` |
| Unbound native live apply | Disabled native candidate committed; stub-zone/AAAA artifact and `unbound-checkconf` verified; exact committed/artifact bytes restored and `audit --fix` clean |
| Unbound managed include live apply | Two-resource disabled candidate committed; quoted/unquoted expansion produced stub/forward zones with no `include:` left; native validation and exact restore passed |
| Unbound managed external-file live apply | Zone file published root:wheel `0644`; file-aware state hash differed from the file-blind hash; deliberate tampering caused running and Unbound drift; `audit --fix` repaired it; exact restore removed both managed copies |
| BGP native focused suite | Parser/model guards, canonical TOML preservation, exact renderer/staged-validation bytes, restricted-token controls, typed/native restart transitions, unchanged native convergence, and drift repair passed |
| BGP managed-resource live apply | Two enabled loopback/high-port variants expanded inline and passed `bgpd -n`; the resource-only commit replaced the bgpd PID set; deliberate tampering produced running+bgpd drift; `audit --fix` restored exact bytes; committed/artifact/token/PID baselines were restored |
| BGP native live apply | Enabled native commit used `AS 65001`, `router-id 127.0.0.1`, `fib-update no`, and `listen 127.0.0.1 port 11790`; a comment-only second commit replaced the bgpd PID set; deliberate artifact tampering produced running+bgpd drift; `audit --fix` restored exact bytes and `live == committed`; exact baseline/process/artifact restoration finished clean |
| Legacy differential parity | **77-line bgpd**, **3033-line TOML**, **31-line registry**, and **928-line transaction** outputs unchanged |
| Live integration | **399 PASS, 0 FAIL**, original committed hash restored |
| Host differential suites | **13/13 passed** |
| SPARK proof | **4,581 obligations, zero unproved**, 11 units, level 3, `-j16 --timeout=120` |
| Focused r1 security scripts | **18/18 passed** |
| Reliability fixtures | Source invariants, RPC, history, event, transaction, and rotation controls passed |
| Authenticated control | **26/26 checks** |
| Scoped ktrace | **4/4 checks**, zero production pledge violations |
| Man page | `mandoc -T lint` and ASCII render completed; only expected literal-section/off-target-reference style notices |
| Installed man lookup | `man omnid.conf` renders the new constraints without a stale-database warning |

The transaction differential initially caught two changed legacy error strings.
The validator was adjusted to preserve those old strings for the old
structural/upper-bound cases while emitting accurate new messages for the new
lower-bound/enum failures. The final 928-line transaction replay is identical;
no exception or weakened golden comparison was introduced.

## Restoration contract

The native matrix never commits. It requires a clean candidate/live baseline,
restores the committed candidate, removes test secrets, and checks the
committed hash and audit.

The live matrix snapshots `/var/omnid/committed.conf`, restores through
`omnid load` plus `omnid commit`, runs `omnid audit --fix`, removes test
secrets, and preserves empty wireless artifacts as managed-subset teardown
state (deleting them would invalidate the recorded state hash). It requires
the original committed SHA-256, `candidate differs: false`, and
`live == committed: true`. The shell wrapper supplies an independent
restore-on-failure path and bounded post-restore convergence check.
