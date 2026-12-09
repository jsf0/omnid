# omnid spark-core

Tier-1 SPARK core for omnid — the production follow-on to
`../spark-spike/` and `../docs/SPARK-FEASIBILITY.md`. Each module is a
faithful port of a pure omnid function, proved with GNATprove and
differentially tested against the verbatim Rust original.

## Status

| Module | Mirrors (v1.0.4 bd1694b) | Proof | Differential |
|---|---|---|---|
| `Omnid.Redact` | `txn.rs redact_secrets` (+ `text.lines()` semantics) — **v2.0 (L3)**: classification by parsed KEY TOKEN, so `private_key=x` (no space) and tab forms are redacted too; v1.x passed them verbatim | AoRTE on all inputs, Gold functional contract on `Redact_Line`, proved capacity bound, fail-closed overflow | **19 parity + 2 L3 divergences** vs verbatim Rust, goldens checked in (`tests/run_diff.sh`) |
| `Omnid.History` | `txn.rs:457-460` rollback-index bounds (the v1.0.1 u64-wrap panic class, fixed form) | Gold: the `Ok` result is exactly `len-1-n` and in bounds; the reject branch is exactly `n >= len`. The wrap is unrepresentable for every `(len, n)` | **87/87** vs the verbatim fixed Rust logic, incl. `2^63-1`, `2^63`, `u64::MAX` (`tests/run_rbidx.sh`) |
| `Omnid.Capi` + `libsparkcore.gpr` | the Tier-1/Tier-2 boundary (C ABI): `omnid_redact`, `omnid_rollback_index`, and the nine W1(b) validator exports (`omnid_valid_mac`, `omnid_valid_hostname`, `omnid_parse_endpoint`, `omnid_valid_md5_password`, `omnid_valid_secret_name`, `omnid_valid_secret_path`, `omnid_valid_wg_iface_name`, `omnid_valid_pf_table_entry`, `omnid_valid_pf_net`) — tri-state protocol: 1 = proved accept, 0 = proved reject (FINAL; the shell renders error text), -1 = outside the proved domain (the daemon's retained Rust reference runs) | plain Ada — unproven by design (address arithmetic, buffer overlays) | **Rust→C-ABI→SPARK chain byte-exact** over the redact corpus + rollback probes + the FULL 158-case valid corpus incl. the 5 L1 divergences (`tests/run_cabi.sh`, 19+6+158) |
| `Omnid.Ladder` | `txn.rs` validate→apply→verify→commit ladder + revert path (productionized from `../spark-spike`) | commit unreachable unless verified (also by type predicate: "committed but unverified" unrepresentable); revert reachable from every pre-commit phase (v1.0.2 wedge class) | proofs only — this is a spec-level model; no Rust oracle exists by design |
| `Omnid.Net` | `model.rs` IPv4/CIDR slice: `parse_ipv4` (580), `parse_addr_prefix` (567), `ip_in_prefix` (926, the v0.10.2 kernel-verified match), plus the std-Ipv6Addr leaf (model.rs `parse_ipv6` (620) = the std `read_ipv6_addr` slot machine mirrored exactly — head slots, the single `::`, the tail with its 7-k slot limit, terminal v4 quads needing two slots, whole-input consumption; VALIDATION-ONLY: the decision, no typed v6 value consumer exists) and `valid_ip46` (625) — **under the v2.0 strict grammar (plan §1.5 L1)**: digits-only integers, no `+` forms, canonical plen (v1.x Rust accepted `+1.2.3.4`, `+05`, `/024` — all now REJECTED by design) | **Functional Gold (L2 upgrade)**: `Ok = Grammar` exactly on octets/plens with positional value formulas; LAYOUT contracts on the quad/prefix parsers — an existential over the (provably unique) dot/slash positions with the compositional `Quad_At` fold — so `Omnid.Model` can prove the canonical round trip; definitional Gold on the mask semantics. For the v6 leaf, **soundness Gold**: `Parse_Ipv6` Ok ⇒ `Ipv6_Accept` — the exact declarative std accept language (Grammar-style hex groups, strict-octet v4 tails, the slot-count law as colon covers); the completeness half is carried by the differential against the VERBATIM std parser — the strongest available oracle — and recorded as future Gold (the Sha256 marker-witness precedent; see the spec comments) | **73/73** vs verbatim `model.rs` — 65 byte-identical + **8 asserted L1 divergences** (`check_diverge` proves v2.0 is stricter where intended) (`tests/run_net.sh`) |
| `Omnid.Model` | the typed normalized model, slice 1 (liberty L2): canonical images + key normalization for the address leaves, plus the typed Mac and Endpoint leaves (Parse_Mac/Image_Mac/Normalize_Mac, Parse_Endpoint/Image_Endpoint/Normalize_Endpoint — per-position char formulas + small-context transfer lemmas; the flat Endpoint_Result shape), plus the WireGuard TOML semantics (per-peer: Valid_Wg_Key / Valid_Peer_Desc / Peer_Ok; section: Wg_Section_Ok / No_Dup_Peer_Keys — wgN name grammar, interfaces-section presence, private-key exactly-one-of, self-peer vs the X25519-derived key, listen-port range, duplicate-free keys — vs the verbatim peer_ref oracle incl. the real X25519), the DHCP host-reservation composite (Valid_Host_Name / Host_Ok with In_Some_Subnet via the proved ip_in_prefix / No_Dup_Host_Macs / No_Dup_Host_Addrs vs the verbatim host_ref oracle), and the DHCP subnet composite ([dhcpd.subnets]: Valid_Shared_Network_Name, Subnet_Ok — the strict key parse, optional router INSIDE the subnet, per-subnet dns, the range absent-or-two-inside-and-ordered, Max_Sub_Dns = 8 recorded bound, vs the verbatim subnet_ref oracle), and the [dhcpd] header composite (Valid_Listen_Iface `[a-z0-9]{1,15}`, Valid_Domain — 1..128 graphic ASCII minus `" ' \` (the dhcpd.conf injection class), Dhcpd_Ok — the enabled gate on listen/subnets presence, global dns via the strict Parse_Ipv4, and the lease-time rule firing ONLY when BOTH times are set over a mod 2**64 Lease_T; Max_Dhcpd_Listen = 16 / Max_Dhcpd_Dns = 8 recorded bounds, vs the verbatim dhcpd_ref oracle), and the [unbound] composite (Valid_Fqdn — the static-A name grammar with UPPERCASE legal and 2-labels == contains-a-dot; Valid_Forwarder — "ip"/"ip#tls-name" with the skolem-free for-all-# split and the tls_upstream fence, the v0.8.0 silent-MITM-downgrade class; Unbound_Ok — the enabled gate, the 'lo' special case, strict access prefixes; Max_Ub_Listen/Access = 16 / Max_Ub_Fw = 8 / Max_Ub_Records = 128 recorded bounds, vs the verbatim unbound_ref oracle), and the [bgpd] header + networks + raw-policy slice (Valid_Raw_Line — the raw_line_lexeme discipline with the md5sig ban, 1..512 printable-ASCII-or-space lines; First_Token_Is — the skolem-free first-token equality; rules headed allow|deny|match; defines free of the typed-owned first tokens; router_id strict IPv4 + nonzero local_as + strict prefixes; Max_Bgpd_Networks/Defines/Rules = 64/32/64 recorded bounds), and the [bgpd] neighbors composite (Neighbor_Ok / No_Dup_Remotes, model.rs @ 1418-1482: remotes via the std-Ipv6Addr leaf (Omnid.Net.Valid_Ip46), nonzero remote_as, duplicate-free remotes (the BTreeSet insert), the description lexeme, exactly-one-of TCP-MD5 key/password via Valid_Secret_Path, multihop 1..255, local_address via Valid_Ip46, the cluster_id route-reflector gate, and the raw neighbor extras with their ownership tokens; Max_Bgpd_Neighbors/Nbr_Extra = 32/32 recorded bounds — the [bgpd] TOML semantics are now closed END TO END, vs the verbatim bgpd_ref oracle) — kills the `model.rs:1400` `unwrap_or(0)` re-parse class and the BTreeMap alias-key class | **Gold**: ROUND TRIP `Parse (Image (V)) = V` for every value (octets, quads, prefixes); COLLAPSE — `Normalize` is a function of the parsed value only; IDEMPOTENCE — `Normalize (Normalize (S)) = Normalize (S)` | **457/457** vs verbatim `model.rs` parsers + the std-canonical dotted quad — images, normalizations, L1 divergences, and fixed points (`tests/run_model.sh`); **166/166** for the [dhcpd] header composite vs the verbatim `dhcpd_ref` oracle (`tests/run_dhcpd.sh`, incl. 4 asserted divergences: the 17-listen / 9-dns recorded bounds and the `+`-octet strict-grammar dns); **210/210** for the [unbound] composite vs the verbatim `unbound_ref` oracle (`tests/run_unbound.sh`: ~60 semantics edges incl. the 'lo' case, the tls_upstream fence and second-'#'/empty-part splits, + 150 seeded random sweeps + 4 recorded-bound divergences + 5 L1 `+`-form divergences; 212/212 after the else-less-if vacuity fix, now with explicit empty-name/address cases); **494/494** for the [bgpd] composite vs the verbatim `bgpd_ref` oracle (`tests/run_bgpd.sh`: lexeme/token edges, the md5sig ban, owned-token defines, u32 local_as parity, + 110 seeded raw-line/prefix randoms; the vip6 suite — ~60 hand-traced std accept-language edges (compression counts, v4 tails, leading-zero policy, triple-colon and dual-:: forms, scope zones), + 150 seeded randoms over the v6 alphabet + structured mutations of valid forms; vip46 incl. the `+`-form divergences; the neighbors suite — remote/remote_as/dup/desc/md5/multihop/local_address/cluster/extras field rules + 4 recorded-bound + 5 L1 divergences) |
| `Omnid.Valid` | the `model.rs` validation remainder (W1(b)): `valid_mac` (554, accept+normalize), `valid_hostname` (636), `parse_endpoint` (612, rsplit-at-last-colon; L1 strict port grammar — v1.x took `+5`/`05`, goldens pin it), `valid_md5_password` (803), `valid_secret_name` (832), `valid_secret_path` (850), `valid_wg_iface_name` (935), `valid_pf_table_entry` (949), `valid_pf_net` (965) — the audit-M7 charset disciplines and the secret-path fence (the v1.0.2 traversal class) — **LIVE in the daemon since v1.2.0** (model.rs dispatches through the Capi tri-state exports; proved reject is final, error text rendered by the retained Rust reference) | **Gold**: every acceptor's Post is the EXACT accept language as a total quantified predicate, `Ok = Predicate` both directions (hostname via a pointwise label grammar + a 64-window "no label > 63" quantifier; MAC via the fixed 17-byte layout + the canonical lowercase image).  Decision boundary only — error-text rendering stays in the shell by design | **158/158** vs the verbatim originals (`tests/run_valid.sh`), incl. **5 asserted L1 divergences** (endpoint ports/hosts); the same 158 through the C ABI (`tests/run_cabi.sh`) |
| `Omnid.Sha256` | the state-hash slice (W1): SHA-256 (FIPS 180-4 K/IV tables, padding, the 64-round compression, the 64-char lowercase hex render — `sys.rs sha256_hex`'s contract, the hash behind state hashes, blob SHAs and drift detection) and the `pf.rs state_hash` marker filter (`omnid_m_` lines dropped; Rust `.lines()` semantics mirrored exactly: a final LF-less line gains one, one trailing CR of a CRLF terminator is stripped) | **Gold**: the FIPS 180-4 padding shape (msg ‖ 0x80 ‖ zeros ‖ BE64 bit length, total ≡ 0 mod 64) and the hex render (flat 64-element aggregate, per-position digit formulas, constant divisors) are machine-checked Posts; every op is modular (total — zero overflow VCs by construction); the filter's output-length bound (`Out_Len <= Raw'Length + 1`) proved with the Pending-accounting invariant. FIPS round conformance and marker-freedom are carried by the DIFFERENTIAL: a Merkle-Damgård-fold Gold is unusable under GNATprove 13.2's recursive-spec limitation (pitfall 21), and the per-window no-marker existential witness resisted three proof restructurings (recorded as future Gold — the spec comments state this honestly) | **222/222** vs NIST KAT goldens checked THREE ways (SPARK = golden = system `sha256sum`: empty/`abc`/56-char/million-`a`) + the verbatim `sha256_ref` oracle (the pf.rs filter chain extracted verbatim; the hash step delegated to sha256sum, itself KAT-pinned) — byte-length sweep 0..135, all-NUL/0x80 transparency, the `.lines()` CRLF edge set, the marker near-miss/split-across-lines forms, the transaction-independence property (marker-bearing ruleset ≡ marker-stripped control), a 1000-line ruleset, and the 1 MiB recorded bound with just-at/just-over divergences (`tests/run_sha256.sh`) |
| `Omnid.Auth` | `gateway/src/main.rs` ct_eq + the v0.14.0 mandatory-token auth (Bearer form, omnid+password form) | **the v0.14.0 CRITICAL as a theorem**: `Handle_Request` — if the response is Denied, Committed state is bit-for-bit unchanged, for every credential/token/payload. Ct_Equal pinned functionally to bytewise equality while keeping the constant-time loop shape (OR-accumulate, no early exit on content) | **35/35** cteq differential vs verbatim gateway `ct_eq` (`tests/run_auth.sh`) |
| `Omnid.Control` | W5.1 fixed-text control request grammar + W5.2 byte-identical field accessors — NEW protocol, no Rust predecessor; all existing CLI operation shapes, netstring-framed raw payloads, strict integers/flags, and per-request `Omnid.Auth` authentication | **Silver**: bounded total parsing, no runtime errors on bounded inputs; parser spans, byte-identity field extraction, and `Accepted ⇒ known operation` machine-checked. Denial is pure and cannot dispatch | **174/174** specification goldens incl. every verb shape, field access, malformed frames, token/secret/`u64` boundaries, and 128 deterministic arbitrary-byte inputs (`tests/run_control.sh`); CLI-over-UDS differential is W5.2 |

Whole-core proof state: **4518/4518 checks, 0 unproved** (gnatprove
level 3, --timeout=120 gate, 177 subprograms across 10 units — includes
the W5.2 `Omnid.Control` field accessors and W5.1 parser/authentication
core, the std-Ipv6Addr leaf and the [bgpd] neighbors composite, W1(a)
complete;
level 2 covers
everything EXCEPT the
Net/Model/Valid layout-witness, concat-axiom and window-quantifier
checks; run `alr -n gnatprove --level=3 -j16 --timeout=120` for the
full gate).

Where a module deliberately diverges from v1.x Rust (pre-deployment
liberties, plan §1.5), the oracle becomes the REFERENCE POINT, not the
contract: `check_diverge` asserts the divergence instead of parity.

W5.3 is **COMPLETE**: installer/service integration and live control-interface
deployment/pentest are verified on r1, including a cold boot. Streaming follow
is a separate, unstarted design and is not implied by the completed listener.
W6.1 then made the production installer and installed target Rust-free; the
Rust/Cargo trees in this repository are now unshipped oracle/test inputs only.

## Layout

- `src/omnid-redact.ad[sb]` — the proved core (SPARK_Mode).
- `src/omnid_core.adb` — CLI wrapper (plain Ada: file I/O is outside the
  proof boundary; byte-exact I/O via Direct_IO — Ada.Text_IO's line
  handling mangles byte-exact output, see lessons below).
- `tests/redact_ref.rs` — the Rust oracle: `redact_secrets` copied
  VERBATIM from `../src/txn.rs`. When the daemon's function changes,
  re-copy and re-run.
- `tests/corpus/` — adversarial parity inputs (CRLF, `_file` reference
  forms, diff markers, empty files, double-CR, trailing LF variants).
- `tests/corpus-diverge/` + `tests/expected/` — v2.0 liberty cases:
  inputs whose v2 behavior intentionally differs from v1.x Rust, with
  checked-in golden outputs (the v2 spec) asserted to DIFFER from the
  verbatim oracle.
- `tests/run_diff.sh` — build both, compare byte-for-byte.

## Reproduce

```sh
alr -n with gnatprove        # first run downloads GNATprove
alr -n gnatprove --level=3 -j16 --timeout=120  # 4518/4518, 0 unproved
alr -n build                      # CLI harness
sh tests/run_diff.sh              # 19 parity + 2 L3 golden divergences
sh tests/run_rbidx.sh             # 87/87 rollback differential
sh tests/run_auth.sh              # 35/35 ct_eq differential
sh tests/run_net.sh               # 73/73 IPv4/CIDR differential
sh tests/run_cabi.sh              # Rust→C-ABI→SPARK interop gate
sh tests/run_control.sh           # 174/174 W5.1+W5.2 control goldens
```

NOTE: gnatprove analyzes the main's closure — every core package must
be `with`ed (and referenced) in `src/omnid_core.adb` (see the closure
anchors) or it is silently not analyzed.

## Rust → C ABI → SPARK: what linking actually takes (measured)

`tests/run_cabi.sh` links a Rust main against `lib/libsparkcore.a` +
the GNAT runtime. Working recipe, after hitting every one of these:

1. Build the core as a static library with **`-fPIC`** — Rust links
   PIE by default; non-PIC objects cannot be pulled into the link.
2. **`Library_Auto_Init` is a no-op here** (the archive gets no init
   symbols). Use the manual binder flow: `gnatbind -n -o
   b_sparkcore.adb lib/omnid-capi.ali`, compile the binder unit with
   the **toolchain** gcc (system gcc has no Ada) **with -fPIC**, and
   call `adainit()` from the Rust main first (`adafinal()` at exit).
   Without it the first call segfaults — the secondary stack is
   never initialized.
3. `gnatbind -o` requires a bare filename (no directory separator)
   and emits an `.adb` (Ada) binder unit, not C.
4. Link order is explicit: binder object, then `-l:libsparkcore.a`,
   then the GNAT runtime **dynamic** (`-l:libgnat-13.so` + rpath) —
   static libgnat is non-PIC and cannot enter a PIE link.
5. GNAT 13 has no `Interfaces.C.Extensions.uint64_t`; use
   `Interfaces.C.unsigned_long_long` (same C ABI on LP64).

## Lessons captured during this port (all live hits)

1. **GNATprove caught a real crash bug the corpus alone would have
   "found" only at runtime**: declaring `RL : String := ""` fixes the
   object's actual subtype to a null string; every later assignment of
   a non-empty result is a `Constraint_Error`. The prover flagged the
   length check statically. (Pattern: create function results in a
   `declare` block, not a pre-initialized variable.)
2. **Ada allows "gap nulls"** (`String (5..1)`), so `'First <= 'Last + 1`
   and `'Last >= 0` are NOT provable without a no-gap precondition
   (`'Last >= 'First - 1`). Add it to every helper's Pre.
3. **Array equality does not hand the prover length facts** — a
   postcondition `Result = L` does not let callers conclude
   `Result'Length = L'Length`. State length conjuncts explicitly in
   both branches of conditional posts.
4. **`Ada.Text_IO` is not byte-exact** (its line handling can emit
   extra terminators); use `Direct_IO`/`Stream_IO` for byte-for-byte
   file output — the differential corpus caught this immediately
   (every output file +1 byte).
5. String-bound preconditions need BOTH `'Length` and `'Last` forms —
   GNATprove does not derive one from the other at contract sites.
