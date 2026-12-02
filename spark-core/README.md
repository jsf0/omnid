# omnid spark-core

Tier-1 SPARK core for omnid — the production follow-on to
`../spark-spike/` and `../docs/SPARK-FEASIBILITY.md`. Each module is a
faithful port of a pure omnid function, proved with GNATprove and
differentially tested against the verbatim Rust original.

## Status

| Module | Mirrors (v1.0.4 bd1694b) | Proof | Differential |
|---|---|---|---|
| `Omnid.Redact` | `txn.rs redact_secrets` (+ `text.lines()` semantics) | **149/149 checks (100%)**: AoRTE on all inputs, Gold functional contract on `Redact_Line` (output is either the line verbatim or prefix-through-first-'=' + `" ""<redacted>"""` — nothing else is possible), proved capacity bound, fail-closed overflow (`Out_Len = 0`) | **20/20** corpus byte-identical to Rust (`tests/run_diff.sh`) |

Next increments (see feasibility study §7): seq/rollback history bounds
(from `../spark-spike`), commit/revert ladder, `model.rs` validation,
state-hash preimage.

## Layout

- `src/omnid-redact.ad[sb]` — the proved core (SPARK_Mode).
- `src/omnid_core.adb` — CLI wrapper (plain Ada: file I/O is outside the
  proof boundary; byte-exact I/O via Direct_IO — Ada.Text_IO's line
  handling mangles byte-exact output, see lessons below).
- `tests/redact_ref.rs` — the Rust oracle: `redact_secrets` copied
  VERBATIM from `../src/txn.rs`. When the daemon's function changes,
  re-copy and re-run.
- `tests/corpus/` — adversarial inputs (CRLF, no-space forms, `_file`
  reference forms, diff markers, empty files, double-CR, trailing LF
  variants).
- `tests/run_diff.sh` — build both, compare byte-for-byte.

## Reproduce

```sh
alr -n with gnatprove        # first run downloads GNATprove
alr -n gnatprove --level=2 -j8
sh tests/run_diff.sh
```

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
