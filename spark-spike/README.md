# omnid SPARK spike

Empirical spike for `docs/SPARK-FEASIBILITY.md`: three SPARK packages
mirroring real omnid logic, proved with GNATprove 13.2.1 (Alire,
`gnat_native 13.2.1` toolchain, provers CVC5 / Z3 / Alt-Ergo).

## Layout

| File | Mirrors | Proves |
|------|---------|--------|
| `src/omnid-rollback.ad[sb]` | `src/txn.rs` rollback(n) target arithmetic (the v1.0.1 u64-wraparound panic class) | For the full u64 range: a successful rollback always lands exactly N recorded steps before Current — the v1.0.1 bug is unrepresentable. |
| `src/omnid-cidr.ad[sb]` | `src/model.rs` IP/prefix validation of operator-supplied TOML values | (Silver) `Parse_Octet` is total over all strings — empty, long, non-numeric, out-of-range input yields a decision, never a runtime error. (Gold-lite) `Contains` is pinned to a bit-level spec of prefix membership. |
| `src/omnid-ladder.ad[sb]` | `src/txn.rs` validate→apply→verify→commit ladder and its revert path | A commit is unreachable unless the run was verified (also forced by a type predicate: the "committed but unverified" state is unrepresentable), and a revert rung is reachable from every pre-commit phase (the v1.0.2 wedge class). |
| `counterexample/` | the v1.0.1 bug shape: unguarded `Current - Seq (N)` | Deliberately FAILS proof, with a generated counterexample (`Current = 2147483646` wraps `Target` to `Seq'Last`). Kept to demonstrate the tool catches the exact class of bug that slipped through to omnid v1.0.1. |

## Reproduce

```sh
sudo apt-get install -y gnat-13 gprbuild alire   # once (Ubuntu 26.x)
cd spark-spike
alr -n with gnatprove                            # first run downloads the binary
alr -n gnatprove --level=2 -j8                   # prove everything (≈2 s on 8 cores)
alr -n build                                     # it also compiles and links

# watch GNATprove reject the v1.0.1-shaped bug with a counterexample:
eval $(alr -n printenv)
gnatprove -P counterexample/ce.gpr --level=2 -j4
```

Last verified result (this spike, level 2, j8):

```
Run-time Checks         23   23 proved   0 unproved
Assertions               6    6 proved   0 unproved
Functional Contracts     6    6 proved   0 unproved
Total                   35   35 proved (100%)
```

## Notes for the omnid codebase

- Every package file must use GNAT dotted-name naming (`omnid-rollback.ads`
  holds `package Omnid.Rollback`), and `omnid.ads` (the parent) must exist.
- The `Rung` type's `Dynamic_Predicate` (Commit ⇒ Verified) is the pattern
  the real port would apply to history entries, pending-transaction state,
  and store records: make invalid states unrepresentable, then every
  function over the type inherits the invariant.
- Proof of the whole spike is ~2 s; expect proof time to grow with
  contract density, hence the recommended proof boundary (small, pure,
  full-input-domain functions), not whole-program proof.
