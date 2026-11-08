# omnid

Transactional unified control plane for OpenBSD. One TOML file is the
entire box configuration; every apply is validate-then-atomic-apply,
health-verified, and auto-reverted (and the revert itself is verified)
if anything fails. See `DESIGN.md` for the architecture.

## Quick start (on the OpenBSD target, as root)

```sh
pkg_add rust
./install.sh            # builds release, installs /usr/local/sbin/omnidd
                         # + /usr/local/bin/omnid, writes /etc/rc.d/omnid,
                         # rcctl enable + start

# daily workflow
cat > /root/edge.toml <<'EOF'
[firewall]
rules = [
  "block all",
  "pass out keep state",
]
EOF
omnid load /root/edge.toml    # becomes the candidate
omnid diff                    # see what would change
omnid check                   # validate (pfctl -n), no changes
omnid commit --comment "initial edge ruleset"
omnid commit --confirm 5 --comment "risky change"   # auto-revert in 5s unless confirmed
omnid confirm                 # keep it
omnid status                  # committed / pending / live-vs-committed
omnid rollback 1              # revert one commit (verified)
omnid audit                   # drift report (hand edits to /etc/pf.conf or live pf)
omnid audit --fix             # regenerate + reload committed config
omnid history
```

## The guarantee

A commit either lands verified (marker table live, pf enabled) or the
system converges back to a *verified* known-good config — previous
config first, rescue default-deny+management as the bottom rung. The
commit-confirm deadline lives on-disk, so the revert fires even if your
SSH session or the daemon dies.

## Layout

- `/etc/omnid/omnid.conf` — the one canonical config (back this up)
- `/etc/pf.conf` — symlink to the managed artifact (created by
  install.sh); boot parity is unchanged, and the daemon never writes
  into `/etc`
- `/var/omnid/` — history, WAL, pending, state, socket, artifacts

## Tests

- `cargo test` — unit tests (model, store, diff, sys)
- `tests/integration.sh` — root integration suite on a live pf system;
  independently verifies via `pfctl` that every claim holds
