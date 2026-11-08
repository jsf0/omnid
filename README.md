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

[interfaces.lo1]
ips = ["127.0.1.1/32"]
description = "services loopback"
create = true
up = true

[routing.static]
"10.99.0.0/24" = { gateway = "127.0.1.1" }
EOF
omnid load /root/edge.toml    # becomes the candidate
omnid diff                    # see what would change
omnid check                   # validate (pfctl -n, ifaces exist), no changes
omnid commit --comment "edge baseline"
omnid commit --confirm 5 --comment "risky change"   # auto-revert in 5s unless confirmed
omnid confirm                 # keep it
omnid status                  # committed / pending / live-vs-committed / drift
omnid rollback 1              # revert one commit (verified)
omnid audit                   # 4-layer drift report (pf file/running, ifaces, routes)
omnid audit --fix             # re-deploy the committed config
omnid history
# hand edits of /etc/pf.conf or /etc/omnid/omnid.conf are auto-reverted
# by the watcher within seconds; canonical hand edits are stashed to
# /var/omnid/quarantine/ and can be adopted via `omnid load <stash>`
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
