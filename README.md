# omnid

Omnid is a transactional configuration tool for OpenBSD routers. One TOML
file describes the desired state. Each change is validated, applied, and
verified before it is committed; if anything fails, omnid restores a verified
working configuration automatically.

Source: https://github.com/jsf0/omnid

## What it manages

- Firewall rules and NAT
- Interfaces, addresses, routes, and wireless links
- WireGuard tunnels and peers
- DHCP server configuration and reservations
- DNS forwarding, DNSSEC, and local records with Unbound
- BGP and IKEv2 with their native OpenBSD daemons
- Kernel sysctls and the box resolver
- A managed secret store for keys and passwords

## Install

The release validation target is OpenBSD 8.0 on amd64 with GNAT 16. Run the
installer as root on the target:

```sh
./install.sh
```

Prerequisites are GNAT 16, Python 3, and `wireguard-tools` (`wg(8)`). The
installer installs Python 3 and `wireguard-tools` when they are missing; GNAT
must be installed first. Python is required by the anchor, history-retention,
build, and control-client tools.

If `unbound-anchor` cannot create the DNSSEC root anchor, installation stops
with an error. For an explicitly offline installation, set
`OMNID_ALLOW_OFFLINE_ANCHOR=1`; the installer then continues with a warning
and DNSSEC commits will fail until an anchor is installed.

The installer preserves the previous `/var/omnid` and `/etc/omnid` trees as
`.install-backup.<pid>` directories for rollback. Review them after a
successful upgrade and remove old backups when they are no longer needed.

## Quick start

Create a configuration, for example `/root/edge.toml`:

```toml
[firewall]
rules = [
  "block all",
  "pass out keep state",
]

[interfaces.lo1]
ips = ["127.0.1.1/32"]
create = true
up = true

[routing.static]
"10.99.0.0/24" = { gateway = "127.0.1.1" }

[sysctl]
"net.inet.ip.forwarding" = "1"
```

Then review and apply it:

```sh
omnid load /root/edge.toml
omnid diff
omnid check
omnid commit --comment "edge baseline"
omnid status
```

For a risky change, arm a confirmation timer. Omnid reverts automatically if
you do not confirm within 120 seconds:

```sh
omnid commit --confirm 120 --comment "risky change"
omnid confirm
```

## Everyday operations

```sh
omnid status          # committed, pending, live, and drift state
omnid audit           # report configuration drift
omnid audit --fix     # restore the committed configuration
omnid rollback 1      # return to the previous committed configuration
omnid history         # inspect committed configuration history
omnid log             # read structured operational events
```

The canonical configuration is `/etc/omnid/omnid.conf`. Generated artifacts,
history, secrets, and runtime state live under `/var/omnid/` and the other
paths described in `DESIGN.md`.

## Safety model

- Changes are validated before apply and verified afterward; only a verified
  transaction is committed.
- Failed applies and verifies trigger a verified revert ladder.
- Confirmation deadlines are stored on disk and survive SSH or daemon
  interruption.
- A watcher detects drift and can repair it from the committed configuration.
- The managed secret store is preferred: secret values live in root-only
  files under `/var/omnid/secrets/` and are referenced by name. Legacy/native
  embedded keys and native credential files remain supported for
  compatibility, but new configurations should prefer the secret store.

## Documentation

- `DESIGN.md` — architecture and transaction guarantees
- `ada/README.md` — Ada runtime build and test guide
- `spark-core/README.md` — proved-core build and test guide
- `docs/CONTROL-PROTOCOL.md` — authenticated local control protocol
- `docs/IO-BOUNDARY.md` — privileged I/O boundary
- `docs/GOLDEN-ORACLES.md` — regression replay and provenance
- `man/` — operator and daemon manual pages
- `LICENSE` — MIT license

## Tests

Run the proved-core host suites with Bash:

```sh
cd spark-core
for t in tests/run_*.sh; do
  bash "$t" || exit 1
done
```

The Ada target battery contains 30 suites. Run it as root on OpenBSD:

```sh
sh ada/tests/runall.sh
```

A focused regression suite is also available:

```sh
sh ada/tests/run_regressions.sh
```

On non-OpenBSD hosts, that focused suite runs the portable Python/source and
pure Ada checks and explicitly skips the OpenBSD runtime probes. See the
component READMEs for prerequisites, individual suites, and safety notes
before running destructive target tests.
