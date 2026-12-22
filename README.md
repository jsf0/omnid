# omnid

Omnid is a transactional configuration tool for OpenBSD routers. One TOML
file describes the desired state. Each change is validated, applied, and
verified before it is committed; if anything fails, omnid restores a verified
working configuration automatically.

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

Run the installer as root on the OpenBSD target:

```sh
./install.sh
```

The build uses the Ada/GNAT toolchain. The installer also installs or checks
`wireguard-tools`, which is needed to apply WireGuard secrets through files.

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
you do not confirm in time:

```sh
omnid commit --confirm 5 --comment "risky change"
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

- Nothing becomes live until validation and verification succeed.
- Failed applies and verifies trigger a verified revert ladder.
- Confirmation deadlines are stored on disk and survive SSH or daemon
  interruption.
- A watcher detects drift and can repair it from the committed configuration.
- Secret values are kept in root-only files under `/var/omnid/secrets/` and
  referenced by name, rather than embedded in the configuration or history.

## Documentation

- `DESIGN.md` — architecture and transaction guarantees
- `ada/README.md` — Ada runtime build and test guide
- `spark-core/README.md` — proved-core build and test guide
- `docs/CONTROL-PROTOCOL.md` — authenticated local control protocol
- `docs/IO-BOUNDARY.md` — privileged I/O boundary
- `docs/GOLDEN-ORACLES.md` — regression replay and provenance
- `man/` — operator and daemon manual pages

## Tests

Run the host core suites with Bash:

```sh
cd spark-core
for t in tests/run_*.sh; do
  bash "$t" || exit 1
done
```

On the OpenBSD target, run the target battery as root:

```sh
sh ada/tests/runall.sh
```

See the two component READMEs for prerequisites, individual suites, and
safety notes before running destructive target tests.
