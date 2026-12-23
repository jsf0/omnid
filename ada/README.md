# omnid Ada runtime

This directory contains the production Ada daemon, CLI, authenticated control
listener, syscall and privilege-separation layers, datastore, watcher, and
network adapters. The proved `spark-core` packages are called in-language;
there is no separate foreign-main bridge.

## Build

Python 3 and GNAT 16 are required. From the repository root on the OpenBSD
target:

```sh
sh ada/build_release_r1.sh
```

For the development build driver, use:

```sh
cd ada
sh build_r1.sh
```

The production installer runs the release driver and installs the daemon, CLI,
and control listener.

## Tests

From the repository root, run the 30-suite target battery as root on OpenBSD:

```sh
sh ada/tests/runall.sh
```

The focused regression suite is also part of that battery:

```sh
sh ada/tests/run_regressions.sh
```

On non-OpenBSD hosts, the focused suite runs portable Python/source and pure
Ada checks and skips only the OpenBSD runtime probes. Individual suites are
under `ada/tests/`. Read each driver before running it: some target tests
create fixtures, change services, or exercise live kernel state. The golden
replay format and provenance are described in `../docs/GOLDEN-ORACLES.md`.

## Layout

- `src/` — production Ada units
- `tests/` — target harnesses, fixtures, and golden data
- `build_*.sh` — build drivers
- `bin/`, `obj/` — generated build outputs
