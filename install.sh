#!/bin/ksh
# omnid installer (run as root on the OpenBSD target)
set -e
cd "$(dirname "$0")"

# wg(8) (wireguard-tools) is omnid's ONE package dependency: it is the
# only file-based way to apply WireGuard private keys/PSKs (wg(8)
# reads them from 0600 files), keeping secrets out of ps(1)-visible
# argv. There is no wg(8) in the base system.
if ! [ -x /usr/local/bin/wg ]; then
    echo "wireguard-tools not found - installing (required: wg(8) applies"
    echo "WireGuard secrets via files so they never appear in ps(1) argv)"
    pkg_add wireguard-tools || {
        echo "ERROR: could not install wireguard-tools."
        echo "omnid requires it. On an offline box, pkg_add the wireguard-tools"
        echo "package (or build it from ports) and re-run this installer."
        exit 1
    }
fi

# v1.1.0: the proved SPARK core is a DEFAULT dependency. GNAT (Ada)
# is required to build: redact_secrets and the rollback-index bounds
# run in the GNATprove-proved core (spark-core/) linked via the C ABI.
# Proof state: spark-core/README.md (272/272 checks, 0 unproved).
if ! [ -x /usr/local/bin/gnatmake ]; then
    echo "ERROR: GNAT (Ada compiler) not found - required since v1.1.0."
    echo "The daemon ships its proved SPARK core by default; building"
    echo "it needs GNAT:"
    echo "  cd /usr/ports/lang/gcc/16 && env SUBPACKAGE=-ada make install"
    echo "(~20h on a small VM, unattended; see docs/SPARK-PORT-PLAN.md)"
    echo "Alternatively, build without the proved core (not recommended):"
    echo "  cargo build --release --workspace --no-default-features"
    exit 1
fi

# v0.8.0: DNSSEC root KSK trust anchor for [unbound] dnssec = true.
# unbound.conf(5): the RFC5011 anchor file is WRITTEN by the daemon on
# every probe — "the Unbound user must have write permission. Write
# permission to the file, but also to the directory it is in (to
# create a temporary file...)". So db/ and root.key are owned by
# _unbound, not left root-owned as a plain unbound-anchor run does
# (including the one /etc/rc.d/unbound performs — same root-owned
# result, which silently breaks RFC5011 updates on a stock box too).
if [ ! -f /var/unbound/db/root.key ]; then
    install -d -o _unbound -g _unbound -m 0755 /var/unbound/db
    if unbound-anchor -a /var/unbound/db/root.key; then
        echo "seeded DNSSEC root anchor (/var/unbound/db/root.key)"
    else
        echo "WARNING: unbound-anchor failed (offline box?); [unbound] dnssec"
        echo "commits will fail until this installer is re-run with network."
    fi
fi
# upgrade path: fix ownership of an existing anchor + directory
install -d -o _unbound -g _unbound -m 0755 /var/unbound/db 2>/dev/null
[ -f /var/unbound/db/root.key ] && chown _unbound:_unbound /var/unbound/db/root.key

# v1.0.3: --workspace — a bare `cargo build` in a root-package
# workspace builds ONLY the root package, leaving the gateway member
# stale (the r1 gateway silently ran its original v1.0.0 build for
# three releases).
cargo build --release --workspace
# v1.3.0: the composed plain-Ada shell is the default daemon + CLI.
# Keep the Rust pair as an explicit rollback/reference artifact, and keep
# one generation of the previously installed defaults for recovery.
sh ada/build_release_r1.sh
[ ! -f /usr/local/sbin/omnidd ] || \
    install -m 0755 /usr/local/sbin/omnidd /usr/local/sbin/omnidd.previous
[ ! -f /usr/local/bin/omnid ] || \
    install -m 0755 /usr/local/bin/omnid /usr/local/bin/omnid.previous
install -m 0755 target/release/omnidd /usr/local/sbin/omnidd-rust
install -m 0755 target/release/omnid  /usr/local/bin/omnid-rust
install -m 0755 ada/bin/omnidd-ada /usr/local/sbin/omnidd
install -m 0755 ada/bin/omnid-ada  /usr/local/bin/omnid
# v0.13.5: the gNMI northbound gateway (separate crate/process; NOT
# enabled by default — rcctl enable omnidgnmi when automation needs
# it). Localhost-only bind by default; remote access = SSH -L.
if [ -x target/release/omnid-gnmi ]; then
    install -m 0755 target/release/omnid-gnmi /usr/local/sbin/omnid-gnmi
    # v0.14.0 (pentest finding): the gateway REQUIRES a client token —
    # unauthenticated v0.13.5 let any local user push config (root-
    # equivalent bypass of the daemon's socket gates). Token lives in
    # a root-only 0600 file, never argv.
    if [ ! -f /var/omnid/gnmi-token ]; then
        (umask 077 && openssl rand -base64 32 > /var/omnid/gnmi-token)
        chmod 0600 /var/omnid/gnmi-token
        echo "generated gNMI gateway token at /var/omnid/gnmi-token (0600, root)"
    fi
    cat > /etc/rc.d/omnidgnmi <<'RC'
#!/bin/ksh

daemon="/usr/local/sbin/omnid-gnmi"
daemon_flags="--auth-file /var/omnid/gnmi-token"

. /etc/rc.d/rc.subr

rc_bg=YES
pexp="${daemon}.*"
rc_reload=NO

rc_cmd "$1"
RC
    chmod 0555 /etc/rc.d/omnidgnmi
    echo "installed omnid-gnmi (rcctl enable omnidgnmi to start at boot)"
fi

# Unprivileged user for the child process (privsep).
if ! id _omnid >/dev/null 2>&1; then
    useradd -c "omnid unprivileged child" -d /nonexistent -s /sbin/nologin _omnid
    echo "created _omnid user"
fi
chown -R _omnid:_omnid /var/omnid /etc/omnid 2>/dev/null || true

# dhcpd(8) requires the lease database to exist (the stock rc script's
# rc_pre touches it; we touch it here and the daemon re-asserts it on
# every start).
mkdir -p /var/db
touch /var/db/dhcpd.leases

# rc ordering: omnidd must converge the committed config BEFORE the
# base dhcpd and unbound start, so a boot never runs them against a
# stale artifact (BEFORE is honored by rcorder(8) even for base
# scripts).
cat > /etc/rc.d/omnid <<'EOF'
#!/bin/ksh

# BEFORE: dhcpd unbound

daemon="/usr/local/sbin/omnidd"

. /etc/rc.d/rc.subr

rc_bg=YES
pexp="${daemon}.*"
rc_reload=NO

rc_cmd "$1"
EOF
chmod 0555 /etc/rc.d/omnid

# Audit v0.9.1 I-4: 0750 on /var/omnid, artifacts and /etc/omnid so
# local users cannot list filenames (interface/peer names); every
# consumer opens as root or the owner. The daemon re-asserts these
# modes at startup (Store::ensure) — this covers first boot.
mkdir -p /var/omnid/artifacts /etc/omnid
chmod 0750 /var/omnid /var/omnid/artifacts /etc/omnid 2>/dev/null

# /etc/pf.conf becomes a symlink to the managed artifact: the daemon
# writes only inside /var/omnid (unveil-tight), and boot parity is
# preserved because rc loads /etc/pf.conf which follows the symlink.
mkdir -p /var/omnid/artifacts
if [ ! -f /var/omnid/artifacts/pf-boot.conf ]; then
    cp /etc/pf.conf /var/omnid/artifacts/pf-boot.conf
    chmod 0600 /var/omnid/artifacts/pf-boot.conf
    rm -f /etc/pf.conf
    ln -s /var/omnid/artifacts/pf-boot.conf /etc/pf.conf
    echo "seeded pf boot artifact; /etc/pf.conf -> /var/omnid/artifacts/pf-boot.conf"
fi

# Same pattern for dhcpd: /etc/dhcpd.conf symlinks to the managed
# artifact. The existing operator config (if any) seeds the artifact
# so a fresh install never changes behavior until a commit does.
if [ ! -f /var/omnid/artifacts/dhcpd.conf ]; then
    if [ -f /etc/dhcpd.conf ] && [ ! -L /etc/dhcpd.conf ]; then
        cp /etc/dhcpd.conf /var/omnid/artifacts/dhcpd.conf
        echo "seeded dhcpd artifact from existing /etc/dhcpd.conf"
    else
        printf '# GENERATED BY omnid -- DO NOT EDIT.\n' > /var/omnid/artifacts/dhcpd.conf
    fi
    chmod 0600 /var/omnid/artifacts/dhcpd.conf
    rm -f /etc/dhcpd.conf
    ln -s /var/omnid/artifacts/dhcpd.conf /etc/dhcpd.conf
    echo "/etc/dhcpd.conf -> /var/omnid/artifacts/dhcpd.conf"
fi

# Same pattern for unbound: /var/unbound/etc/unbound.conf symlinks to
# the managed artifact (the OpenBSD config path, inside unbound's
# chroot; unbound reads it pre-chroot, so the symlink works exactly
# like the pf one). The stock config seeds the artifact.
if [ ! -f /var/omnid/artifacts/unbound.conf ]; then
    if [ -f /var/unbound/etc/unbound.conf ] && [ ! -L /var/unbound/etc/unbound.conf ]; then
        cp /var/unbound/etc/unbound.conf /var/omnid/artifacts/unbound.conf
        echo "seeded unbound artifact from stock /var/unbound/etc/unbound.conf"
    else
        printf 'server:\n\tinterface: 127.0.0.1\n' > /var/omnid/artifacts/unbound.conf
    fi
    chmod 0600 /var/omnid/artifacts/unbound.conf
    rm -f /var/unbound/etc/unbound.conf
    ln -s /var/omnid/artifacts/unbound.conf /var/unbound/etc/unbound.conf
    echo "/var/unbound/etc/unbound.conf -> /var/omnid/artifacts/unbound.conf"
fi

# sysctl.conf: rc applies it (sysctl -f) before netstart, so a symlink
# to the managed artifact preserves boot parity from the first boot.
# The operator's existing file seeds the artifact.
if [ ! -f /var/omnid/artifacts/sysctl.conf ]; then
    if [ -f /etc/sysctl.conf ] && [ ! -L /etc/sysctl.conf ]; then
        cp /etc/sysctl.conf /var/omnid/artifacts/sysctl.conf
        echo "seeded sysctl artifact from existing /etc/sysctl.conf"
    else
        : > /var/omnid/artifacts/sysctl.conf
    fi
    chmod 0600 /var/omnid/artifacts/sysctl.conf
    rm -f /etc/sysctl.conf
    ln -s /var/omnid/artifacts/sysctl.conf /etc/sysctl.conf
    echo "/etc/sysctl.conf -> /var/omnid/artifacts/sysctl.conf"
fi

# dhcpleased.conf: read by dhcpleased at startup; symlink pattern (no
# daemon renames over it). Seeds from the operator's file.
if [ ! -f /var/omnid/artifacts/dhcpleased.conf ]; then
    if [ -f /etc/dhcpleased.conf ] && [ ! -L /etc/dhcpleased.conf ]; then
        cp /etc/dhcpleased.conf /var/omnid/artifacts/dhcpleased.conf
        echo "seeded dhcpleased artifact from existing /etc/dhcpleased.conf"
    else
        printf '# GENERATED BY omnid -- DO NOT EDIT.\n' > /var/omnid/artifacts/dhcpleased.conf
    fi
    chmod 0600 /var/omnid/artifacts/dhcpleased.conf
    rm -f /etc/dhcpleased.conf
    ln -s /var/omnid/artifacts/dhcpleased.conf /etc/dhcpleased.conf
    echo "/etc/dhcpleased.conf -> /var/omnid/artifacts/dhcpleased.conf"
fi

# resolv.conf: NOT symlinked — resolvd(8) regenerates it by renaming
# over the path, which would destroy a symlink; omnid's parent manages
# the file in place (name-matched file-level unveil). Save the
# operator's current resolv.conf as the restore seed instead.
if [ ! -f /var/omnid/artifacts/resolv.conf.seed ]; then
    if [ -f /etc/resolv.conf ]; then
        # v0.13.1: resolvd's learned entries (lines marked
        # '# resolvd:') are resolvd's own, not operator content —
        # they would be faithfully restored on every unmanaged-apply
        # and read by the resolver validate gate as "resolvd is
        # learning". Capture only the operator's lines.
        grep -v '# resolvd:' /etc/resolv.conf \
            > /var/omnid/artifacts/resolv.conf.seed 2>/dev/null \
            || cp /etc/resolv.conf /var/omnid/artifacts/resolv.conf.seed
        echo "saved resolv.conf restore seed (resolvd lines excluded)"
    else
        printf 'lookup file bind\n' > /var/omnid/artifacts/resolv.conf.seed
    fi
fi
# v0.13.2 (self-audit): idempotent mode normalization. A seed created
# by an older installer was observed 0644; /var/omnid is 0750 so world
# cannot reach it, but 0600 like every sibling is the contract — and
# the first-run guard above must not shield a stale mode.
chmod 0600 /var/omnid/artifacts/resolv.conf.seed /var/omnid/artifacts/resolv.conf 2>/dev/null || true
if [ ! -f /var/omnid/artifacts/resolv.conf ]; then
    cp /var/omnid/artifacts/resolv.conf.seed /var/omnid/artifacts/resolv.conf
    chmod 0600 /var/omnid/artifacts/resolv.conf
fi

# v0.7.2: wireless interfaces. /etc/hostname.<if> for every
# wireless-capable interface becomes a symlink to the managed
# artifact (the pf/dhcpd pattern). omnid writes the artifact
# ([interfaces.<if>.wireless]); netstart(8) applies it at boot --
# so the wpakey NEVER crosses omnid's runtime RPC surface or any
# process argv while the system is up (OpenBSD exposes argv to
# every local user via ps(1)). The operator's existing file seeds
# the artifact so a fresh install never changes behavior.
ifconfig -a 2>/dev/null | grep -o '^[a-z][a-z0-9]*:' | tr -d ':' | sort -u | while read -r _wif; do
    ifconfig "$_wif" 2>/dev/null | grep -q 'ieee80211:' || continue
    if [ ! -f /var/omnid/artifacts/hostname."$_wif" ]; then
        if [ -f /etc/hostname."$_wif" ] && [ ! -L /etc/hostname."$_wif" ]; then
            cp /etc/hostname."$_wif" /var/omnid/artifacts/hostname."$_wif"
            echo "seeded wireless artifact from existing /etc/hostname.$_wif"
        else
            : > /var/omnid/artifacts/hostname."$_wif"
        fi
        chmod 0600 /var/omnid/artifacts/hostname."$_wif"
        rm -f /etc/hostname."$_wif"
        ln -s /var/omnid/artifacts/hostname."$_wif" /etc/hostname."$_wif"
        echo "/etc/hostname.$_wif -> /var/omnid/artifacts/hostname.$_wif (wireless, boot-applied)"
    fi
done

# v0.10: bgpd. /etc/bgpd.conf becomes a symlink to the managed
# artifact (the pf pattern), and the chroot dir is pre-created —
# bgpd without it would silently degrade its own sandbox, and
# omnid's validate() fails closed on a missing dir.
mkdir -p /var/bgpd
chmod 711 /var/bgpd
if [ ! -f /var/omnid/artifacts/bgpd.conf ]; then
    if [ -f /etc/bgpd.conf ] && [ ! -L /etc/bgpd.conf ]; then
        cp /etc/bgpd.conf /var/omnid/artifacts/bgpd.conf
        echo "seeded bgpd artifact from existing /etc/bgpd.conf"
    else
        : > /var/omnid/artifacts/bgpd.conf
    fi
    chmod 0600 /var/omnid/artifacts/bgpd.conf
    rm -f /etc/bgpd.conf
    ln -s /var/omnid/artifacts/bgpd.conf /etc/bgpd.conf
    echo "/etc/bgpd.conf -> /var/omnid/artifacts/bgpd.conf"
fi

# v0.12: iked. /etc/iked.conf becomes a symlink to the managed
# artifact (the pf pattern). NOTE: the default config path is
# /etc/iked.conf — /etc/iked/ is the daemon's OWN directory (ca/,
# certs/, private/, pubkeys/) and is left to the operator.
if [ ! -f /var/omnid/artifacts/iked.conf ]; then
    if [ -f /etc/iked.conf ] && [ ! -L /etc/iked.conf ]; then
        cp /etc/iked.conf /var/omnid/artifacts/iked.conf
        echo "seeded iked artifact from existing /etc/iked.conf"
    else
        : > /var/omnid/artifacts/iked.conf
    fi
    chmod 0600 /var/omnid/artifacts/iked.conf
    rm -f /etc/iked.conf
    ln -s /var/omnid/artifacts/iked.conf /etc/iked.conf
    echo "/etc/iked.conf -> /var/omnid/artifacts/iked.conf"
fi

# v0.9.0: the managed secret store — 0600 files referenced by config
# (private_key_file / preshared_key_file / wpakey_file). Managed via
# `omnid secret set/ls/rm`; the child also ensures the directory.
mkdir -p /var/omnid/secrets
# v0.13: the structured event log (`omnid log`); owned by the child
# like everything under /var/omnid.
mkdir -p /var/omnid/log
chown _omnid:_omnid /var/omnid/log 2>/dev/null || true
chmod 700 /var/omnid/secrets

# v1.0.0: man pages (mdoc; installed to the standard base man dir).
# Pages are plain files — a fresh checkout that never builds still
# documents the box.
if [ -d man ]; then
    for _page in man/*; do
        _sec="${_page##*.}"
        case "$_sec" in
        1|2|3|4|5|6|7|8|9) ;;
        *) continue ;;
        esac
        install -d "/usr/local/man/man${_sec}"
        install -m 0444 "$_page" "/usr/local/man/man${_sec}/$(basename "$_page")"
    done
    echo "installed man pages: omnid(8), omnidd(8), omnid.conf(5), omnid-gnmi(8)"
fi

rcctl enable omnid
rcctl restart omnid 2>/dev/null || true
echo "installed: Ada omnidd daemon + omnid client (Rust rollback pair: *-rust; previous defaults: *.previous)"
echo "start with: omnid status"
