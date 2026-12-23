#!/bin/ksh
# omnid installer (run as root on the OpenBSD target)
set -e

# Artifact seeds are written by root below a child-writable tree. Never follow
# a planted symlink or open a planted FIFO: unlink those directory entries so
# the seed logic below creates a regular file. Directories still fail closed.
prepare_artifact_path() {
    if [ -L "$1" ] || { [ -e "$1" ] && [ ! -f "$1" ]; }; then
        rm -f -- "$1"
    fi
}

cd "$(dirname "$0")"
. ./install-tree.sh

# Python 3 is required by the anchor, history-retention, build, and
# control-client tools. OpenBSD base does not provide it.
if ! command -v python3 >/dev/null 2>&1; then
    echo "Python 3 not found - installing (required by omnid tooling)"
    pkg_add python || {
        echo "ERROR: could not install Python 3."
        echo "On an offline box, pkg_add python and re-run this installer."
        exit 1
    }
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: Python 3 is required but is not available in PATH."
    exit 1
fi

# wg(8) (wireguard-tools) is the other package dependency: it is the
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

# GNAT is the only compiler used by the production installer:
# daemon, CLI, control listener, and the proved SPARK core are all Ada.
if ! [ -x /usr/local/bin/gnatmake ]; then
    echo "ERROR: GNAT (Ada compiler) not found - required to build omnid."
    echo "The all-Ada daemon and its proved SPARK core need GNAT:"
    echo "  cd /usr/ports/lang/gcc/16 && env SUBPACKAGE=-ada make install"
    echo "(~20h on a small VM, unattended)"
    exit 1
fi

# v0.8.0: DNSSEC root KSK trust anchor for [unbound] dnssec = true.
# unbound.conf(5): the RFC5011 anchor file is WRITTEN by the daemon on
# every probe, so db/ and root.key must be _unbound-owned.  That also makes
# db/ an untrusted boundary: never path-chown an inode selected there.
# The helper rejects hardlinked/non-regular sources and atomically installs
# a fresh service-owned inode from the root-owned /var/unbound parent.
for _anchor_dir in /var/unbound /var/unbound/db; do
    if [ -L "$_anchor_dir" ] || \
       { [ -e "$_anchor_dir" ] && [ ! -d "$_anchor_dir" ]; }; then
        echo "ERROR: $_anchor_dir must be a real directory, not a symlink."
        exit 1
    fi
done
install -d -o _unbound -g _unbound -m 0755 /var/unbound/db
python3 tools/install_unbound_anchor.py /var/unbound/db/root.key _unbound

# The daemon, CLI, and control listener are all-Ada. Keep one
# generation of the previously installed Ada defaults for recovery; legacy
# rollback binaries are no longer built or installed. The root-only history
# retention administrator uses the Python runtime already required here.
_history_admin_previous=0
sh ada/build_release_r1.sh
[ ! -f /usr/local/sbin/omnidd ] || \
    install -m 0755 /usr/local/sbin/omnidd /usr/local/sbin/omnidd.previous
[ ! -f /usr/local/bin/omnid ] || \
    install -m 0755 /usr/local/bin/omnid /usr/local/bin/omnid.previous
[ ! -f /usr/local/sbin/omnid_control ] || \
    install -m 0755 /usr/local/sbin/omnid_control /usr/local/sbin/omnid_control.previous
install -m 0755 ada/bin/omnidd-ada /usr/local/sbin/omnidd
install -m 0755 ada/bin/omnid-ada  /usr/local/bin/omnid
install -m 0755 ada/bin/omnid-control-ada /usr/local/sbin/omnid_control
install -d -o root -g wheel -m 0755 /usr/local/libexec/omnid
if [ -f /usr/local/libexec/omnid/history-retention ]; then
    install -m 0755 /usr/local/libexec/omnid/history-retention \
        /usr/local/libexec/omnid/history-retention.previous
    _history_admin_previous=1
fi
install -o root -g wheel -m 0755 tools/history_retention.py \
    /usr/local/libexec/omnid/history-retention

_install_work=''
rollback_on_exit() {
    _rc=$?
    if [ "$_rc" != 0 ]; then
        echo "ERROR: installation failed; restoring previous Ada binaries" >&2
        [ ! -f /usr/local/sbin/omnidd.previous ] || \
            install -m 0755 /usr/local/sbin/omnidd.previous /usr/local/sbin/omnidd
        [ ! -f /usr/local/bin/omnid.previous ] || \
            install -m 0755 /usr/local/bin/omnid.previous /usr/local/bin/omnid
        [ ! -f /usr/local/sbin/omnid_control.previous ] || \
            install -m 0755 /usr/local/sbin/omnid_control.previous /usr/local/sbin/omnid_control
        if [ "$_history_admin_previous" = 1 ]; then
            install -m 0755 /usr/local/libexec/omnid/history-retention.previous \
                /usr/local/libexec/omnid/history-retention
        else
            rm -f /usr/local/libexec/omnid/history-retention
        fi
        rcctl restart omnid 2>/dev/null || true
        rcctl restart omnid_control 2>/dev/null || true
    fi
    [ -z "$_install_work" ] || rm -rf -- "$_install_work"
}
trap rollback_on_exit EXIT
mkdir -p /var/omnid
_install_work=$(mktemp -d /tmp/omnid-install.XXXXXX)
chmod 0700 "$_install_work"

# Retire the legacy rollback pair and the gNMI gateway from the
# target, including upgrades where an older installer enabled the gateway.
# Native SSH + omnid_control is the replacement automation path.
rcctl disable omnidgnmi 2>/dev/null || true
rcctl stop omnidgnmi 2>/dev/null || true
rm -f /usr/local/sbin/omnidd-rust /usr/local/bin/omnid-rust \
      /usr/local/sbin/omnid-gnmi /etc/rc.d/omnidgnmi \
      /usr/local/man/man8/omnid-gnmi.8 /var/omnid/gnmi-token

# Unprivileged user for the child process (privsep).
if ! id _omnid >/dev/null 2>&1; then
    useradd -c "omnid unprivileged child" -d /nonexistent -s /sbin/nologin _omnid
    echo "created _omnid user"
fi
# Stop every writer before validating or changing ownership. Never recurse
# chown over the old child-writable tree: hardlinks would escape it.
rcctl stop omnid_control 2>/dev/null || true
rcctl stop omnid 2>/dev/null || true
rebuild_child_tree /var/omnid _omnid:_omnid "$_install_work/var.check"
rebuild_child_tree /etc/omnid _omnid:_omnid "$_install_work/etc.check"
if [ -L /var/omnid-priv ]; then
    echo "ERROR: /var/omnid-priv must not be a symlink."
    exit 1
fi
mkdir -p /var/omnid-priv
chown root:wheel /var/omnid-priv
chmod 0700 /var/omnid-priv

# Authentication tokens are ROOT ownership islands, normalized
# AFTER the recursive chown above.  The new control socket and token live in
# a root-owned sibling of /var/omnid, not below it: the _omnid child can write
# /var/omnid and could otherwise rename a socket/directory and harvest the
# operator's token.  /var is root-owned, so /var/omnid-control closes both the
# file-replacement and parent-directory-rename arms.
root_token_mode() {
    _token="$1"
    if [ -L "$_token" ] || [ ! -f "$_token" ]; then
        echo "ERROR: $_token must be a regular, non-symlink root token file."
        exit 1
    fi
    chown root:wheel "$_token"
    chmod 0600 "$_token"
}

_control_dir=/var/omnid-control
_control_token="$_control_dir/token"
if [ -L "$_control_dir" ]; then
    echo "ERROR: $_control_dir must not be a symlink."
    exit 1
fi
if [ -e "$_control_dir" ] && [ ! -d "$_control_dir" ]; then
    echo "ERROR: $_control_dir exists but is not a directory."
    exit 1
fi
mkdir -p "$_control_dir"
chown root:wheel "$_control_dir"
chmod 0700 "$_control_dir"
if [ -L "$_control_token" ]; then
    echo "ERROR: $_control_token must not be a symlink."
    exit 1
fi
if [ -e "$_control_token" ] && [ ! -f "$_control_token" ]; then
    echo "ERROR: $_control_token exists but is not a regular file."
    exit 1
fi
if [ ! -e "$_control_token" ]; then
    (umask 077 && openssl rand -base64 32 > "$_control_token")
    echo "generated control token at $_control_token (0600, root)"
fi
root_token_mode "$_control_token"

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

cat > /etc/rc.d/omnid_control <<'EOF'
#!/bin/ksh

daemon="/usr/local/sbin/omnid_control"
_control_sock="/var/omnid-control/sock"
_control_action="$1"

. /etc/rc.d/rc.subr

rc_bg=YES
pexp="${daemon}.*"
rc_reload=NO

_control_cleanup() {
    if [ -L "${_control_sock}" ]; then
        echo "omnid_control: refusing to remove a symlink at ${_control_sock}" >&2
        return 1
    fi
    if [ -e "${_control_sock}" ]; then
        if [ ! -S "${_control_sock}" ] || [ ! -O "${_control_sock}" ]; then
            echo "omnid_control: refusing to remove a non-root/non-socket path at ${_control_sock}" >&2
            return 1
        fi
        rm -f "${_control_sock}"
    fi
}

rc_pre() {
    # Only boot may reap a root-owned socket left by an unclean shutdown.
    # A manual start preserves every existing path as bind-conflict evidence.
    if [ -n "${INRC}" ]; then
        _control_cleanup
    fi
}

rc_post() {
    # rc_post also runs after a FAILED start.  The action is captured at the
    # top level (function $1 would be the function argument, and rc_stop runs
    # in a subshell), so only a real stop can clean up the socket.
    if [ "${_control_action}" = "stop" ]; then
        _control_cleanup
    fi
}

rc_cmd "$1"
EOF
chmod 0555 /etc/rc.d/omnid_control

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
for _seed_name in pf-boot.conf dhcpd.conf unbound.conf sysctl.conf \
        dhcpleased.conf resolv.conf.seed resolv.conf bgpd.conf iked.conf; do
    prepare_artifact_path "/var/omnid/artifacts/${_seed_name}"
done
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
    prepare_artifact_path "/var/omnid/artifacts/hostname.${_wif}"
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
    echo "installed man pages: omnid(8), omnidd(8), omnid.conf(5), omnid_control(8)"
    makewhatis /usr/local/man
fi

rcctl enable omnid
rcctl enable omnid_control
rcctl restart omnid
# The control listener fails closed: a startup refusal must fail the install,
# never be hidden behind a best-effort restart.
rcctl restart omnid_control

_ready=0
_i=0
while [ "$_i" -lt 40 ]; do
    if rcctl check omnid >/dev/null 2>&1 \
       && rcctl check omnid_control >/dev/null 2>&1 \
       && [ -S /var/omnid/sock ] \
       && [ -S /var/omnid-control/sock ] \
       && timeout 15 /usr/local/bin/omnid status >/dev/null 2>&1 \
       && timeout 15 python3 ada/tests/control_client.py \
            /var/omnid-control/sock /var/omnid-control/token 0 status \
            >/dev/null 2>&1; then
        _ready=1
        break
    fi
    sleep 0.25
    _i=$((_i + 1))
done
if [ "$_ready" != 1 ]; then
    echo "ERROR: post-install daemon/control health checks failed." >&2
    exit 1
fi
python3 /usr/local/libexec/omnid/history-retention --help >/dev/null
if [ ! -f /var/unbound/db/root.key ]; then
    echo "WARNING: DNSSEC root anchor is not installed; [unbound] dnssec"
    echo "commits will fail until unbound-anchor can run or the installer is re-run."
fi
rm -rf -- "$_install_work"
_install_work=''
trap '' EXIT
echo "installed: all-Ada omnidd daemon + omnid client + omnid_control listener (Ada-only)"
echo "rollback: previous Ada defaults at *.previous"
echo "start with: omnid status"
