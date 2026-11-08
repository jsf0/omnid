#!/bin/ksh
# omnid installer (run as root on the OpenBSD target)
set -e
cd "$(dirname "$0")"

cargo build --release
install -m 0755 target/release/omnidd /usr/local/sbin/omnidd
install -m 0755 target/release/omnid  /usr/local/bin/omnid

# Unprivileged user for the child process (privsep).
if ! id _omnid >/dev/null 2>&1; then
    useradd -c "omnid unprivileged child" -d /nonexistent -s /sbin/nologin _omnid
    echo "created _omnid user"
fi
chown -R _omnid:_omnid /var/omnid /etc/omnid 2>/dev/null || true

cat > /etc/rc.d/omnid <<'EOF'
#!/bin/ksh

daemon="/usr/local/sbin/omnidd"

. /etc/rc.d/rc.subr

rc_bg=YES
pexp="${daemon}.*"
rc_reload=NO

rc_cmd "$1"
EOF
chmod 0555 /etc/rc.d/omnid

# /etc/pf.conf becomes a symlink to the managed artifact: the daemon
# writes only inside /var/omnid (unveil-tight), and boot parity is
# preserved because rc loads /etc/pf.conf which follows the symlink.
mkdir -p /var/omnid/artifacts
if [ ! -f /var/omnid/artifacts/pf-boot.conf ]; then
    cp /etc/pf.conf /var/omnid/artifacts/pf-boot.conf
    chmod 0600 /var/omnid/artifacts/pf-boot.conf
    rm -f /etc/pf.conf
    ln -s /var/omnid/artifacts/pf-boot.conf /etc/pf.conf
    echo "seeded boot artifact; /etc/pf.conf -> /var/omnid/artifacts/pf-boot.conf"
fi

rcctl enable omnid
rcctl restart omnid 2>/dev/null || true
echo "installed: omnidd daemon + omnid client"
echo "start with: omnid status"
