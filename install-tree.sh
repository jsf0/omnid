#!/bin/ksh
# Safe ownership rebuild for installer-managed, formerly child-writable trees.
# Validate before moving anything; stop the child before invoking this.

rebuild_child_tree() {
    _tree="$1"
    _owner="$2"
    _check="$3"
    _check_dir="${_check%/*}"
    _backup="${_tree}.install-backup.$$"

    # Check files are opened with shell redirection below.  Their parent
    # must be a real root-owned directory that untrusted users cannot write;
    # otherwise a preplanted symlink can redirect a root write outside the
    # installer workspace.  Validation plus a private parent closes the race.
    [ "$_check_dir" != "$_check" ] || _check_dir=.
    if [ -L "$_check_dir" ] || [ ! -d "$_check_dir" ] || [ -L "$_check" ]; then
        echo "ERROR: unsafe installer check path: $_check" >&2
        return 1
    fi
    _check_uid=$(stat -f %u "$_check_dir") || return 1
    _check_mode=$(stat -f %Mp%Lp "$_check_dir") || return 1
    if [ "$_check_uid" != 0 ]; then
        echo "ERROR: installer check directory is not root-owned: $_check_dir" >&2
        return 1
    fi
    case "$_check_mode" in
    *[2367][0-7]|*[2367])
        echo "ERROR: installer check directory is group/other-writable: $_check_dir" >&2
        return 1
        ;;
    esac

    if [ -L "$_tree" ]; then
        echo "ERROR: managed tree is a symlink: $_tree" >&2
        return 1
    fi
    if [ -e "$_tree" ] && [ ! -d "$_tree" ]; then
        echo "ERROR: managed tree is not a directory: $_tree" >&2
        return 1
    fi
    if [ -e "$_backup" ]; then
        echo "ERROR: installer backup already exists: $_backup" >&2
        return 1
    fi
    if [ ! -e "$_tree" ]; then
        mkdir -m 0700 "$_tree" || return 1
        chown "$_owner" "$_tree" || return 1
        return 0
    fi

    # Remove planted symlinks and non-regular entries WITHOUT following
    # them, then prove none remain. Hardlinked regular files are handled
    # separately below: unlinking an external inode's owner is never safe.
    find "$_tree" \( -type l -o \( ! -type d ! -type f \) \) \
        -exec rm -f -- '{}' \; || return 1
    find "$_tree" \( -type l -o \( ! -type d ! -type f \) \) \
        -print > "$_check" || return 1
    if [ -s "$_check" ]; then
        echo "ERROR: symlink or non-regular entry in managed tree $_tree" >&2
        return 1
    fi
    find "$_tree" -type f ! -links 1 -print > "$_check" || return 1
    if [ -s "$_check" ]; then
        echo "ERROR: multiply linked file in managed tree $_tree" >&2
        return 1
    fi

    mv "$_tree" "$_backup" || return 1
    mkdir -m 0700 "$_tree" || {
        mv "$_backup" "$_tree"
        return 1
    }
    if ! cp -Rp "$_backup"/. "$_tree"/; then
        rm -rf "$_tree"
        mv "$_backup" "$_tree"
        echo "ERROR: safe tree copy failed; restored $_tree" >&2
        return 1
    fi
    if ! chown -R "$_owner" "$_tree"; then
        rm -rf "$_tree"
        mv "$_backup" "$_tree"
        echo "ERROR: ownership rebuild failed; restored $_tree" >&2
        return 1
    fi
    rm -f -- "$_check"
    echo "preserved prior tree at $_backup"
    return 0
}
