#!/bin/ksh
# Safe ownership rebuild for installer-managed, formerly child-writable trees.
# Validate before moving anything; stop the child before invoking this.

rebuild_child_tree() {
    _tree="$1"
    _owner="$2"
    _check="$3"
    _backup="${_tree}.install-backup.$$"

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
