#!/usr/bin/env python3
"""Offline, atomic retention for omnid history generations.

This never edits configuration or historical blob bytes. It preserves the
complete source generation by rename, and can restore it with --restore.
The exclusive store lock excludes writers; retention is never scheduled.
"""
import argparse
import fcntl
import grp
import hashlib
import json
import os
import pwd
import re
import stat
import sys
import time
from pathlib import Path

CAP = 16 * 1024 * 1024
CONFIG_CAP = 1024 * 1024
PRIVATE_DIR_MODE = 0o700
# Structural limits are checked by a lexical pass before json.loads can
# allocate the complete object graph.  The aggregate limit counts token
# bytes (including keys and string values), while the byte cap remains the
# outer I/O limit.
MAX_JSON_ROWS = 10_000
MAX_JSON_NODES = 100_000
MAX_JSON_AGGREGATE = CAP
MAX_JSON_DEPTH = 64


def fsync_dir(path):
    fd = open_directory(path)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_regular_at(directory, name, cap=CAP):
    fd = os.open(
        name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > cap:
            raise ValueError(f"unsafe or oversized regular file: {name}")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(1024 * 1024, cap + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > cap:
                raise ValueError(f"file exceeds cap: {name}")
        return b"".join(chunks), st
    finally:
        os.close(fd)


def read_regular(path, cap=CAP):
    directory = open_directory(path.parent)
    try:
        return read_regular_at(directory, path.name, cap)
    finally:
        os.close(directory)


def write_regular_at(directory, name, data, uid, gid):
    fd = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=directory,
    )
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            count = os.write(fd, view[written:])
            if count <= 0:
                raise OSError("short regular-file write")
            written += count
        os.fsync(fd)
        os.fchown(fd, uid, gid)
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def write_regular(path, data, uid, gid):
    directory = open_directory(path.parent)
    try:
        write_regular_at(directory, path.name, data, uid, gid)
    finally:
        os.close(directory)


def owner(value):
    user, group = value.split(":", 1)
    uid = int(user) if user.isdigit() else pwd.getpwnam(user).pw_uid
    gid = int(group) if group.isdigit() else grp.getgrnam(group).gr_gid
    return uid, gid


def require_real_path(path):
    if not path.is_absolute():
        raise ValueError(f"path must be absolute: {path}")
    if any(component in (".", "..") for component in path.parts[1:]):
        raise ValueError(f"relative path component refused: {path}")
    current = Path(path.anchor)
    for component in path.parts[1:]:
        current = current / component
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(mode):
            raise ValueError(f"symlink path component refused: {current}")


def open_directory(path, private=False):
    require_real_path(path)
    fd = os.open(
        path.anchor, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_DIRECTORY
    )
    try:
        for component in path.parts[1:]:
            next_fd = os.open(
                component,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_DIRECTORY,
                dir_fd=fd,
            )
            st = os.fstat(next_fd)
            if not stat.S_ISDIR(st.st_mode) or (
                stat.S_IMODE(st.st_mode) & 0o022
                and st.st_uid not in (0, os.geteuid())
            ):
                os.close(next_fd)
                raise ValueError(f"unsafe directory component: {component}")
            os.close(fd)
            fd = next_fd
        st = os.fstat(fd)
        if private and (st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077):
            raise ValueError(f"directory must be owned by and private to the operator: {path}")
        return fd
    except Exception:
        os.close(fd)
        raise


def private_directory(path):
    fd = open_directory(path, private=True)
    try:
        return os.fstat(fd)
    finally:
        os.close(fd)


def rename_path(source, destination):
    require_real_path(source)
    require_real_path(destination)
    source_directory = open_directory(source.parent)
    destination_directory = open_directory(destination.parent)
    try:
        os.rename(
            source.name,
            destination.name,
            src_dir_fd=source_directory,
            dst_dir_fd=destination_directory,
        )
        os.fsync(source_directory)
        os.fsync(destination_directory)
    finally:
        os.close(source_directory)
        os.close(destination_directory)


def make_directory(path, uid, gid, mode):
    directory = open_directory(path.parent)
    try:
        os.mkdir(path.name, PRIVATE_DIR_MODE, dir_fd=directory)
    finally:
        os.close(directory)
    fd = open_directory(path)
    try:
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)


def check_json_budget(raw):
    """Account for JSON structure without building a Python object graph.

    The container stack is the source of truth for row boundaries.  A row is
    a direct element of the root array; nested arrays/objects never close that
    row early.  Malformed JSON is still rejected by json.loads after this
    lexical accounting pass.
    """
    nodes = 0
    rows = 0
    aggregate = 0
    stack = []
    row_active = False
    i = 0
    size = len(raw)

    def check_limits():
        if (
            nodes > MAX_JSON_NODES
            or rows > MAX_JSON_ROWS
            or aggregate > MAX_JSON_AGGREGATE
            or len(stack) > MAX_JSON_DEPTH
        ):
            raise ValueError("history JSON structural budget exceeded")

    while i < size:
        char = raw[i]
        if char in b" \t\r\n":
            i += 1
            continue

        if char == ord('"'):
            start = i
            i += 1
            while i < size:
                if raw[i] == ord("\\"):
                    i += 2
                elif raw[i] == ord('"'):
                    i += 1
                    break
                else:
                    i += 1
            nodes += 1
            aggregate += min(i, size) - start
            if len(stack) == 1 and stack[0] == ord("[") and not row_active:
                rows += 1
            check_limits()
            continue

        if char in (ord("["), ord("{")):
            if len(stack) == 1 and stack[0] == ord("[") and not row_active:
                rows += 1
                row_active = True
            stack.append(char)
            nodes += 1
            check_limits()
            i += 1
            continue

        if char in (ord("]"), ord("}")):
            expected = ord("[") if char == ord("]") else ord("{")
            if stack and stack[-1] == expected:
                stack.pop()
                if len(stack) == 1 and stack[0] == ord("[") and row_active:
                    row_active = False
                if not stack:
                    row_active = False
            i += 1
            continue

        if char in (ord(","), ord(":")):
            i += 1
            continue

        # A number, true/false/null, or an invalid token.  The latter are
        # counted conservatively and are still rejected by json.loads.
        start = i
        while i < size and raw[i] not in b" \t\r\n,]}":
            i += 1
        nodes += 1
        aggregate += i - start
        if len(stack) == 1 and stack[0] == ord("[") and not row_active:
            rows += 1
        check_limits()


def decode_json(raw):
    check_json_budget(raw)
    return json.loads(raw)


def load_rows(history):
    raw, _ = read_regular(history / "index.json")
    rows = decode_json(raw)
    if not isinstance(rows, list):
        raise TypeError("history index is not a list")
    return rows


def committed_sha(path):
    if path is None:
        return None
    raw, _ = read_regular(path, 1024 * 1024)
    return hashlib.sha256(raw).hexdigest()


def validate_rows(history, rows, expected_committed=None, allow_legacy=False):
    if not rows:
        raise ValueError("empty retained generation is not allowed")
    directory = open_directory(history)
    try:
        current_rows = decode_json(read_regular_at(directory, "index.json")[0])
        if current_rows[-len(rows):] != rows:
            raise ValueError("history index changed during validation")
        previous = 0
        for entry in rows:
            if not isinstance(entry, dict):
                raise TypeError("non-object history entry")
            seq = entry.get("seq")
            ts = entry.get("ts")
            txn = entry.get("txn_id")
            sha = entry.get("sha256")
            comment = entry.get("comment")
            if isinstance(seq, bool) or not isinstance(seq, int) or seq <= previous:
                raise ValueError("non-increasing history sequence")
            if isinstance(ts, bool) or not isinstance(ts, int) or ts < 0:
                raise ValueError(f"invalid timestamp at {seq}")
            if not isinstance(txn, str) or re.fullmatch(r"t[0-9a-f]{12}", txn) is None:
                raise ValueError(f"invalid transaction at {seq}")
            if not isinstance(sha, str) or re.fullmatch(r"[0-9a-f]{64}", sha) is None:
                raise ValueError(f"invalid digest at {seq}")
            if not isinstance(comment, str) or (not allow_legacy and len(comment.encode("utf-8")) > 4096):
                raise ValueError(f"invalid comment at {seq}")
            if entry.get("file") != f"{seq}.conf":
                raise ValueError(f"noncanonical filename at {seq}")
            blob, _ = read_regular_at(directory, entry["file"], CONFIG_CAP)
            if hashlib.sha256(blob).hexdigest() != sha:
                raise ValueError(f"digest mismatch at {seq}")
            previous = seq
        if expected_committed is not None and rows[-1]["sha256"] != expected_committed:
            raise ValueError("latest retained blob is not the current committed configuration")
    finally:
        os.close(directory)


def check_paths(history, archive, replaced=None):
    history_st = identity(history)
    if history_st is None:
        raise ValueError("history must be a real directory")
    for path in (archive, replaced):
        if path is not None and path.exists():
            raise ValueError(f"destination already exists: {path}")
    parent_st = private_directory(archive.parent)
    if history_st["dev"] != parent_st.st_dev:
        raise ValueError("history and archive must be on the same filesystem")


def lock_context(path, exclusive):
    class StoreLock:
        def __enter__(self):
            self.directory = open_directory(path.parent)
            self.fd = None
            self.dir_acquired = False
            self.file_acquired = False
            try:
                # Match Omnid.Store.With_Lock: the parent directory is the
                # stable mutex; the legacy file lock remains for compatibility
                # with existing lock users.  Never open the file before the
                # directory lock, or a replacement inode can bypass exclusion.
                fcntl.flock(
                    self.directory,
                    fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH,
                )
                self.dir_acquired = True
                self.fd = os.open(
                    path.name,
                    os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
                    dir_fd=self.directory,
                )
                st = os.fstat(self.fd)
                euid = os.geteuid()
                if (
                    not stat.S_ISREG(st.st_mode)
                    or st.st_nlink != 1
                    or (euid != 0 and st.st_uid != euid)
                ):
                    raise ValueError("store lock must be a regular single-link file")
                fcntl.flock(self.fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
                self.file_acquired = True
                path_st = os.stat(
                    path.name, dir_fd=self.directory, follow_symlinks=False
                )
                if (path_st.st_dev, path_st.st_ino) != (st.st_dev, st.st_ino):
                    raise ValueError("store lock pathname changed")
                return self
            except Exception:
                if self.fd is not None:
                    if self.file_acquired:
                        fcntl.flock(self.fd, fcntl.LOCK_UN)
                    os.close(self.fd)
                if self.dir_acquired:
                    fcntl.flock(self.directory, fcntl.LOCK_UN)
                os.close(self.directory)
                raise

        def __exit__(self, typ, value, traceback):
            try:
                if self.fd is not None:
                    if self.file_acquired:
                        fcntl.flock(self.fd, fcntl.LOCK_UN)
                    os.close(self.fd)
            finally:
                if self.dir_acquired:
                    fcntl.flock(self.directory, fcntl.LOCK_UN)
                os.close(self.directory)
    return StoreLock()


def recovery_file(args):
    return args.recovery or args.history.parent / ".omnid-history-recovery.json"


def identity(path):
    try:
        fd = open_directory(path)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        return {
            "dev": st.st_dev,
            "ino": st.st_ino,
            "uid": st.st_uid,
            "gid": st.st_gid,
            "mode": stat.S_IMODE(st.st_mode),
        }
    finally:
        os.close(fd)


def same_identity(left, right):
    return left is not None and right is not None and (left["dev"], left["ino"]) == (right["dev"], right["ino"])


def set_metadata(path, observed, private=False):
    fd = open_directory(path)
    try:
        if private:
            os.fchown(fd, os.geteuid(), os.getegid())
            # 0700 is intentionally owner-only; the audit rule misclassifies it as permissive.
            os.fchmod(fd, PRIVATE_DIR_MODE)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        else:
            os.fchown(fd, observed["uid"], observed["gid"])
            os.fchmod(fd, observed["mode"])
        os.fsync(fd)
    finally:
        os.close(fd)


def write_journal(path, payload):
    private_directory(path.parent)
    require_real_path(path)
    temporary = path.with_name(f".{path.name}.{os.getpid()}-{time.time_ns()}.tmp")
    if temporary.exists():
        raise ValueError(f"journal temporary already exists: {temporary}")
    write_regular(temporary, (json.dumps(payload, sort_keys=True) + "\n").encode(), os.geteuid(), os.getegid())
    rename_path(temporary, path)
    fsync_dir(path.parent)


def remove_journal(path):
    directory = open_directory(path.parent)
    try:
        try:
            os.unlink(path.name, dir_fd=directory)
        except FileNotFoundError:
            pass
        os.fsync(directory)
    finally:
        os.close(directory)


def pause_for_test(phase):
    if os.environ.get("OMNID_HISTORY_TEST_PAUSE") != phase:
        return
    marker = os.environ.get("OMNID_HISTORY_TEST_MARKER")
    if not marker:
        raise RuntimeError("test pause marker is required")
    Path(marker).write_text(phase + "\n")
    time.sleep(60)


def recover_pending(args):
    path = recovery_file(args)
    require_real_path(path)
    if not path.exists():
        return None
    private_directory(path.parent)
    raw, st = read_regular(path, 64 * 1024)
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
        raise ValueError("recovery journal must be operator-owned and private")
    journal = json.loads(raw)
    if journal.get("version") != 1 or journal.get("history") != str(args.history):
        raise ValueError("recovery journal does not belong to this history generation")
    history = Path(journal["history"])
    displaced = Path(journal["displaced"])
    replacement = Path(journal["replacement"])
    original = journal["original"]
    replacement_original = journal["replacement_original"]
    target = journal["target"]
    current_history = identity(history)
    current_displaced = identity(displaced)
    current_replacement = identity(replacement)

    if same_identity(current_displaced, original) and same_identity(current_history, replacement_original):
        if current_replacement is not None:
            raise ValueError("completed swap left an unexpected replacement directory")
        set_metadata(displaced, original, private=True)
        set_metadata(history, target)
        completion = "installed"
    elif same_identity(current_history, original) and current_displaced is None and same_identity(current_replacement, replacement_original):
        set_metadata(replacement, replacement_original)
        set_metadata(history, original)
        completion = "rolled_back"
    elif same_identity(current_displaced, original) and current_history is None and same_identity(current_replacement, replacement_original):
        set_metadata(replacement, replacement_original)
        rename_path(displaced, history)
        set_metadata(history, original)
        fsync_dir(history.parent)
        fsync_dir(displaced.parent)
        completion = "rolled_back"
    else:
        raise ValueError("recovery journal and directory identities do not match any safe state")
    fsync_dir(history.parent)
    fsync_dir(displaced.parent)
    remove_journal(path)
    return {"result": "recovered", "completion": completion, "history": str(history), "displaced": str(displaced)}


def perform_swap(args, displaced, replacement, uid, gid):
    recovery = recovery_file(args)
    private_directory(recovery.parent)
    original = identity(args.history)
    replacement_original = identity(replacement)
    if original is None or replacement_original is None or displaced.exists():
        raise ValueError("swap requires original and replacement directories and an absent destination")
    target = {"uid": uid, "gid": gid, "mode": original["mode"]}
    journal = {
        "version": 1,
        "history": str(args.history),
        "displaced": str(displaced),
        "replacement": str(replacement),
        "original": original,
        "replacement_original": replacement_original,
        "target": target,
        "phase": "prepared",
    }
    write_journal(recovery, journal)
    try:
        pause_for_test("prepared")
        rename_path(args.history, displaced)
        set_metadata(displaced, original, private=True)
        journal["phase"] = "displaced"
        write_journal(recovery, journal)
        pause_for_test("displaced")
        if args.test_fail_after_archive:
            raise RuntimeError("intentional post-archive failure")
        rename_path(replacement, args.history)
        set_metadata(args.history, target)
        journal["phase"] = "installed"
        write_journal(recovery, journal)
        pause_for_test("installed")
        remove_journal(recovery)
    except Exception:
        recover_pending(args)
        raise
    fsync_dir(args.history.parent)
    fsync_dir(displaced.parent)


def prune(args):
    uid, gid = owner(args.owner)
    with lock_context(args.lock, True):
        recovered = recover_pending(args)
        if recovered is not None:
            print(json.dumps(recovered, sort_keys=True))
            return
        rows = load_rows(args.history)
        keep = rows[-args.keep:]
        expected = committed_sha(args.committed)
        validate_rows(args.history, keep, expected)
        check_paths(args.history, args.archive)
        staging = args.history.with_name(f"{args.history.name}.prune-new-{os.getpid()}")
        if staging.exists():
            raise ValueError(f"staging already exists: {staging}")
        make_directory(staging, uid, gid, 0o750)
        for entry in keep:
            blob, _ = read_regular(args.history / entry["file"])
            write_regular(staging / entry["file"], blob, uid, gid)
        text = json.dumps(keep, ensure_ascii=False, indent=2) + "\n"
        write_regular(staging / "index.json", text.encode("utf-8"), uid, gid)
        validate_rows(staging, load_rows(staging), expected)
        fsync_dir(staging)
        fsync_dir(args.history.parent)
        perform_swap(args, args.archive, staging, uid, gid)
    print(json.dumps({
        "result": "pruned",
        "original_entries": len(rows),
        "retained_entries": len(keep),
        "archived_entries": len(rows) - len(keep),
        "first_retained_seq": keep[0]["seq"],
        "last_retained_seq": keep[-1]["seq"],
        "archive": str(args.archive),
    }, sort_keys=True))


def restore(args):
    uid, gid = owner(args.owner)
    with lock_context(args.lock, True):
        recovered = recover_pending(args)
        if recovered is not None:
            print(json.dumps(recovered, sort_keys=True))
            return
        history_st = identity(args.history)
        archive_st = identity(args.archive)
        if history_st is None or archive_st is None:
            raise ValueError("history and archive must be real directories")
        if args.replaced.exists():
            raise ValueError(f"destination already exists: {args.replaced}")
        replaced_parent = private_directory(args.replaced.parent)
        if history_st["dev"] != replaced_parent.st_dev:
            raise ValueError("history and archive must be on the same filesystem")
        validate_rows(args.archive, load_rows(args.archive), allow_legacy=True)
        validate_rows(args.history, load_rows(args.history))
        perform_swap(args, args.replaced, args.archive, uid, gid)
    print(json.dumps({"result": "restored", "history": str(args.history), "replaced": str(args.replaced)}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--history", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--committed", type=Path)
    parser.add_argument("--lock", type=Path, required=True)
    parser.add_argument("--owner", default=f"{os.geteuid()}:{os.getegid()}")
    parser.add_argument("--keep", type=int, default=20)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--restore", action="store_true")
    parser.add_argument("--replaced", type=Path)
    parser.add_argument("--recovery", type=Path)
    parser.add_argument("--test-fail-after-archive", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0 and (
        args.history == Path("/var/omnid/history")
        or args.lock == Path("/var/omnid/lock")
        or recovery_file(args) == Path("/var/omnid-priv/history-retention.json")
        or args.owner == "_omnid:_omnid"
    ):
        raise PermissionError("history administration requires root")
    if args.keep < 1:
        parser.error("--keep must be positive")
    with lock_context(args.lock, True):
        if args.check and recovery_file(args).exists():
            raise ValueError("pending history recovery; rerun without --check")
        recovered = recover_pending(args)
        if recovered is not None:
            print(json.dumps(recovered, sort_keys=True))
            return
    if args.restore:
        if args.replaced is None:
            parser.error("--restore requires --replaced")
        restore(args)
        return
    with lock_context(args.lock, args.check is False):
        rows = load_rows(args.history)
        keep = rows[-args.keep:]
        if len(rows) <= args.keep and not args.check:
            raise ValueError("keep count retains the entire generation; nothing to prune")
        expected = committed_sha(args.committed)
        validate_rows(args.history, keep, expected)
        if not args.check:
            check_paths(args.history, args.archive)
    if args.check:
        print(json.dumps({"result": "checked", "total_entries": len(rows), "retained_entries": len(keep), "last_seq": keep[-1]["seq"]}, sort_keys=True))
    else:
        prune(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 - CLI boundary renders every failure without a traceback.
        print(f"ERROR {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
