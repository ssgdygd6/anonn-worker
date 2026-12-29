#!/usr/bin/env python3
"""Standalone worker extract: Telegram download -> preview/extract
-> upload, all on this worker server itself. Job JSON file path =
argv[1] (0600, deleted as soon as it is read). Prints ONE JSON
result line last: {ok:true,...} or {ok:false,error,category,cause,
refundable,retryable} so the bot can refund/retry correctly.

Job fields: parts[{chat_id,message_id,name,size?}], chat_id,
mode=preview|extract, selected?, password?, limits_exempt?
(owner/admin: skips count/depth/ratio caps, never disk caps),
max_extracted_bytes?, size_bytes? (total archive size hint),
job_id? (dedupe is enforced by main.py before spawning us),
cache_key? (extract: reuse the preview download on this worker).

Archive cache: a successful preview keeps its downloaded parts in
WORK_DIR/archive-cache (ARCHIVE_CACHE_DIR overrides; beside this
file when WORK_DIR is unset) for ARCHIVE_CACHE_TTL_SECONDS
(default 2100 = 35 min), capped at ARCHIVE_CACHE_MAX_MB total
(default 4096, oldest evicted). The key is sha256 of the parts
identity (chat_id, message_id, name, size) — never the password,
which is also never in cache meta/logs. Preview results carry
cache_key + cached_bytes; an extract whose cache_key matches the
computed key reuses the files in place (result cached=true) and
deletes the entry on success. Miss/expired/corrupt = download.

Password archives ARE supported here: the bot sends `password` only
to the selected worker over the authenticated channel; it is passed
to 7z via a pty prompt (never argv/logs), scrubbed from all output,
and cleared after the job. Job folder is always cleaned up.
"""
import asyncio, hashlib, json, os, shutil, subprocess, sys, tempfile, threading, time

# ==== Anonn worker safety core =====================================
# KEEP IN SYNC: anonn-worker-deploy/main.py, anonn-worker-deploy/
# standalone.py and anonn-manager/worker_template/{worker,standalone}.py
# carry this same block (each host gets single files, no shared pkg).
#
# Error categories let the bot refund correctly:
#   cause=server -> our fault, refundable, retry elsewhere is sane
#   cause=user   -> archive/password problem, not refundable
#   cause=none   -> duplicate/cancelled bookkeeping, bot decides
import re as _re
import signal as _signal

ERROR_INFO = {
    "server_failure": ("server", True, "Server problem — please retry."),
    "server_busy": ("server", True, "Server busy — retrying elsewhere."),
    "disk_full": ("server", True,
                  "Server storage is full — retrying elsewhere."),
    "timeout": ("server", True, "Server timed out — please retry."),
    "bad_archive": ("user", False, "Archive is damaged or unsupported."),
    "password_wrong": ("user", False, "Wrong password."),
    "password_required": ("user", False, "Archive needs a password."),
    "zip_bomb": ("user", False,
                 "Archive expands too much — blocked for safety."),
    "too_many_files": ("user", False, "Archive has too many files."),
    "unsafe_path": ("user", False,
                    "Archive contains unsafe file paths."),
    "cancelled": ("none", False, "Cancelled."),
    "duplicate": ("none", False, "Already running."),
}


class JobError(Exception):
    """Structured job failure: category + cause + refundable + plain
    user-facing message. Never put a password in the message."""

    def __init__(self, category, message=None):
        self.category = category if category in ERROR_INFO \
            else "server_failure"
        self.cause, self.refundable, plain = ERROR_INFO[self.category]
        super().__init__(message or plain)

    def as_dict(self):
        return {"ok": False, "error": str(self),
                "category": self.category, "cause": self.cause,
                "refundable": self.refundable,
                "retryable": self.cause == "server"}


def _scrub(text, password):
    text = str(text or "")
    if password:
        text = text.replace(str(password), "***")
    return text


def _error_type(exc):
    """Sanitized exception class name only: never the message, which
    can carry paths, tokens or the archive password."""
    return _re.sub(r"[^A-Za-z0-9_]", "", type(exc).__name__)[:64] \
        or "Exception"


def error_dict(exc, password=None):
    if isinstance(exc, JobError):
        d = exc.as_dict()
        d["error"] = _scrub(d["error"], password)[:300]
        d["error_type"] = _error_type(exc)
        return d
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        d = JobError("timeout").as_dict()
        d["error_type"] = _error_type(exc)
        return d
    # Telegram upload/RPC errors (FilePartsInvalidError, server
    # closed connection, ...) are server failures: refundable,
    # retryable elsewhere, NEVER bad_archive/corrupt.
    d = JobError("server_failure").as_dict()
    d["error_type"] = _error_type(exc)
    return d


def _safety_env(name, default, cast):
    try:
        return cast(os.environ.get(name) or default)
    except Exception:
        return cast(default)


# Caps (payload flag limits_exempt=True for owner/admin skips the
# count/depth/ratio caps; disk + extracted-size hard caps always apply
# so an exempt job still cannot fill the disk).
EXTRACT_MAX_FILES = _safety_env("EXTRACT_MAX_FILES", "20000", int)
EXTRACT_MAX_DEPTH = _safety_env("EXTRACT_MAX_DEPTH", "32", int)
EXTRACT_MAX_RATIO = _safety_env("EXTRACT_MAX_RATIO", "500", float)
EXTRACT_RATIO_MIN_BYTES = _safety_env(
    "EXTRACT_RATIO_MIN_BYTES", str(256 * 1024 * 1024), int)
EXTRACT_MAX_BYTES = _safety_env("EXTRACT_MAX_BYTES", "0", int)  # 0=disk
DISK_RESERVE_BYTES = _safety_env("DISK_RESERVE_MB", "32", int) * 1024 * 1024


def check_entry_name(name, limits_exempt=False):
    """Reject ../ traversal, absolute paths, drive letters, NUL.
    Returns the normalised relative path."""
    raw = str(name or "")
    if not raw or "\x00" in raw:
        raise JobError("unsafe_path")
    norm = raw.replace("\\", "/")
    if norm.startswith("/") or _re.match(r"^[A-Za-z]:", norm):
        raise JobError("unsafe_path")
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts) or not parts:
        raise JobError("unsafe_path")
    if not limits_exempt and len(parts) > EXTRACT_MAX_DEPTH:
        raise JobError("too_many_files",
                       "Archive folders are nested too deep.")
    return "/".join(parts)


def validate_entries(entries, archive_bytes=0, limits_exempt=False,
                     max_extracted_bytes=0):
    """Preview-time safety gate: traversal, symlinks, file count,
    nesting depth, extracted-size cap, absurd compression ratio."""
    files = [e for e in entries if not e.get("is_dir")]
    if not limits_exempt and len(files) > EXTRACT_MAX_FILES:
        raise JobError("too_many_files")
    total = 0
    for e in entries:
        check_entry_name(e.get("name"), limits_exempt)
        if e.get("symlink"):
            raise JobError("unsafe_path",
                           "Archive contains symbolic links.")
        if e.get("hardlink"):
            check_entry_name(e["hardlink"], limits_exempt)
        total += max(0, int(e.get("size") or 0))
    cap = int(max_extracted_bytes or 0) or EXTRACT_MAX_BYTES
    if cap and total > cap:
        raise JobError("zip_bomb")
    if (not limits_exempt and archive_bytes
            and total > EXTRACT_RATIO_MIN_BYTES
            and total / max(1, archive_bytes) > EXTRACT_MAX_RATIO):
        raise JobError("zip_bomb")
    return {"file_count": len(files), "total_extracted_bytes": total}


def _work_usage_bytes():
    roots = []
    wd = globals().get("WORK_DIR")
    if wd:
        roots.append(wd)
    roots += [p for p in __import__("glob").glob("/tmp/anonn-*")]
    used, seen = 0, 0
    for root in roots:
        for dirpath, _dirs, filenames in os.walk(root):
            for fn in filenames:
                seen += 1
                if seen > 20000:
                    return used
                try:
                    used += os.path.getsize(os.path.join(dirpath, fn))
                except OSError:
                    pass
    return used


def disk_free_bytes(path="."):
    """Real free bytes for THIS worker: filesystem free, capped by
    the DISK_TOTAL_GB quota env when set (shared-host fs free is
    meaningless; quota minus our own work-dir usage is honest)."""
    try:
        free = shutil.disk_usage(path).free
    except OSError:
        free = 0
    cap_gb = _safety_env("DISK_TOTAL_GB", "0", float)
    if cap_gb:
        free = min(free, max(0, int(cap_gb * 1e9) - _work_usage_bytes()))
    return free


def ensure_disk(needed_bytes, path="."):
    """Archive + expected extracted must fit with reserve left,
    else a plain disk_full (routing can retry on a bigger server)."""
    needed = int(needed_bytes or 0)
    if needed and needed + DISK_RESERVE_BYTES > disk_free_bytes(path):
        raise JobError("disk_full")


def _tree_usage(dest):
    count, total = 0, 0
    for dirpath, _dirs, filenames in os.walk(dest):
        for fn in filenames:
            count += 1
            try:
                total += os.path.getsize(os.path.join(dirpath, fn))
            except OSError:
                pass
    return count, total


def scan_extracted(dest, limits_exempt=False, max_extracted_bytes=0):
    """Post-extract gate: no symlink dirs/files, no hardlink to
    outside the tree (nlink > copies inside tree = external target,
    reading it would leak host files), count/size caps re-checked.
    Returns sorted output file paths."""
    outputs, inodes = [], {}
    total = 0
    for dirpath, dirnames, filenames in os.walk(dest):
        for d in dirnames:
            if os.path.islink(os.path.join(dirpath, d)):
                raise JobError("unsafe_path",
                               "Archive contains symbolic links.")
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            if os.path.islink(path):
                raise JobError("unsafe_path",
                               "Archive contains symbolic links.")
            st = os.lstat(path)
            total += st.st_size
            outputs.append(path)
            key = (st.st_dev, st.st_ino)
            nlink, seen = inodes.get(key, (st.st_nlink, 0))
            inodes[key] = (nlink, seen + 1)
    for nlink, seen in inodes.values():
        if nlink > seen:
            raise JobError("unsafe_path",
                           "Archive contains unsafe hard links.")
    if not limits_exempt and len(outputs) > EXTRACT_MAX_FILES:
        raise JobError("too_many_files")
    cap = int(max_extracted_bytes or 0) or EXTRACT_MAX_BYTES
    if cap and total > cap:
        raise JobError("zip_bomb")
    return sorted(outputs)


def classify_7z_failure(output, password_supplied):
    low = (output or "").lower()
    if "no space left" in low:
        return "disk_full"
    if ("wrong password" in low or "can not open encrypted" in low
            or "data error in encrypted" in low
            or "headers error" in low and "encrypt" in low):
        return "password_wrong" if password_supplied \
            else "password_required"
    if "encrypted" in low and not password_supplied:
        return "password_required"
    if "enter password" in low and not password_supplied:
        return "password_required"
    if ("cannot open the file as archive" in low
            or "is not archive" in low or "unexpected end" in low
            or "crc failed" in low or "data error" in low
            or "unsupported method" in low):
        return "bad_archive"
    return "server_failure"



def _proc_stat(pid):
    """(state, pgrp, start_ticks) from /proc/<pid>/stat, or None.
    comm may contain spaces/parens, so parse after the last ')'.
    start_ticks (field 22) identifies this exact process instance:
    a reused pid has different ticks."""
    try:
        with open(f"/proc/{int(pid)}/stat", "rb") as f:
            raw = f.read()
        rest = raw.rsplit(b")", 1)[1].split()
        # rest[0]=state(3) rest[2]=pgrp(5) rest[19]=starttime(22)
        return rest[0].decode(), int(rest[2]), int(rest[19])
    except Exception:
        return None


def _proc_identity(proc):
    """Record (pid, pgid, /proc start ticks) right after spawn in
    its own session, so a later kill can verify it is signalling
    THIS job's process group, never a reused pid/pgid."""
    stat = _proc_stat(proc.pid)
    if stat is not None:
        return (proc.pid, stat[1], stat[2])
    try:
        pgid = os.getpgid(proc.pid)
    except OSError:
        pgid = proc.pid
    return (proc.pid, pgid, None)


def _identity_matches(pid, pgid, ticks, allow_zombie=False):
    """True only if pid is still the recorded instance in the
    recorded group. With no /proc (non-Linux) ticks is None and we
    fall back to a live getpgid match; ticks recorded but /proc now
    unreadable/mismatched means gone or reused: do not signal."""
    stat = _proc_stat(pid)
    if stat is None:
        if ticks is not None:
            return False
        try:
            return os.getpgid(pid) == pgid
        except OSError:
            return False
    if ticks is None:
        return False  # /proc exists but spawn identity unverifiable
    state, pgrp, start = stat
    if pgrp != pgid or start != ticks:
        return False
    return allow_zombie or state != "Z"


def _group_members(pgid):
    """{pid: start_ticks} for live (non-zombie) members of pgid."""
    members = {}
    try:
        names = os.listdir("/proc")
    except OSError:
        return members
    for name in names:
        if not name.isdigit():
            continue
        stat = _proc_stat(int(name))
        if stat is not None and stat[1] == pgid and stat[0] != "Z":
            members[int(name)] = stat[2]
    return members


def _kill_process_group(proc, identity):
    """SIGKILL only this job's identity-verified process group
    (timeout/zip-bomb path). Never signal by process name. If the
    group cannot be verified but our direct child is still running
    (unreaped, so its pid cannot have been reused), kill just it."""
    pid, pgid, ticks = identity
    if _identity_matches(pid, pgid, ticks, allow_zombie=True):
        try:
            os.killpg(pgid, _signal.SIGKILL)
        except OSError:
            pass
    elif proc.poll() is None:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        proc.wait(timeout=10)
    except Exception:
        pass


def _terminate_process_group(proc, identity, grace=2.0):
    """Cancel path: SIGTERM only this job's identity-verified
    process group, wait ~grace for every recorded member (leader
    may die first while a child lingers), then SIGKILL the group
    anchored by a re-verified surviving member. If the leader is
    gone/reused, the group is never signalled blind."""
    pid, pgid, ticks = identity
    if not _identity_matches(pid, pgid, ticks, allow_zombie=True):
        if proc.poll() is None:
            # Still our unreaped child: direct signals are safe.
            try:
                proc.terminate()
            except Exception:
                pass
            try:
                proc.wait(timeout=max(0.0, grace))
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            proc.wait(timeout=10)
        except Exception:
            pass
        return
    members = _group_members(pgid)
    if ticks is not None:
        members.setdefault(pid, ticks)
    try:
        os.killpg(pgid, _signal.SIGTERM)
    except OSError:
        pass
    deadline = time.time() + max(0.0, grace)
    while True:
        alive = {p: t for p, t in members.items()
                 if _identity_matches(p, pgid, t)}
        if alive:
            # A verified member anchors the group (it never
            # emptied), so members seen now are this job's too.
            members.update(_group_members(pgid))
            alive = {p: t for p, t in members.items()
                     if _identity_matches(p, pgid, t)}
        if not alive:
            break
        if time.time() >= deadline:
            if any(_identity_matches(p, pgid, t, allow_zombie=True)
                   for p, t in alive.items()):
                try:
                    os.killpg(pgid, _signal.SIGKILL)
                except OSError:
                    pass
            break
        time.sleep(0.05)
    try:
        proc.wait(timeout=10)
    except Exception:
        pass


def run_7z(args, password=None, timeout=3600, monitor_dir=None,
           limits_exempt=False, max_extracted_bytes=0,
           cancel_check=None):
    """Run 7z, optionally with a password that NEVER touches argv
    (visible in `ps` to other host users), logs, or the returned
    output. 7z prompts on the tty; we answer on a pty with echo
    disabled (covers stdin- and tty-reading builds). While it runs,
    the output tree is polled: extracted-size / file-count caps kill
    the process mid-write, so a zip bomb cannot fill the disk first
    and get rejected after. Returns (returncode, scrubbed_output). cancel_check (bool
    callable) is polled every loop (<=0.2s); on cancel only
    this job's identity-verified process group gets SIGTERM,
    ~2s grace, then SIGKILL, and JobError('cancelled') is
    raised instead of waiting for 7z to finish."""
    cmd = list(args)
    # No -p flag at all: bare `-p` means EMPTY password in p7zip (no
    # prompt, instant "Wrong password"). Without it, 7z prompts
    # "Enter password" on the tty and we answer on the pty — the
    # password never touches argv. Verified vs real 7z 23.01.
    cap = int(max_extracted_bytes or 0) or EXTRACT_MAX_BYTES
    if monitor_dir and not cap:
        # No explicit cap: disk itself is the hard ceiling.
        cap = max(0, disk_free_bytes(monitor_dir) - DISK_RESERVE_BYTES)
    if cancel_check is not None and cancel_check():
        raise JobError("cancelled")
    master = slave = None
    if password:
        import pty as _pty
        import termios as _termios
        master, slave = _pty.openpty()
        try:
            attrs = _termios.tcgetattr(slave)
            attrs[3] &= ~_termios.ECHO
            _termios.tcsetattr(slave, _termios.TCSANOW, attrs)
        except Exception:
            pass
        proc = subprocess.Popen(
            cmd, stdin=slave, stdout=slave, stderr=slave,
            close_fds=True, start_new_session=True)
        os.close(slave)
        slave = None
        # Do NOT pre-type: real 7z flushes the tty input queue when it
        # prompts, discarding a password written before the prompt.
        # Answer only after the prompt text appears (see read loop).
        fd = master
    else:
        proc = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, close_fds=True,
            start_new_session=True)
        fd = proc.stdout.fileno()
    identity = _proc_identity(proc)  # pid+pgid+start ticks
    import select as _select
    buf, deadline, last_poll = b"", time.time() + timeout, 0.0
    failure = None
    pw_sent = not password
    pw_deadline = time.time() + 5.0  # fallback if prompt text differs
    pw_answers, pw_answer_at, pw_buf_len = 0, 0.0, -1
    try:
        while True:
            if cancel_check is not None \
                    and proc.poll() is None and cancel_check():
                failure = JobError("cancelled")
                break
            r, _, _ = _select.select([fd], [], [], 0.2)
            if r:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    chunk = b""
                if chunk:
                    buf = (buf + chunk)[-200000:]
                elif proc.poll() is not None:
                    break
            if pw_sent and password and \
                    buf.lower().count(b"enter password") >= 2:
                # 7z re-prompts after a wrong password; answering
                # again loops forever. Fail fast as password_wrong.
                failure = JobError("password_wrong")
                break
            if not pw_sent and (b"enter password" in buf.lower()
                                or time.time() > pw_deadline):
                # Brief delay: answering the instant the prompt text
                # arrives races 7z switching the tty to raw mode,
                # which flushes our input (flaky hang, verified).
                # Interruptible so cancel still lands within 0.2s.
                pw_wait_until = time.time() + 0.3
                while time.time() < pw_wait_until:
                    if cancel_check is not None and cancel_check():
                        failure = JobError("cancelled")
                        break
                    time.sleep(0.05)
                if failure is not None:
                    break
                try:
                    # CR, not LF: 7z reads the tty in raw mode and
                    # LF alone hangs it (verified vs real 7z).
                    os.write(master, (str(password) + "\r").encode())
                except OSError:
                    pass
                pw_sent = True
                pw_answers, pw_answer_at, pw_buf_len = \
                    1, time.time(), len(buf)
            elif (pw_sent and password and pw_answers < 3
                    and len(buf) == pw_buf_len
                    and time.time() - pw_answer_at > 3.0
                    and proc.poll() is None):
                # Answer was flushed/discarded and 7z still waits at
                # the first prompt with zero output since: answer
                # again. (Wrong password re-prompts instead, caught
                # above; accepted password produces output.)
                try:
                    os.write(master, (str(password) + "\r").encode())
                except OSError:
                    pass
                pw_answers += 1
                pw_answer_at = time.time()
            if proc.poll() is not None:
                # drain whatever is left, then finish
                try:
                    while True:
                        r, _, _ = _select.select([fd], [], [], 0.1)
                        if not r:
                            break
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            break
                        buf = (buf + chunk)[-200000:]
                except OSError:
                    pass
                break
            now = time.time()
            if now > deadline:
                failure = JobError("timeout")
                break
            if monitor_dir and now - last_poll >= 1.0:
                last_poll = now
                count, total = _tree_usage(monitor_dir)
                if cap and total > cap:
                    failure = JobError("zip_bomb")
                    break
                if not limits_exempt and count > EXTRACT_MAX_FILES:
                    failure = JobError("too_many_files")
                    break
    finally:
        if failure is not None or proc.poll() is None:
            if failure is not None and \
                    failure.category == "cancelled":
                # Instant but safe: TERM only this job's verified
                # group, grace, then KILL (see helper).
                _terminate_process_group(proc, identity, grace=2.0)
            else:
                _kill_process_group(proc, identity)
        else:
            try:
                proc.wait(timeout=10)
            except Exception:
                pass
        if master is not None:
            try:
                os.close(master)
            except OSError:
                pass
        elif proc.stdout:
            try:
                proc.stdout.close()
            except Exception:
                pass
    if failure is not None:
        raise failure
    out = _scrub(buf.decode("utf-8", "replace"), password)
    return proc.returncode, out


def list_archive(seven, src, password=None, timeout=1800,
                 cancel_check=None):
    """7z -slt listing -> entries [{name,size,encrypted,is_dir,
    symlink,hardlink}]. Password (header-encrypted archives) goes
    through run_7z's pty prompt, never argv."""
    rc, out = run_7z([seven, "l", "-slt", "--", src],
                     password=password, timeout=timeout,
                     cancel_check=cancel_check)
    if rc != 0:
        raise JobError(classify_7z_failure(out, bool(password)))
    entries, cur, in_files = [], {}, False
    for line in out.splitlines():
        if line.strip() == "----------":
            in_files = True
            continue
        if not in_files:
            continue
        if not line.strip():
            if cur.get("name"):
                entries.append(cur)
            cur = {}
            continue
        key, sep, val = line.partition(" = ")
        if not sep:
            continue
        val = val.strip()
        if key == "Path":
            if cur.get("name"):
                entries.append(cur)
            cur = {"name": val, "size": 0, "encrypted": False,
                   "is_dir": False, "symlink": False, "hardlink": None}
        elif key == "Size" and cur:
            try:
                cur["size"] = int(val)
            except ValueError:
                pass
        elif key == "Encrypted" and cur:
            cur["encrypted"] = val == "+"
        elif key == "Folder" and cur:
            cur["is_dir"] = val == "+"
        elif key == "Symbolic Link" and cur and val:
            cur["symlink"] = True
        elif key == "Hard Link" and cur and val:
            cur["hardlink"] = val
        elif key == "Attributes" and cur:
            if _re.match(r"l[rwxstST-]{9}$", val):
                cur["symlink"] = True
            if val.startswith("D") and "A" not in val:
                cur["is_dir"] = cur["is_dir"] or val == "D"
    if cur.get("name"):
        entries.append(cur)
    if not entries:
        # No separator in output (odd build): fall back to filtering
        # the archive's own header block by basename.
        entries = [e for e in entries
                   if e["name"] != os.path.basename(src)]
    return entries


def extract_archive(seven, src, dest, password=None, selected=None,
                    limits_exempt=False, max_extracted_bytes=0,
                    timeout=3600, cancel_check=None):
    """Validate-then-extract with caps enforced while writing.
    Caller validates entries + disk first (preview gate); this
    re-checks selected names and scans the result for links."""
    if cancel_check is not None and cancel_check():
        raise JobError("cancelled")
    os.makedirs(dest, exist_ok=True)
    cmd = [seven, "x", "-y", f"-o{dest}", "--", src]
    for name in (selected or []):
        check_entry_name(name, limits_exempt)
        if str(name).startswith("-"):
            # Could be parsed as a 7z switch; full extract still works.
            raise JobError("unsafe_path")
        cmd.append(name)
    rc, out = run_7z(cmd, password=password, timeout=timeout,
                     monitor_dir=dest, limits_exempt=limits_exempt,
                     max_extracted_bytes=max_extracted_bytes,
                     cancel_check=cancel_check)
    if rc != 0:
        raise JobError(classify_7z_failure(out, bool(password)))
    if cancel_check is not None and cancel_check():
        raise JobError("cancelled")
    return scan_extracted(dest, limits_exempt, max_extracted_bytes)


# ---- Pure-Python extractor fallback (no 7z binary on host) --------
# Non-Docker hosts (bot-hosting) have no p7zip and no apt. zip/tar
# via stdlib, .7z via py7zr when installed; rar/split still need
# real 7z and fail server_failure so routing falls back honestly.
# Same gates as the 7z path: validate_entries before, caps while
# writing, scan_extracted after. Password never in argv/logs.

def _py_archive_kind(src):
    import tarfile as _tar, zipfile as _zip
    if _zip.is_zipfile(src):
        return "zip"
    if _tar.is_tarfile(src):
        return "tar"
    try:
        import py7zr  # noqa: F401
        with open(src, "rb") as f:
            if f.read(6) == b"7z\xbc\xaf\x27\x1c":
                return "7z"
    except Exception:
        pass
    return None


def list_archive_py(src, password=None, cancel_check=None):
    if cancel_check is not None and cancel_check():
        raise JobError("cancelled")
    kind = _py_archive_kind(src)
    entries = []
    try:
        if kind == "zip":
            import zipfile as _zip
            with _zip.ZipFile(src) as z:
                for i in z.infolist():
                    mode = (i.external_attr >> 16) & 0xFFFF
                    entries.append({
                        "name": i.filename, "size": i.file_size,
                        "encrypted": bool(i.flag_bits & 0x1),
                        "is_dir": i.is_dir(),
                        "symlink": (mode & 0o170000) == 0o120000,
                        "hardlink": None})
        elif kind == "tar":
            import tarfile as _tar
            with _tar.open(src) as t:
                for m in t.getmembers():
                    entries.append({
                        "name": m.name, "size": m.size,
                        "encrypted": False, "is_dir": m.isdir(),
                        "symlink": m.issym(),
                        "hardlink": m.linkname if m.islnk()
                        else None})
        elif kind == "7z":
            import py7zr
            with py7zr.SevenZipFile(
                    src, "r", password=password or None) as z:
                for i in z.list():
                    entries.append({
                        "name": i.filename,
                        "size": int(i.uncompressed or 0),
                        "encrypted": bool(getattr(
                            i, "encrypted", False)),
                        "is_dir": bool(i.is_directory),
                        "symlink": bool(getattr(
                            i, "is_symlink", False)),
                        "hardlink": None})
        else:
            raise JobError("server_failure", "Extractor missing.")
    except JobError:
        raise
    except Exception:
        if password:
            raise JobError("password_wrong")
        raise JobError("bad_archive")
    return entries


def extract_archive_py(src, dest, password=None, selected=None,
                       limits_exempt=False, max_extracted_bytes=0,
                       cancel_check=None):
    if cancel_check is not None and cancel_check():
        raise JobError("cancelled")
    os.makedirs(dest, exist_ok=True)
    kind = _py_archive_kind(src)
    wanted = set(selected) if selected else None
    cap = int(max_extracted_bytes or 0) or EXTRACT_MAX_BYTES
    written = [0]

    def emit(name, reader):
        rel = check_entry_name(name, limits_exempt)
        target = os.path.normpath(os.path.join(dest, rel))
        if not target.startswith(os.path.abspath(dest) + os.sep):
            raise JobError("unsafe_path")
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as out:
            while True:
                if cancel_check is not None and cancel_check():
                    raise JobError("cancelled")
                chunk = reader.read(1024 * 1024)
                if not chunk:
                    break
                written[0] += len(chunk)
                if cap and written[0] > cap:
                    raise JobError("zip_bomb")
                out.write(chunk)

    try:
        if kind == "zip":
            import zipfile as _zip
            pwd = password.encode() if password else None
            with _zip.ZipFile(src) as z:
                for i in z.infolist():
                    if i.is_dir() or (wanted is not None
                                      and i.filename not in wanted):
                        continue
                    with z.open(i, pwd=pwd) as r:
                        emit(i.filename, r)
        elif kind == "tar":
            import tarfile as _tar
            with _tar.open(src) as t:
                for m in t.getmembers():
                    if not m.isfile() or (wanted is not None
                                          and m.name not in wanted):
                        continue
                    r = t.extractfile(m)
                    if r is None:
                        continue
                    with r:
                        emit(m.name, r)
        elif kind == "7z":
            import py7zr
            with py7zr.SevenZipFile(
                    src, "r", password=password or None) as z:
                if wanted is not None:
                    z.extract(path=dest, targets=list(wanted))
                else:
                    z.extractall(path=dest)
        else:
            raise JobError("server_failure", "Extractor missing.")
    except JobError:
        raise
    except RuntimeError:
        # zipfile: bad password / unsupported (AES) encryption.
        raise JobError("password_wrong" if password
                       else "password_required")
    except Exception:
        if password:
            raise JobError("password_wrong")
        raise JobError("bad_archive")
    if cancel_check is not None and cancel_check():
        raise JobError("cancelled")
    return scan_extracted(dest, limits_exempt, max_extracted_bytes)
# ==== end safety core ==============================================


def claim_session(base):
    """Own session file per concurrent job: two processes sharing one
    SQLite session fail with "database is locked". Files persist, so
    each slot logs in only once. Returns (path, lock_handle)."""
    import fcntl
    root = base[:-len(".session")] if base.endswith(".session") else base
    for slot in range(1, 17):
        handle = open(f"{root}-s{slot}.lock", "w")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            continue
        return f"{root}-s{slot}.session", handle
    raise JobError("server_busy")


UPLOAD_LIMIT = int(1.95 * 1024 ** 3)  # Telegram bot cap is 2 GB


class Cancelled(Exception):
    pass


class Reporter:
    """Writes live progress for the worker's /job-progress endpoint and
    notices the cancel flag written by /job-cancel."""

    def __init__(self, path):
        self.path, self.last, self.phase = path, 0.0, None
        self._lock = threading.Lock()  # sampler thread + main thread

    def cancelled(self):
        return bool(self.path
                    and os.path.exists(self.path + ".cancel"))

    def check(self):
        if self.cancelled():
            raise Cancelled()

    def __call__(self, phase, done=0, total=0, files=0, files_total=0):
        self.check()
        with self._lock:
            now = time.time()
            if not self.path or (phase == self.phase
                                 and now - self.last < 1):
                return
            self.phase, self.last = phase, now
            try:
                with open(self.path + ".tmp", "w",
                          encoding="utf-8") as f:
                    json.dump({"phase": phase, "done": int(done),
                               "total": int(total), "files": files,
                               "files_total": files_total}, f)
                os.replace(self.path + ".tmp", self.path)
            except OSError:
                pass  # progress is cosmetic


def _is_upload_rpc_error(exc):
    name = type(exc).__name__.lower() if exc is not None else ""
    text = str(exc or "").lower()
    return any(k in name or k in text for k in (
        "fileparts", "filepart", "rpc", "upload",
        "server closed", "connection closed", "closed connection"))


async def send_piece_resilient(client, chat_id, piece,
                               progress_callback=None):
    """Send ONE piece; on any upload error retry it ONCE fresh and
    sequential with smaller 256 KB parts. True = sent, False =
    failed after retry (caller records it and CONTINUES with the
    remaining files — one bad piece never kills the whole job).
    Cancel always propagates."""
    try:
        await client.send_file(
            chat_id, piece, force_document=True,
            progress_callback=progress_callback)
        return True
    except Cancelled:
        raise
    except Exception as first:  # noqa: BLE001 - per-file resilience
        print(f"Upload {os.path.basename(piece)} failed "
              f"({type(first).__name__}); retrying once fresh "
              f"sequential 256KB", flush=True)
    try:
        if hasattr(client, "upload_file"):
            handle = await client.upload_file(
                piece, part_size_kb=256,
                progress_callback=progress_callback)
            await client.send_file(chat_id, handle,
                                   force_document=True)
        else:
            await client.send_file(
                chat_id, piece, force_document=True,
                progress_callback=progress_callback)
        return True
    except Cancelled:
        raise
    except Exception as second:  # noqa: BLE001
        print(f"Upload {os.path.basename(piece)} failed after "
              f"retry ({type(second).__name__}); continuing with "
              f"remaining files", flush=True)
        return False


def split_output(path, part_size=UPLOAD_LIMIT, cancel_check=None):
    """Split an oversized output into .001/.002 parts, freeing disk as
    little as possible: original is removed once all parts exist.
    Cancel is checked between chunks; the original stays intact
    (partial parts are cleaned with the job folder)."""
    if cancel_check is not None and cancel_check():
        raise Cancelled()
    size = os.path.getsize(path)
    if size <= part_size:
        return [path]
    ensure_disk(size, os.path.dirname(path))
    parts = []
    with open(path, "rb") as src:
        for idx in range(1, -(-size // part_size) + 1):
            part = f"{path}.{idx:03d}"
            left = part_size
            with open(part, "xb") as out:
                while left:
                    if cancel_check is not None and cancel_check():
                        raise Cancelled()
                    chunk = src.read(min(8 * 1024 * 1024, left))
                    if not chunk:
                        break
                    out.write(chunk)
                    left -= len(chunk)
            parts.append(part)
    os.unlink(path)
    return parts


# ==== archive cache (preview download reused by extract) ==========
# Outside the safety core: only standalone.py needs this (main.py /
# worker.py spawn it). WORK_DIR global (when the env is set) makes
# the safety core's quota accounting count cache bytes as usage.
WORK_DIR = os.environ.get("WORK_DIR") or None


def _cache_ttl_seconds():
    return max(0, _safety_env("ARCHIVE_CACHE_TTL_SECONDS", "2100", int))


def _cache_max_bytes():
    return max(0, _safety_env("ARCHIVE_CACHE_MAX_MB", "4096", int)) \
        * 1024 * 1024


def archive_cache_dir(cache_dir=None):
    """ARCHIVE_CACHE_DIR, else WORK_DIR/archive-cache, else beside
    this file. The cache must survive between the preview and
    extract processes, so never inside a per-job tmp dir."""
    if cache_dir:
        return os.path.abspath(cache_dir)
    env = os.environ.get("ARCHIVE_CACHE_DIR")
    if env:
        return os.path.abspath(env)
    work = os.environ.get("WORK_DIR")
    if work:
        return os.path.join(os.path.abspath(work), "archive-cache")
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "archive-cache")


def archive_cache_key(parts):
    """sha256 of the parts identity only: (chat_id, message_id,
    basename, size) per part, order-insensitive. The archive
    password is never an input, so it cannot leak via the key."""
    identity = sorted(
        [int(p.get("chat_id") or 0), int(p.get("message_id") or 0),
         os.path.basename(str(p.get("name") or "")),
         int(p.get("size") or 0)]
        for p in parts or [] if isinstance(p, dict))
    if not identity:
        return None
    raw = json.dumps(identity, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def _valid_cache_key(key):
    return isinstance(key, str) and len(key) == 64 and all(
        c in "0123456789abcdef" for c in key)


def _cache_lock_acquire(key, root, timeout=0.0):
    """Per-key flock (handle) or None if still busy after timeout.
    Lock files are never deleted: unlinking one while a process
    holds/opens it would split the lock across two inodes."""
    import fcntl
    try:
        locks = os.path.join(root, ".locks")
        os.makedirs(locks, mode=0o700, exist_ok=True)
        handle = open(os.path.join(locks, key + ".lock"), "a+")
    except OSError:
        return None
    deadline = time.time() + max(0.0, timeout)
    while True:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return handle
        except OSError:
            if time.time() >= deadline:
                handle.close()
                return None
            time.sleep(0.05)


def _cache_release(hit):
    handle = (hit or {}).get("lock") if isinstance(hit, dict) else hit
    if handle is not None:
        try:
            handle.close()  # closing releases the flock
        except Exception:
            pass
    if isinstance(hit, dict):
        hit["lock"] = None


def _read_cache_meta(entry_dir):
    try:
        with open(os.path.join(entry_dir, "meta.json"),
                  encoding="utf-8") as f:
            meta = json.load(f)
        return meta if isinstance(meta, dict) else None
    except (OSError, ValueError):
        return None


def _remove_cache_entry(entry_dir):
    """Remove one entry; a symlinked entry is unlinked, never
    followed into a tree delete."""
    try:
        if os.path.islink(entry_dir) or not os.path.isdir(entry_dir):
            os.unlink(entry_dir)
        else:
            shutil.rmtree(entry_dir, ignore_errors=True)
    except OSError:
        pass


def _cache_entries(root):
    """[{key, dir, meta, created, total}] for key-shaped dirs.
    Staging dirs (key.tmp-...) are reported with meta=None so the
    sweep can age them out; they are never lookup hits."""
    out = []
    try:
        names = os.listdir(root)
    except OSError:
        return out
    for name in names:
        path = os.path.join(root, name)
        if _valid_cache_key(name):
            meta = _read_cache_meta(path) \
                if os.path.isdir(path) and not os.path.islink(path) \
                else None
            total = 0
            if meta:
                try:
                    total = int(meta.get("total_bytes") or 0)
                except (TypeError, ValueError):
                    total = 0
            out.append({"key": name, "dir": path, "meta": meta,
                        "created": float((meta or {}).get("created")
                                         or 0),
                        "total": total})
        elif ".tmp-" in name and _valid_cache_key(name.split(".tmp-")[0]):
            out.append({"key": name.split(".tmp-")[0], "dir": path,
                        "meta": None, "created": 0, "total": 0,
                        "staging": True})
    return out


def archive_cache_sweep(cache_dir=None, now=None, max_bytes=None):
    """Expiry + cap enforcement, run at every job start: expired,
    meta-less/corrupt-old and staging leftovers go; if the cache
    still exceeds the cap the oldest entries are evicted. Entries
    locked by a running job are always skipped (in use in place).
    Returns bytes freed (meta totals). Never raises."""
    root = archive_cache_dir(cache_dir)
    now = time.time() if now is None else now
    cap = _cache_max_bytes() if max_bytes is None else max_bytes
    freed = 0
    try:
        entries = _cache_entries(root)
    except Exception:
        return 0
    keep = []
    for e in entries:
        meta = e["meta"]
        expired = False
        if e.get("staging") or not meta:
            # No meta = crashed store / corrupt. Age by mtime so a
            # just-renamed entry is never swept mid-flight.
            try:
                expired = now - os.path.getmtime(e["dir"]) \
                    > max(60, _cache_ttl_seconds())
            except OSError:
                expired = True
        else:
            try:
                expired = now >= float(meta.get("expires_at") or 0)
            except (TypeError, ValueError):
                expired = True
        if not expired:
            keep.append(e)
            continue
        handle = _cache_lock_acquire(e["key"], root, timeout=0)
        if handle is None:
            keep.append(e)  # in use; next sweep gets it
            continue
        try:
            _remove_cache_entry(e["dir"])
            freed += e["total"]
        finally:
            handle.close()
    # Cap: evict oldest first (locked entries keep their bytes).
    total = sum(e["total"] for e in keep if not e.get("staging"))
    for e in sorted((e for e in keep if not e.get("staging")),
                    key=lambda x: x["created"]):
        if total <= cap:
            break
        handle = _cache_lock_acquire(e["key"], root, timeout=0)
        if handle is None:
            continue
        try:
            _remove_cache_entry(e["dir"])
            total -= e["total"]
            freed += e["total"]
        finally:
            handle.close()
    return freed


def archive_cache_store(parts, paths, cache_dir=None, now=None,
                        ttl=None, max_bytes=None, reserve_bytes=None,
                        lock_timeout=2.0):
    """Keep a successful preview's downloaded parts for the extract.
    Hardlinks when possible (no extra disk), else copies. Returns
    {"cache_key", "cached_bytes"} or None when not cached (over
    cap, disk reserve threatened, lock busy, any OS error) — the
    preview itself must never fail because caching did."""
    key = archive_cache_key(parts)
    if not key or not paths or len(paths) != len(parts or []):
        return None
    names = [os.path.basename(str(p.get("name") or ""))
             or os.path.basename(path)
             for p, path in zip(parts, paths)]
    if len(set(names)) != len(names) or not all(names):
        return None  # duplicate basenames: naming would collide
    try:
        sizes = [os.path.getsize(p) for p in paths]
    except OSError:
        return None
    total = sum(sizes)
    cap = _cache_max_bytes() if max_bytes is None else max_bytes
    if cap <= 0 or total > cap:
        return None
    root = archive_cache_dir(cache_dir)
    now = time.time() if now is None else now
    ttl = _cache_ttl_seconds() if ttl is None else ttl
    if ttl <= 0:
        return None
    try:
        os.makedirs(root, mode=0o700, exist_ok=True)
        # Disk gate: retaining the archive must leave the reserve.
        # Same filesystem = hardlink, free space unchanged; a copy
        # must additionally fit the archive bytes themselves.
        reserve = DISK_RESERVE_BYTES if reserve_bytes is None \
            else reserve_bytes
        same_fs = os.stat(root).st_dev == os.stat(paths[0]).st_dev
        free = disk_free_bytes(root)
        if free < reserve or (not same_fs and free - total < reserve):
            return None
    except OSError:
        return None
    archive_cache_sweep(root, now=now, max_bytes=cap)
    handle = _cache_lock_acquire(key, root, timeout=lock_timeout)
    if handle is None:
        return None  # same archive in use; skip, never stall preview
    staging = None
    try:
        # Evict oldest others until this entry fits the cap; if
        # locked entries make that impossible, do not cache.
        others = [e for e in _cache_entries(root)
                  if e["key"] != key and not e.get("staging")
                  and e["meta"]]
        used = sum(e["total"] for e in others)
        for e in sorted(others, key=lambda x: x["created"]):
            if used + total <= cap:
                break
            evict = _cache_lock_acquire(e["key"], root, timeout=0)
            if evict is None:
                continue
            try:
                _remove_cache_entry(e["dir"])
                used -= e["total"]
            finally:
                evict.close()
        if used + total > cap:
            return None
        staging = os.path.join(
            root, f"{key}.tmp-{os.getpid()}-{threading.get_ident()}")
        _remove_cache_entry(staging)
        os.makedirs(staging, mode=0o700)
        for src, name in zip(paths, names):
            dest = os.path.join(staging, name)
            try:
                os.link(src, dest)
            except OSError:
                shutil.copyfile(src, dest)
            os.chmod(dest, 0o400)  # read-only: extract uses in place
        meta = {"key": key, "created": now, "ttl": ttl,
                "expires_at": now + ttl, "total_bytes": total,
                "parts": [{"name": n, "size": s}
                          for n, s in zip(names, sizes)]}
        with open(os.path.join(staging, "meta.json"), "w",
                  encoding="utf-8") as f:
            json.dump(meta, f)
        os.chmod(os.path.join(staging, "meta.json"), 0o600)
        entry = os.path.join(root, key)
        trash = staging + "-old"
        _remove_cache_entry(trash)
        if os.path.lexists(entry):
            os.rename(entry, trash)
        try:
            os.rename(staging, entry)
            staging = None
        except OSError:
            if os.path.lexists(trash) and not os.path.lexists(entry):
                os.rename(trash, entry)  # restore previous entry
            raise
        _remove_cache_entry(trash)
        return {"cache_key": key, "cached_bytes": total}
    except OSError:
        return None
    finally:
        if staging:
            _remove_cache_entry(staging)
        handle.close()


def archive_cache_lookup(parts, expected_key=None, require_key=False,
                         cache_dir=None, now=None, lock_timeout=2.0):
    """Validated cache hit or None (miss: download normally). A hit
    holds the per-key lock until archive_cache_release/delete, so
    eviction/store can never pull files from under a running
    extract that reads them in place. Expired/corrupt/size-mismatch
    entries are deleted and reported as a miss."""
    key = archive_cache_key(parts)
    if not key:
        return None
    if require_key and expected_key != key:
        return None
    if expected_key is not None and expected_key != key:
        return None
    root = archive_cache_dir(cache_dir)
    entry = os.path.join(root, key)
    if not os.path.isdir(entry) or os.path.islink(entry):
        return None
    handle = _cache_lock_acquire(key, root, timeout=lock_timeout)
    if handle is None:
        return None  # in use by another job: download in parallel
    now = time.time() if now is None else now
    try:
        meta = _read_cache_meta(entry)
        names = [os.path.basename(str(p.get("name") or ""))
                 or f"part{i}.zip"
                 for i, p in enumerate(parts or [])]
        ok = bool(meta) and meta.get("key") == key
        if ok:
            try:
                ok = now < float(meta.get("expires_at") or 0)
            except (TypeError, ValueError):
                ok = False
        meta_parts = (meta or {}).get("parts") or []
        if ok:
            ok = [m.get("name") for m in meta_parts
                  if isinstance(m, dict)] == names \
                and len(meta_parts) == len(names)
        paths, total = [], 0
        if ok:
            for m, part in zip(meta_parts, parts):
                path = os.path.join(entry, m["name"])
                try:
                    size = int(m.get("size") or 0)
                    hinted = int(part.get("size") or 0)
                except (TypeError, ValueError):
                    ok = False
                    break
                if os.path.islink(path) or not os.path.isfile(path) \
                        or os.path.getsize(path) != size \
                        or (hinted and hinted != size):
                    ok = False
                    break
                paths.append(path)
                total += size
        if ok:
            try:
                ok = int(meta.get("total_bytes") or 0) == total
            except (TypeError, ValueError):
                ok = False
        if not ok:
            _remove_cache_entry(entry)  # expired/corrupt: clean miss
            handle.close()
            return None
        return {"cache_key": key, "cached_bytes": total,
                "paths": paths, "lock": handle, "dir": entry,
                "root": root, "meta": meta}
    except OSError:
        handle.close()
        return None


def archive_cache_refresh(hit, now=None, ttl=None):
    """Preview hit: slide the expiry so the following extract still
    finds the entry. Best effort; the hit stays valid either way."""
    if not hit:
        return False
    now = time.time() if now is None else now
    ttl = _cache_ttl_seconds() if ttl is None else ttl
    meta = dict(hit.get("meta") or {})
    meta.update(created=now, ttl=ttl, expires_at=now + ttl)
    tmp = os.path.join(hit["dir"], "meta.json.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(meta, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, os.path.join(hit["dir"], "meta.json"))
        hit["meta"] = meta
        return True
    except OSError:
        return False


def archive_cache_delete(hit_or_key, cache_dir=None):
    """Delete after a successful extract. With a hit dict the held
    lock is used and released; with a bare key, try-lock only (an
    in-use entry is left for its owner/sweep)."""
    if isinstance(hit_or_key, dict):
        hit = hit_or_key
        try:
            _remove_cache_entry(hit["dir"])
        finally:
            _cache_release(hit)
        return True
    key = hit_or_key
    if not _valid_cache_key(key):
        return False
    root = archive_cache_dir(cache_dir)
    handle = _cache_lock_acquire(key, root, timeout=0)
    if handle is None:
        return False
    try:
        _remove_cache_entry(os.path.join(root, key))
        return True
    finally:
        handle.close()
# ==== end archive cache ============================================


async def main():
    job_path = sys.argv[1]
    with open(job_path, encoding="utf-8") as f:
        job = json.load(f)
    try:
        os.unlink(job_path)  # may contain password: don't leave it
    except OSError:
        pass
    password = job.pop("password", None) or None
    limits_exempt = bool(job.get("limits_exempt")
                         or job.get("owner_admin_exempt"))
    max_extracted = int(job.get("max_extracted_bytes") or 0)
    sent = 0
    split_files = []
    failed_files = []
    skipped_empty = []
    tmp = tempfile.mkdtemp(prefix="anonn-standalone-")
    client = None
    session_lock = None
    report = Reporter(job.get("progress_file"))
    stop_sampler = threading.Event()
    cache_hit = None
    try:
        # Expiry/cap sweep every run (locked = in use, skipped),
        # then reuse the preview download when this worker has it:
        # preview may hit its own computed key; extract only when
        # the bot's cache_key matches the computed key.
        try:
            archive_cache_sweep()
        except Exception:
            pass  # cache is an optimisation, never a job failure
        is_preview = job.get("mode") == "preview"
        cache_hit = archive_cache_lookup(
            job.get("parts") or [],
            expected_key=None if is_preview else job.get("cache_key"),
            require_key=not is_preview)
        hinted = int(job.get("size_bytes") or 0) or sum(
            int(p.get("size") or 0) for p in job.get("parts") or [])
        if cache_hit:
            parts = list(cache_hit["paths"])
            # Downloading instantly complete (single report: the
            # Reporter throttles same-phase repeats under 1s).
            report("downloading", cache_hit["cached_bytes"],
                   cache_hit["cached_bytes"])
        else:
            parts = []
        if not (is_preview and cache_hit):
            # Preview hit needs no Telegram session at all.
            from telethon import TelegramClient
            token = os.environ["TELEGRAM_BOT_TOKEN"]
            api_id = int(os.environ["TELEGRAM_API_ID"])
            api_hash = os.environ["TELEGRAM_API_HASH"]
            # Persistent session file (fresh login => FloodWait).
            sess = os.environ.get("TELEGRAM_SESSION_FILE") or \
                os.path.join(os.path.dirname(
                    os.path.abspath(__file__)), "bot.session")
            sess, session_lock = claim_session(sess)
            client = TelegramClient(
                sess, api_id, api_hash,
                connection_retries=5, request_retries=5,
                flood_sleep_threshold=60, auto_reconnect=True)
            await client.start(bot_token=token)
        if not cache_hit:
            # Disk gate BEFORE downloading: archive + reserve. A
            # cache hit already occupies its bytes on this disk,
            # so gating on them again would double-count.
            ensure_disk(hinted, tmp)
        got = 0
        if not cache_hit:
            report("downloading", 0, hinted)
        for i, p in enumerate(job["parts"] if not cache_hit else []):
            report.check()
            msg = await client.get_messages(p["chat_id"],
                                            ids=p["message_id"])
            if not msg:
                raise JobError("server_failure",
                               "Source message not found.")
            name = os.path.basename(p.get("name") or f"part{i}.zip")
            path = await client.download_media(
                msg, file=os.path.join(tmp, name),
                progress_callback=lambda done, total, base=got: report(
                    "downloading", base + done, hinted or total))
            if not path or not os.path.isfile(path):
                raise JobError("server_failure", "Download failed.")
            parts.append(path)
            got += os.path.getsize(path)
        archive_bytes = sum(os.path.getsize(p) for p in parts)
        src = sorted(parts)[0] if len(parts) > 1 else parts[0]
        seven = shutil.which("7z") or shutil.which("7zz")
        if not seven and len(parts) > 1:
            # Split sets need real 7z; single zip/tar/7z use the
            # pure-Python fallback below (bot-hosting has no 7z).
            raise JobError("server_failure", "Extractor missing.")
        # Preview gate runs for BOTH modes: traversal/symlink/count/
        # depth/ratio/size caps and password check happen before a
        # single byte is extracted.
        report("reading")
        if seven:
            entries = list_archive(seven, src, password=password,
                                   cancel_check=report.cancelled)
        else:
            entries = list_archive_py(src, password=password,
                                      cancel_check=report.cancelled)
        report.check()  # cancel that landed as listing finished
        info = validate_entries(entries, archive_bytes, limits_exempt,
                                max_extracted)
        encrypted = any(e.get("encrypted") for e in entries)
        if is_preview:
            # Download+list succeeded: keep the parts for extract.
            # A hit just slides its expiry; a miss stores (best
            # effort — no cache_key in the result when not cached,
            # e.g. over cap, and the bot routes extract normally).
            if cache_hit:
                archive_cache_refresh(cache_hit)
                stored = {"cache_key": cache_hit["cache_key"],
                          "cached_bytes": cache_hit["cached_bytes"]}
            else:
                stored = archive_cache_store(job["parts"], parts) or {}
            print(json.dumps({
                "ok": True, "entries": entries,
                "encrypted": encrypted,
                "cached": bool(cache_hit),
                "cache_key": stored.get("cache_key"),
                "cached_bytes": int(stored.get("cached_bytes") or 0),
                **info}))
            return
        if encrypted and not password:
            raise JobError("password_required")
        selected = job.get("selected") or None
        if selected:
            wanted = set(selected)
            need = sum(e["size"] for e in entries
                       if e["name"] in wanted and not e.get("is_dir"))
        else:
            need = info["total_extracted_bytes"]
        ensure_disk(need, tmp)
        dest = os.path.join(tmp, "out")
        _files_expected = len(selected) if selected else \
            int(info.get("file_count") or 0)
        report("extracting", 0, need, 0, _files_expected)

        def sample():
            while not stop_sampler.wait(1):
                if report.cancelled():
                    return  # main thread kills 7z itself, instantly
                try:
                    _count, _bytes = _tree_usage(dest)
                    report("extracting", _bytes, need, _count,
                           _files_expected)
                except Cancelled:
                    return
        sampler = threading.Thread(target=sample, daemon=True)
        sampler.start()
        try:
            if seven:
                outputs = extract_archive(
                    seven, src, dest, password=password,
                    selected=selected,
                    limits_exempt=limits_exempt,
                    max_extracted_bytes=max_extracted or need or 0,
                    cancel_check=report.cancelled)
            else:
                outputs = extract_archive_py(
                    src, dest, password=password, selected=selected,
                    limits_exempt=limits_exempt,
                    max_extracted_bytes=max_extracted or need or 0,
                    cancel_check=report.cancelled)
        finally:
            stop_sampler.set()
            sampler.join()
        if not outputs:
            raise JobError("bad_archive", "Nothing extracted.")
        report.check()
        # Split -> upload -> delete ONE output at a time: peak disk
        # is extracted + ~1x the largest output (its parts), never
        # parts for every oversized output at once. split_output
        # deletes the original before its parts are uploaded.
        total_up = sum(os.path.getsize(p) for p in outputs)
        files_total = sum(
            -(-os.path.getsize(p) // UPLOAD_LIMIT)
            for p in outputs if os.path.getsize(p) > 0)
        done_up = 0
        for path in outputs:
            pieces = split_output(path,
                                  cancel_check=report.cancelled)
            if len(pieces) > 1:
                split_files.append(
                    {"name": os.path.basename(path),
                     "parts": len(pieces)})
            for piece in pieces:
                report.check()
                size = os.path.getsize(piece)
                if size <= 0:
                    # Telegram cannot send empty files (likely
                    # FilePartsInvalid trigger): skip + name it,
                    # never fail the whole job.
                    name = os.path.basename(piece)
                    if name not in skipped_empty:
                        skipped_empty.append(name)
                    print(f"Upload skipped empty file {name}",
                          flush=True)
                    try:
                        os.unlink(piece)
                    except OSError:
                        pass
                    continue
                report("uploading", done_up, total_up, sent,
                       files_total)
                _base = done_up
                ok_piece = await send_piece_resilient(
                    client, job["chat_id"], piece,
                    progress_callback=lambda done, total, base=_base:
                    report("uploading", base + done, total_up, sent,
                           files_total))
                if ok_piece:
                    done_up += size
                    sent += 1
                else:
                    name = os.path.basename(piece)
                    if name not in failed_files:
                        failed_files.append(name)
                    # done_up NOT advanced: those bytes were not
                    # uploaded; progress stays honest.
                try:
                    os.unlink(piece)  # free disk before next split
                except OSError:
                    pass
        if failed_files and not sent:
            # Nothing delivered: server/upload failure, refundable,
            # bot retries elsewhere. Never bad_archive/corrupt.
            raise JobError(
                "server_failure",
                "Upload failed on server (Telegram upload/RPC "
                f"error) for {len(failed_files)} file(s); "
                "no file was sent.")
        # Job fully succeeded: the cached archive is done. On any
        # failure/cancel above it is retained for a retry here.
        cached = bool(cache_hit)
        cache_key = cache_hit["cache_key"] if cache_hit else None
        cached_bytes = cache_hit["cached_bytes"] if cache_hit else 0
        if cache_hit:
            archive_cache_delete(cache_hit)
            cache_hit = None
        print(json.dumps({"ok": True, "sent": sent,
                          "file_count": files_total,
                          "split_files": split_files,
                          "failed_files": failed_files,
                          "skipped_empty": skipped_empty,
                          "partial": bool(failed_files),
                          "cached": cached, "cache_key": cache_key,
                          "cached_bytes": cached_bytes, **info}))
    except Cancelled:
        print(json.dumps({"ok": False, "category": "cancelled",
                          "cause": "user", "sent": sent,
                          "split_files": split_files,
                          "failed_files": failed_files,
                          "skipped_empty": skipped_empty,
                          "partial": bool(sent)}))
        sys.exit(1)
    except JobError as e:
        if e.category == "cancelled":
            # Same result shape as the Cancelled handler above
            # (cause=user), with sent/partial/split_files preserved
            # even when nothing was sent yet.
            print(json.dumps({"ok": False, "category": "cancelled",
                              "cause": "user", "sent": sent,
                              "split_files": split_files,
                              "failed_files": failed_files,
                              "skipped_empty": skipped_empty,
                              "partial": bool(sent)}))
            sys.exit(1)
        d = e.as_dict()
        d["error_type"] = _error_type(e)
        if split_files:
            d["split_files"] = split_files
        d["failed_files"] = failed_files
        d["skipped_empty"] = skipped_empty
        d["sent"] = sent
        if sent:
            d.update(partial=True)
        print(json.dumps(d))
        sys.exit(1)
    except Exception as e:  # noqa: BLE001 - structured for the bot
        d = error_dict(e, password)
        if split_files:
            d["split_files"] = split_files
        d["failed_files"] = failed_files
        d["skipped_empty"] = skipped_empty
        d["sent"] = sent
        if sent:
            d.update(partial=True)
        print(json.dumps(d))
        sys.exit(1)
    finally:
        password = None
        stop_sampler.set()
        if cache_hit is not None:
            _cache_release(cache_hit)  # entry retained on failure
        shutil.rmtree(tmp, ignore_errors=True)
        if client is not None:
            try:
                await client.disconnect()
            except Exception:
                pass
        if session_lock is not None:
            session_lock.close()


if __name__ == "__main__":
    asyncio.run(main())
