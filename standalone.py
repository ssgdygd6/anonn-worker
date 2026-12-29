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
job_id? (dedupe is enforced by main.py before spawning us).

Password archives ARE supported here: the bot sends `password` only
to the selected worker over the authenticated channel; it is passed
to 7z via a pty prompt (never argv/logs), scrubbed from all output,
and cleared after the job. Job folder is always cleaned up.
"""
import asyncio, json, os, shutil, subprocess, sys, tempfile, threading, time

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
    tmp = tempfile.mkdtemp(prefix="anonn-standalone-")
    client = None
    session_lock = None
    report = Reporter(job.get("progress_file"))
    stop_sampler = threading.Event()
    try:
        from telethon import TelegramClient
        token = os.environ["TELEGRAM_BOT_TOKEN"]
        api_id = int(os.environ["TELEGRAM_API_ID"])
        api_hash = os.environ["TELEGRAM_API_HASH"]
        # Persistent session file (fresh login per job => FloodWait).
        sess = os.environ.get("TELEGRAM_SESSION_FILE") or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "bot.session")
        sess, session_lock = claim_session(sess)
        client = TelegramClient(sess, api_id, api_hash)
        await client.start(bot_token=token)
        # Disk gate BEFORE downloading: archive must fit + reserve.
        hinted = int(job.get("size_bytes") or 0) or sum(
            int(p.get("size") or 0) for p in job.get("parts") or [])
        ensure_disk(hinted, tmp)
        parts = []
        got = 0
        report("downloading", 0, hinted)
        for i, p in enumerate(job["parts"]):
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
        if not seven:
            raise JobError("server_failure", "Extractor missing.")
        # Preview gate runs for BOTH modes: traversal/symlink/count/
        # depth/ratio/size caps and password check happen before a
        # single byte is extracted.
        report("reading")
        entries = list_archive(seven, src, password=password,
                               cancel_check=report.cancelled)
        report.check()  # cancel that landed as listing finished
        info = validate_entries(entries, archive_bytes, limits_exempt,
                                max_extracted)
        encrypted = any(e.get("encrypted") for e in entries)
        if job.get("mode") == "preview":
            print(json.dumps({"ok": True, "entries": entries,
                              "encrypted": encrypted, **info}))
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
        report("extracting", 0, need)

        def sample():
            while not stop_sampler.wait(1):
                if report.cancelled():
                    return  # main thread kills 7z itself, instantly
                try:
                    report("extracting", _tree_usage(dest)[1], need)
                except Cancelled:
                    return
        sampler = threading.Thread(target=sample, daemon=True)
        sampler.start()
        try:
            outputs = extract_archive(
                seven, src, dest, password=password, selected=selected,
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
            -(-os.path.getsize(p) // UPLOAD_LIMIT) for p in outputs)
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
                report("uploading", done_up, total_up, sent,
                       files_total)
                await client.send_file(
                    job["chat_id"], piece, force_document=True,
                    progress_callback=lambda done, total, base=done_up:
                    report("uploading", base + done, total_up, sent,
                           files_total))
                done_up += size
                sent += 1
                try:
                    os.unlink(piece)  # free disk before next split
                except OSError:
                    pass
        print(json.dumps({"ok": True, "sent": sent,
                          "file_count": files_total,
                          "split_files": split_files, **info}))
    except Cancelled:
        print(json.dumps({"ok": False, "category": "cancelled",
                          "cause": "user", "sent": sent,
                          "split_files": split_files,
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
                              "partial": bool(sent)}))
            sys.exit(1)
        d = e.as_dict()
        d["error_type"] = _error_type(e)
        if split_files:
            d["split_files"] = split_files
        if sent:
            d.update(sent=sent, partial=True)
        print(json.dumps(d))
        sys.exit(1)
    except Exception as e:  # noqa: BLE001 - structured for the bot
        d = error_dict(e, password)
        if split_files:
            d["split_files"] = split_files
        if sent:
            d.update(sent=sent, partial=True)
        print(json.dumps(d))
        sys.exit(1)
    finally:
        password = None
        stop_sampler.set()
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
