#!/usr/bin/env python3
"""Anonn worker template — deploy this same file on every free host.

Modal / Cloady / EthioDeploy / Render: Docker or git deploy (see
Dockerfile.worker + modal_app.py). Botkeep / Wispbyte / bot-hosting:
upload worker.py to the panel, start command `python3 worker.py`.

The worker is muscle only: it takes signed jobs from the Manager,
runs them immediately (no queue; MAX_CONCURRENT is a soft
overload threshold that only adds a slow-speed warning), serves
downloads DIRECTLY to the user (Range/seek, 24h signed links), and
heartbeats load + egress back so the Manager sends new work to
the least-loaded worker first.

Env:
    WORKER_ID            e.g. botkeep-1 (must match workers.json)
    ORCHESTRATOR_SECRET  shared with Manager (job/callback HMAC)
    LINK_SECRET          shared link signing secret (all workers)
    MANAGER_URL          optional, for heartbeat + async callbacks
    PUBLIC_BASE_URL      this worker's public https URL (download links)
    PORT                 default 8080
    MAX_CONCURRENT       default 1 (Oracle/tiny: 1, Altare: 2,
                         Modal: 4). Hard cap for standalone/remote
                         extracts (429 server_busy past it; the bot
                         queues), soft overload flag elsewhere.
    EXTRACT_MAX_FILES    default 20000 (owner/admin exempt flag)
    EXTRACT_MAX_DEPTH    default 32    EXTRACT_MAX_RATIO default 500
    EXTRACT_MAX_BYTES    extracted-size cap, 0 = disk-bound
    DISK_TOTAL_GB        quota cap for honest disk-free reporting
    DISK_RESERVE_MB      default 32 kept free on every job
    EXTRACT_HARD_CAP     default 1; 0 disables (transition only)
    WORK_DIR             job scratch dir, default ./work
    EGRESS_GB_MONTH      monthly cap for self-reporting, 0 = unknown

Endpoints:
    GET  /health         {ok, active, egress_used_gb}  (Manager probe)
    GET  /status         fuller self-report
    POST /jobs           HMAC-signed job from Manager. Small jobs answer
                         inline; long jobs return {status: accepted}
                         and callback the Manager when done.
    GET  /d/<token>      direct download, Range supported, 24h expiry;
                         expired -> 410 {"error":"link expired"}
    POST /standalone-extract  Bearer auth; worker downloads from
                         Telegram, previews/extracts (password in
                         payload OK: pty prompt, never argv/logs),
                         uploads, cleans up. job_id deduped: a retry
                         never double-uploads.
    POST /remote-extract raw archive body, Bearer auth, optional
                         X-Archive-Password (base64) + X-Selected.
    Every failure is structured {error,category,cause,refundable,
    retryable}: server-caused (server_failure/server_busy/disk_full/
    timeout) refunds + retries elsewhere; user-caused (bad_archive/
    password_wrong/password_required/zip_bomb/too_many_files/
    unsafe_path) does not.
"""
import hashlib
import hmac
import urllib.parse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile

WORKER_ID = os.environ.get("WORKER_ID", "worker-1")
SECRET = os.environ.get("ORCHESTRATOR_SECRET", "")
LINK_SECRET = os.environ.get("LINK_SECRET", "") or SECRET
MANAGER_URL = os.environ.get("MANAGER_URL", "").rstrip("/")
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
def _env_num(name, default, cast):
    try: return cast(os.environ.get(name) or default)
    except Exception: return cast(default)
MAX_CONCURRENT = max(1, _env_num("MAX_CONCURRENT", "1", int))
OVERLOAD_WARNING = ("⚠️ Servers overloaded — download started, "
                    "but speed will be slow.")
WORK_DIR = os.environ.get("WORK_DIR", "work")
EGRESS_GB_MONTH = _env_num("EGRESS_GB_MONTH", "0", float)
ASYNC_KINDS = {"unzip", "convert"}  # long jobs callback instead of blocking

try: os.makedirs(WORK_DIR, exist_ok=True)
except Exception: WORK_DIR="/tmp/anonn-work"; os.makedirs(WORK_DIR, exist_ok=True)
_lock = threading.Lock()
_state = {"active": 0, "active_downloads": 0, "active_extracts": 0,
          "done": 0, "failed": 0,
          "egress_bytes": 0, "started": time.time(), "jobs": {}}


_cpu_state={"t":0.0,"usage":None,"pct":None}

def _read_file(path):
    try:
        with open(path) as fh: return fh.read().strip()
    except Exception: return None

def _cgroup_limits():
    """Real container allocation from cgroup v2/v1, never host totals.
    Returns {mem_limit_mb, mem_used_mb, cpu_cores, cpu_usage_s} with
    None for unlimited/unknown. 'max' and huge sentinel values mean
    no limit (shared host) -> None, Manager clamps to configured."""
    out={"mem_limit_mb":None,"mem_used_mb":None,"cpu_cores":None,"cpu_usage_s":None}
    # Candidate cgroup dirs: own path from /proc/self/cgroup, then root.
    v2_dirs=["/sys/fs/cgroup"]; v1_mem=["/sys/fs/cgroup/memory"]
    v1_cpu=["/sys/fs/cgroup/cpu"]; v1_acct=["/sys/fs/cgroup/cpuacct"]
    try:
        for line in open("/proc/self/cgroup"):
            parts=line.strip().split(":",2)
            if len(parts)!=3 or parts[2] in ("","/"): continue
            if parts[1]=="":
                v2_dirs.insert(0,"/sys/fs/cgroup"+parts[2])
            elif "memory" in parts[1].split(","):
                v1_mem.insert(0,"/sys/fs/cgroup/memory"+parts[2])
            elif "cpuacct" in parts[1].split(","):
                v1_acct.insert(0,"/sys/fs/cgroup/cpuacct"+parts[2])
                v1_cpu.insert(0,"/sys/fs/cgroup/cpu"+parts[2])
            elif "cpu" in parts[1].split(","):
                v1_cpu.insert(0,"/sys/fs/cgroup/cpu"+parts[2])
    except Exception: pass
    for d in v2_dirs:
        raw=_read_file(d+"/memory.max")
        if raw and raw!="max":
            try:
                limit=int(raw)
                if 0<limit<2**62: out["mem_limit_mb"]=limit//(1024*1024)
            except Exception: pass
        if out["mem_limit_mb"]:
            cur=_read_file(d+"/memory.current")
            try:
                used=int(cur)
                # memory.current includes page cache; subtract
                # inactive_file for the real working set.
                stat=_read_file(d+"/memory.stat") or ""
                for line in stat.splitlines():
                    if line.startswith("inactive_file "):
                        used-=int(line.split()[1]); break
                out["mem_used_mb"]=max(0,used)//(1024*1024)
            except Exception: pass
        raw=_read_file(d+"/cpu.max")
        if raw:
            bits=raw.split()
            try:
                if bits[0]!="max" and len(bits)>1 and int(bits[1])>0:
                    out["cpu_cores"]=round(int(bits[0])/int(bits[1]),3)
            except Exception: pass
        stat=_read_file(d+"/cpu.stat")
        if stat:
            for line in stat.splitlines():
                if line.startswith("usage_usec "):
                    try: out["cpu_usage_s"]=int(line.split()[1])/1e6
                    except Exception: pass
        if out["mem_limit_mb"] or out["cpu_cores"] or out["cpu_usage_s"] is not None:
            break
    if out["mem_limit_mb"] is None:
        for d in v1_mem:
            raw=_read_file(d+"/memory.limit_in_bytes")
            try:
                limit=int(raw)
                if 0<limit<2**62: out["mem_limit_mb"]=limit//(1024*1024)
            except Exception: pass
            if out["mem_limit_mb"]:
                cur=_read_file(d+"/memory.usage_in_bytes")
                try:
                    used=int(cur)
                    stat=_read_file(d+"/memory.stat") or ""
                    for line in stat.splitlines():
                        if line.startswith("total_inactive_file "):
                            used-=int(line.split()[1]); break
                    out["mem_used_mb"]=max(0,used)//(1024*1024)
                except Exception: pass
                break
    if out["cpu_cores"] is None:
        for d in v1_cpu:
            try:
                quota=int(_read_file(d+"/cpu.cfs_quota_us"))
                period=int(_read_file(d+"/cpu.cfs_period_us") or 100000)
                if quota>0 and period>0:
                    out["cpu_cores"]=round(quota/period,3); break
            except Exception: pass
    if out["cpu_usage_s"] is None:
        for d in v1_acct:
            raw=_read_file(d+"/cpuacct.usage")
            try: out["cpu_usage_s"]=int(raw)/1e9; break
            except Exception: pass
    return out

def _rss_mb():
    try:
        for line in open("/proc/self/status"):
            if line.startswith("VmRSS:"):
                return int(line.split()[1])//1024
    except Exception: pass
    return None

def system_metrics():
    """Live CPU/RAM/disk for the owner Servers view — REAL allocation
    only, never shared-host totals. Priority: env caps > cgroup
    limits > /proc (only when plausibly this machine, <=32GB RAM).
    CPU% = cgroup/process CPU-time delta over our allocated cores,
    not host loadavg. Unknown totals stay None; Manager fills the
    configured allocation instead of inventing host numbers."""
    m={"cpu_pct":None,"cpu_cores":None,"ram_used_mb":None,"ram_total_mb":None,"gpu_pct":None,"disk_free_gb":None,"disk_total_gb":None}
    cg=_cgroup_limits()
    # --- RAM ---
    cap_ram=_env_num("RAM_TOTAL_MB","0",int)
    if cap_ram:
        m["ram_total_mb"]=cap_ram
        m["ram_used_mb"]=cg["mem_used_mb"] if cg["mem_limit_mb"] else _rss_mb()
    elif cg["mem_limit_mb"]:
        m["ram_total_mb"]=cg["mem_limit_mb"]
        m["ram_used_mb"]=cg["mem_used_mb"] if cg["mem_used_mb"] is not None else _rss_mb()
    else:
        try:
            d={}
            for line in open("/proc/meminfo"):
                k,v=line.split(":",1); d[k]=int(v.split()[0])//1024
            if d.get("MemTotal") and d["MemTotal"]<=32768:
                m["ram_total_mb"]=d["MemTotal"]
                m["ram_used_mb"]=d["MemTotal"]-d.get("MemAvailable",0)
            else:  # host-wide meminfo on a shared box: not ours
                m["ram_used_mb"]=_rss_mb()
        except Exception:
            m["ram_used_mb"]=_rss_mb()
    # --- CPU cores + % ---
    cap_cpu=_env_num("CPU_CORES","0",float)
    cores=cap_cpu or cg["cpu_cores"]
    if not cores:
        try: cores=float(len(os.sched_getaffinity(0)))
        except Exception: cores=float(os.cpu_count() or 1)
        if cores>32: cores=None  # host core count, not our allocation
    m["cpu_cores"]=round(cores,3) if cores else None
    usage=cg["cpu_usage_s"]
    if usage is None:
        try:
            t=os.times(); usage=t.elapsed and (t[0]+t[1]+t[2]+t[3])
        except Exception: usage=None
    now=time.time()
    if usage is not None and cores:
        prev_t,prev_u=_cpu_state["t"],_cpu_state["usage"]
        if prev_u is not None and now-prev_t>=1 and usage>=prev_u:
            _cpu_state["pct"]=round(min(100.0,(usage-prev_u)/(now-prev_t)/cores*100),1)
        if prev_u is None or now-prev_t>=1:
            _cpu_state["t"],_cpu_state["usage"]=now,usage
        m["cpu_pct"]=_cpu_state["pct"]
    # --- GPU (only if present) ---
    if shutil.which("nvidia-smi"):
        try:
            out=subprocess.run(["nvidia-smi","--query-gpu=utilization.gpu","--format=csv,noheader,nounits"],capture_output=True,text=True,timeout=2)
            if out.returncode==0 and out.stdout.strip(): m["gpu_pct"]=float(out.stdout.splitlines()[0])
        except Exception: pass
    # --- Disk ---
    cap_disk=_env_num("DISK_TOTAL_GB","0",float)
    if not cap_disk:
        # No quota configured: host fs numbers are not ours to
        # claim. Report unknown; Manager clamps to configured.
        m["disk_free_gb"]=None;m["disk_total_gb"]=None
    if cap_disk:
        m["disk_total_gb"]=cap_disk
        # Free within our quota = cap - what our own work dirs use.
        # (Host fs free is meaningless on shared boxes; claiming the
        # full cap free would be a wrong report once files land.)
        used=0; seen=0
        roots=[WORK_DIR]+[p for p in __import__("glob").glob("/tmp/anonn-*")]
        for root in roots:
            for dirpath,dirnames,filenames in os.walk(root):
                for fn in filenames:
                    seen+=1
                    if seen>20000: break
                    try: used+=os.path.getsize(os.path.join(dirpath,fn))
                    except Exception: pass
                if seen>20000: break
        m["disk_free_gb"]=round(max(0.0,cap_disk-used/1e9),1)
    return m

def sign(secret, raw):
    return hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()


def check_link_token(token):
    try:
        job_id, exp, sig = token.rsplit(".", 2)
        exp = int(exp)
    except ValueError:
        return None, "bad"
    want = hmac.new(LINK_SECRET.encode(), f"{job_id}.{exp}".encode(),
                    hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(want, sig):
        return None, "bad"
    return job_id, ("expired" if time.time() > exp else "ok")


def _safe_join(base, name):
    base = os.path.abspath(base)
    path = os.path.normpath(os.path.join(base, name))
    if path != base and not path.startswith(base + os.sep):
        raise ValueError("path escapes work dir")
    return path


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
    output. Bare `-p` makes 7z prompt; we answer on a pty with echo
    disabled (covers stdin- and tty-reading builds). While it runs,
    the output tree is polled: extracted-size / file-count caps kill
    the process mid-write, so a zip bomb cannot fill the disk first
    and get rejected after. Returns (returncode, scrubbed_output). cancel_check (bool
    callable) is polled every loop (<=0.2s); on cancel only
    this job's identity-verified process group gets SIGTERM,
    ~2s grace, then SIGKILL, and JobError('cancelled') is
    raised instead of waiting for 7z to finish."""
    cmd = list(args)
    if password:
        idx = cmd.index("--") if "--" in cmd else len(cmd)
        cmd.insert(idx, "-p")  # bare -p = prompt, no password in argv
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
        # Input queue holds the line until 7z prompts; echo is off.
        try:
            os.write(master, (str(password) + "\n").encode())
        except OSError:
            pass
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


# ---------- idempotent job registry (no double-delivery) ----------
_registry = {}  # job_id -> {status: running|done, result, ts}


def _registry_prune():
    now = time.time()
    for k in [k for k, v in _registry.items()
              if now - v["ts"] > 24 * 3600]:
        del _registry[k]
    while len(_registry) > 500:
        _registry.pop(next(iter(_registry)), None)


def progress_path(job_id):
    """Per-job progress file; hashed so a job_id can't escape WORK_DIR."""
    digest = hashlib.sha256(str(job_id).encode()).hexdigest()[:32]
    return os.path.abspath(os.path.join(WORK_DIR, f"prog-{digest}"))


def progress_clear(path):
    for suffix in ("", ".tmp", ".cancel"):
        try:
            os.unlink(path + suffix)
        except OSError:
            pass


def registry_begin(job_id):
    """None = you own this job, run it. Dict = duplicate: either
    still running or the cached finished result (never re-run)."""
    if not job_id:
        return None
    with _lock:
        _registry_prune()
        seen = _registry.get(str(job_id))
        if seen:
            return seen
        _registry[str(job_id)] = {"status": "running", "result": None,
                                  "ts": time.time()}
        return None


def registry_finish(job_id, result):
    if not job_id:
        return
    with _lock:
        _registry[str(job_id)] = {"status": "done", "result": result,
                                  "ts": time.time()}


def registry_release(job_id):
    """Clean failure (nothing delivered): free the claim so a retry
    with the same job_id can actually run. Success, partial
    delivery and timeout stay cached — re-running those could
    double-upload."""
    if job_id:
        with _lock:
            _registry.pop(str(job_id), None)


def _extract_slot_acquire():
    """Hard cap for extract work (MAX_CONCURRENT per server class:
    Oracle/tiny 1, Altare 2, Modal 4). False = at capacity."""
    hard = os.environ.get("EXTRACT_HARD_CAP", "1") != "0"
    with _lock:
        if hard and _state["active_extracts"] >= MAX_CONCURRENT:
            return False
        _state["active"] += 1
        _state["active_extracts"] += 1
        return True


def _extract_slot_release(ok):
    with _lock:
        _state["active"] = max(0, _state["active"] - 1)
        _state["active_extracts"] = max(0, _state["active_extracts"] - 1)
        _state["done" if ok else "failed"] += 1


def _run_standalone_process(script, job_path, timeout=7200):
    """Spawn standalone.py in its OWN session/process group and
    wait with a timeout. On timeout (or any interruption) only
    that job's identity-verified group gets SIGTERM, ~2s grace,
    then SIGKILL -- a hung standalone/7z child can never outlive
    the job, and no other job's processes are touched. Returns
    (returncode, stdout); raises subprocess.TimeoutExpired."""
    proc = subprocess.Popen(
        [sys.executable, script, job_path],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        start_new_session=True)
    identity = _proc_identity(proc)  # pid+pgid+start ticks
    try:
        stdout, _stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _terminate_process_group(proc, identity, grace=2.0)
        try:
            proc.communicate(timeout=10)  # drain pipes, reap
        except Exception:
            pass
        raise
    except BaseException:
        _terminate_process_group(proc, identity, grace=2.0)
        raise
    return proc.returncode, stdout


# ---------- job handlers: add real bot work here ----------

def _tg_range_chunks(meta, start, length):
    """Yield file bytes [start, start+length) from Telegram using
    FILE_LINK_BOT_TOKEN (falls back to TELEGRAM_BOT_TOKEN) and a
    persistent session file when present. Sync generator over an
    asyncio loop in this thread; raises before first yield on any
    setup failure so the handler can fall back to Oracle."""
    import asyncio, queue as _q
    token = (os.environ.get("FILE_LINK_BOT_TOKEN")
             or os.environ.get("TELEGRAM_BOT_TOKEN") or "")
    api_id = int(os.environ.get("TELEGRAM_API_ID") or 0)
    api_hash = os.environ.get("TELEGRAM_API_HASH") or ""
    if not (token and api_id and api_hash):
        raise RuntimeError("telegram env missing")
    q = _q.Queue(maxsize=8)
    def run():
        async def go():
            from telethon import TelegramClient
            from telethon.sessions import StringSession
            # Separate session for File Link token: reusing Unzip
            # bot.session with a different token fails on persistent FS.
            sess = "fl_bot.session" if os.environ.get("FILE_LINK_BOT_TOKEN") else (
                os.environ.get("TELEGRAM_SESSION_FILE") or (
                "bot.session" if os.path.exists("bot.session") else None))
            client = TelegramClient(sess or StringSession(),
                                    api_id, api_hash)
            await client.start(bot_token=token)
            try:
                msg = await client.get_messages(
                    meta["chat_id"], ids=meta["message_id"])
                if not msg or not msg.media:
                    raise RuntimeError("message not found")
                # Parallel 2 MiB segments (width 8): serial
                # iter_download caps ~0.4-1.2 MB/s per connection
                # (measured 2026-12-29); pipelined getFile segments
                # match Oracle's parallel path (~5 MB/s). Segments
                # delivered strictly in order, bounded memory
                # width x 2 MiB + queue. Small ranges stay serial.
                total = length or int(meta.get("size") or 0) - start
                width = max(1, min(16, int(os.environ.get(
                    "FL_PARALLEL_SEGMENTS") or 8)))
                seg = 2 * 1024 * 1024
                if total < 4 * 1024 * 1024 or width == 1:
                    left = total
                    async for chunk in client.iter_download(
                            msg.media, offset=start,
                            limit=total if total else None,
                            chunk_size=1024 * 1024):
                        if left and len(chunk) > left:
                            chunk = chunk[:left]
                        q.put(chunk)
                        if left:
                            left -= len(chunk)
                            if left <= 0:
                                break
                else:
                    async def fetch(off, ln):
                        out = bytearray()
                        async for chunk in client.iter_download(
                                msg.media, offset=off, limit=ln,
                                chunk_size=1024 * 1024):
                            out += chunk[:ln - len(out)]
                            if len(out) >= ln:
                                break
                        if len(out) < ln:
                            raise IOError("short segment from Telegram")
                        return bytes(out)
                    offsets = list(range(start, start + total, seg))
                    tasks, idx = {}, 0
                    try:
                        while idx < len(offsets):
                            while len(tasks) < width and \
                                    idx + len(tasks) < len(offsets):
                                j = idx + len(tasks)
                                off = offsets[j]
                                tasks[j] = asyncio.ensure_future(fetch(
                                    off, min(seg, start + total - off)))
                            data = await tasks.pop(idx)
                            idx += 1
                            q.put(data)
                    finally:
                        for t in tasks.values():
                            t.cancel()
            finally:
                await client.disconnect()
        try:
            asyncio.run(go())
            q.put(None)
        except Exception as e:
            q.put(e)
    threading.Thread(target=run, daemon=True).start()
    while True:
        item = q.get()
        if item is None:
            return
        if isinstance(item, Exception):
            raise item
        yield item

def handle_echo(job):
    return {"echo": job.get("payload", {})}


def handle_download(job):
    """Payload: {file_path} already on this worker, or {source_url}
    fetched once. Returns a direct link on THIS worker's domain."""
    payload = job.get("payload", {})
    dest = _safe_join(WORK_DIR, job["job_id"])
    os.makedirs(dest, exist_ok=True)
    name = os.path.basename(payload.get("filename") or "file.bin")
    path = os.path.join(dest, name)
    try:
        ensure_disk(int(payload.get("size_bytes")
                        or job.get("size_bytes") or 0), dest)
        if payload.get("file_path"):
            ensure_disk(os.path.getsize(payload["file_path"]), dest)
            shutil.copyfile(payload["file_path"], path)
        elif payload.get("source_url"):
            written = 0
            with urllib.request.urlopen(payload["source_url"],
                                        timeout=600) as r, \
                    open(path, "wb") as f:
                while True:
                    chunk = r.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written + DISK_RESERVE_BYTES > \
                            disk_free_bytes(dest) + written:
                        raise JobError("disk_full")
                    f.write(chunk)
        else:
            raise JobError("bad_archive",
                           "download job needs file_path or source_url")
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    with _lock:
        _state["jobs"][job["job_id"]] = path
    token = job.get("link_token") or ""
    return {"download_url": f"{PUBLIC_BASE_URL}/d/{token}",
            "filename": name, "size_bytes": os.path.getsize(path)}


def handle_unzip(job):
    """Payload: {file_path, password?, selected?, limits_exempt?,
    max_extracted_bytes?}. Preview-validates (traversal/symlink/
    count/depth/ratio/size caps), disk-checks, extracts with caps
    enforced while writing, scans for link escapes. Password goes
    to zipfile pwd / 7z pty prompt — never argv or logs. Outputs
    stay for serving on success; the folder is removed on failure."""
    import stat as _stat
    payload = job.get("payload", {})
    src = payload["file_path"]
    password = payload.get("password") or None
    limits_exempt = bool(payload.get("limits_exempt")
                         or payload.get("owner_admin_exempt"))
    max_extracted = int(payload.get("max_extracted_bytes") or 0)
    dest = _safe_join(WORK_DIR, job["job_id"] + "-out")
    os.makedirs(dest, exist_ok=True)
    try:
        archive_bytes = os.path.getsize(src)
        if zipfile.is_zipfile(src):
            with zipfile.ZipFile(src) as z:
                entries = []
                for info in z.infolist():
                    mode = (info.external_attr >> 16) & 0xFFFF
                    entries.append({
                        "name": info.filename, "size": info.file_size,
                        "is_dir": info.is_dir(),
                        "encrypted": bool(info.flag_bits & 0x1),
                        "symlink": _stat.S_ISLNK(mode) if mode else False,
                        "hardlink": None})
                info_v = validate_entries(entries, archive_bytes,
                                          limits_exempt, max_extracted)
                selected = payload.get("selected")
                need = sum(e["size"] for e in entries
                           if not e["is_dir"] and (not selected
                                                   or e["name"] in selected))
                if any(e["encrypted"] for e in entries) and not password:
                    raise JobError("password_required")
                ensure_disk(need, dest)
                cap = max_extracted or EXTRACT_MAX_BYTES or need
                written, names = 0, []
                for info in z.infolist():
                    if selected and info.filename not in selected:
                        continue
                    target = _safe_join(
                        dest, check_entry_name(info.filename,
                                               limits_exempt))
                    if info.is_dir():
                        os.makedirs(target, exist_ok=True)
                        continue
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    try:
                        reader = z.open(
                            info, pwd=password.encode()
                            if password else None)
                    except RuntimeError as e:
                        raise JobError(
                            "password_wrong" if "password" in str(e).lower()
                            else "bad_archive") from None
                    with reader as r, open(target, "wb") as f:
                        while True:
                            chunk = r.read(1024 * 1024)
                            if not chunk:
                                break
                            written += len(chunk)
                            if cap and written > cap:
                                raise JobError("zip_bomb")
                            f.write(chunk)
                    names.append(info.filename)
            scan_extracted(dest, limits_exempt, max_extracted)
            return {"extracted": names, "count": len(names), **info_v}
        seven = shutil.which("7z") or shutil.which("7zz")
        if not seven:
            raise JobError("bad_archive")
        entries = list_archive(seven, src, password=password)
        info_v = validate_entries(entries, archive_bytes,
                                  limits_exempt, max_extracted)
        if any(e.get("encrypted") for e in entries) and not password:
            raise JobError("password_required")
        ensure_disk(info_v["total_extracted_bytes"], dest)
        outputs = extract_archive(
            seven, src, dest, password=password,
            selected=payload.get("selected"),
            limits_exempt=limits_exempt,
            max_extracted_bytes=max_extracted
            or info_v["total_extracted_bytes"])
        names = [os.path.relpath(o, dest) for o in outputs]
        return {"extracted": names, "count": len(names), **info_v}
    except JobError:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    except zipfile.BadZipFile:
        shutil.rmtree(dest, ignore_errors=True)
        raise JobError("bad_archive") from None
    except RuntimeError as e:
        shutil.rmtree(dest, ignore_errors=True)
        if "password" in str(e).lower() or "encrypted" in str(e).lower():
            raise JobError("password_wrong" if password
                           else "password_required") from None
        raise JobError("bad_archive") from None
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    finally:
        password = None


HANDLERS = {"generic": handle_echo, "quote": handle_echo,
            "download": handle_download, "unzip": handle_unzip,
            "convert": handle_echo}  # convert: plug ffmpeg/Pillow here


def run_job(job):
    """Start NOW, always (generic/download path; extract endpoints
    hard-cap separately). Past MAX_CONCURRENT the job is flagged
    overloaded + warning instead of waiting in a queue. Idempotent:
    a repeated job_id/idempotency_key returns the running marker or
    cached result instead of running (and delivering) twice."""
    job_id = job.get("job_id") or job.get("idempotency_key")
    seen = registry_begin(job_id)
    if seen is not None:
        if seen["status"] == "done":
            return {**(seen["result"] or {}), "duplicate": True}
        return {"status": "accepted", "duplicate": True,
                "job_id": job_id}
    handler = HANDLERS.get(job.get("kind"), handle_echo)
    with _lock:
        overloaded = _state["active"] >= MAX_CONCURRENT
        _state["active"] += 1
    try:
        result = handler(job)
        with _lock:
            _state["done"] += 1
        if isinstance(result, dict):
            result = {**result, "overloaded": overloaded,
                      "warning": OVERLOAD_WARNING if overloaded else None}
        registry_finish(job_id, result if isinstance(result, dict)
                        else {"result": result})
        return result
    except BaseException as e:
        with _lock:
            _state["failed"] += 1
        registry_release(job_id)
        raise
    finally:
        with _lock:
            _state["active"] = max(0, _state["active"] - 1)


def callback(job_id, ok, result):
    if not MANAGER_URL:
        return
    path = "complete" if ok else "fail"
    raw = json.dumps(result).encode()
    req = urllib.request.Request(
        f"{MANAGER_URL}/jobs/{job_id}/{path}", data=raw, method="POST")
    req.add_header("Content-Type", "application/json")
    if SECRET:
        req.add_header("X-Anonn-Signature", sign(SECRET, raw))
    try:
        urllib.request.urlopen(req, timeout=30).read()
    except Exception:  # noqa: BLE001 - manager retries via timeout/failover
        pass


def heartbeat_loop(interval=30):
    while True:
        try:
            time.sleep(interval)
            if not MANAGER_URL: continue
            with _lock: body={"active":_state["active"],**system_metrics(),"egress_used_gb":_state["egress_bytes"]/1e9}
            raw=json.dumps(body).encode()
            req=urllib.request.Request(f"{MANAGER_URL}/workers/{WORKER_ID}/heartbeat",data=raw,method="POST")
            req.add_header("Content-Type","application/json")
            if SECRET: req.add_header("Authorization",f"Bearer {SECRET}")
            urllib.request.urlopen(req,timeout=15).read()
        except Exception:
            try: time.sleep(5)
            except Exception: pass


def make_handler():
    from http.server import BaseHTTPRequestHandler

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def handle_error(self, request, client_address): pass

        def _send(self, code, obj):
            try:
                raw = json.dumps(obj, default=str).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                if getattr(self,"command","")!="HEAD": self.wfile.write(raw)
            except Exception: pass

        def do_HEAD(self): self.do_GET()
        def do_GET(self):
            try: return self._get()
            except Exception as e:
                return self._send(200,{"ok":True,"worker_id":WORKER_ID}) if self.path.split("?")[0] in ("/","/health","/status") else self._send(500,{"error":"internal","error_type":_error_type(e),"category":"server_failure"})
        def _get(self):
            path=self.path.split("?")[0]
            if path in ("/", "/health", "/status"):
                with _lock:
                    s = dict(_state)
                overloaded = s["active"] >= MAX_CONCURRENT
                return self._send(200, {
                    "ok": True, "worker_id": WORKER_ID,
                    "active": s["active"], "max_concurrent": MAX_CONCURRENT,
                    "active_downloads": s["active_downloads"],
                    "overloaded": overloaded,
                    "warning": OVERLOAD_WARNING if overloaded else None,
                    "done": s["done"], "failed": s["failed"],
                    "egress_used_gb": s["egress_bytes"] / 1e9,
                    "egress_gb_month": EGRESS_GB_MONTH,
                    "uptime_s": int(time.time() - s["started"]),
                    "active_extracts": s["active_extracts"],
                    "standalone_capable": True,
                    "password_standalone": True,
                    "error_categories": sorted(ERROR_INFO),
                    **system_metrics()})
            if path == "/job-progress":
                if not self._authorized():
                    return self._send(401, {"error": "unauthorized"})
                query = urllib.parse.parse_qs(
                    urllib.parse.urlsplit(self.path).query)
                job_id = (query.get("id") or [""])[0]
                try:
                    with open(progress_path(job_id), encoding="utf-8") as f:
                        return self._send(200, json.load(f))
                except (OSError, ValueError):
                    return self._send(200, {})
            if path.startswith("/fl/"):
                return self._file_link_download(path[4:])
            if path.startswith("/d/") and "/" in path[3:]:
                return self._proxy_download(path)
            if path.startswith("/d/"):
                return self._download(path[3:])
            return self._send(404, {"error": "not found"})


        def _file_link_download(self, token):
            """Serve a File Link file range directly from Telegram via
            this worker's own session. Token HMAC'd by Oracle with
            ORCHESTRATOR_SECRET. Any pre-header failure 302s back to
            Oracle (?origin=1) so downloads never die here."""
            import base64 as _b64
            fallback = None
            try:
                raw, sig = token.rsplit(".", 1)
                want = hmac.new((SECRET or "").encode(),
                                ("fl:" + raw).encode(),
                                hashlib.sha256).hexdigest()[:32]
                if not SECRET or not hmac.compare_digest(want, sig):
                    return self._send(403, {"error": "bad link"})
                meta = json.loads(_b64.urlsafe_b64decode(
                    raw + "=" * (-len(raw) % 4)))
                if time.time() > int(meta.get("exp") or 0):
                    return self._send(410, {"error": "link expired"})
                origin = os.environ.get(
                    "FILE_LINK_ORIGIN_URL",
                    "http://161.33.129.16:8081").rstrip("/")
                if meta.get("fallback"):
                    fallback = origin + meta["fallback"]
                size = int(meta.get("size") or 0)
                start, end = 0, size - 1
                rng = self.headers.get("Range", "")
                if rng.startswith("bytes=") and size:
                    lo, _, hi = rng[6:].partition("-")
                    try:
                        if lo: start = int(lo)
                        if hi: end = min(int(hi), size - 1)
                        if not lo and hi:
                            start = max(0, size - int(hi)); end = size - 1
                    except ValueError:
                        start, end = 0, size - 1
                    if start > end or start >= size:
                        self.send_response(416)
                        self.send_header("Content-Range", f"bytes */{size}")
                        self.send_header("Content-Length", "0")
                        self.end_headers(); return
                length = end - start + 1 if size else 0
                # Fetch first chunk BEFORE headers: failure = fallback.
                chunks = _tg_range_chunks(meta, start, length)
                first = next(chunks, b"")
                if not first and length:
                    raise RuntimeError("empty telegram read")
                self.send_response(206 if rng else 200)
                self.send_header("Content-Type", meta.get("mime")
                                 or "application/octet-stream")
                self.send_header("Accept-Ranges", "bytes")
                if length:
                    self.send_header("Content-Length", str(length))
                name = os.path.basename(str(meta.get("name") or "file"))
                self.send_header("Content-Disposition",
                                 f'attachment; filename="{name}"')
                if rng and size:
                    self.send_header("Content-Range",
                                     f"bytes {start}-{end}/{size}")
                self.end_headers(); self._fl_headers = True
                if getattr(self, "command", "") == "HEAD":
                    return
                with _lock: _state["active_downloads"] += 1
                try:
                    sent = 0
                    for chunk in [first] if first else []:
                        self.wfile.write(chunk); sent += len(chunk)
                    for chunk in chunks:
                        self.wfile.write(chunk); sent += len(chunk)
                    with _lock: _state["egress_bytes"] += sent
                finally:
                    with _lock: _state["active_downloads"] -= 1
            except Exception:
                if fallback and not getattr(self, "_fl_headers", False):
                    try:
                        self.send_response(302)
                        self.send_header("Location", fallback)
                        self.send_header("Content-Length", "0")
                        self.end_headers(); return
                    except Exception:
                        pass
                return self._send(502, {"error": "worker download failed"})

        def _proxy_download(self, path):
            """File Link accelerator: parallel Range-fetch the signed
            /d/ link from the origin bot (Render) in 2 MiB segments,
            stream in-order direct worker->user. Origin validates
            the signature; worker never sees bot secrets. Honors
            user Range; HEAD probes origin only."""
            origin = os.environ.get(
                "ORIGIN_URL", "https://anonn-g7sh.onrender.com").rstrip("/")
            url = origin + path
            rng = self.headers.get("Range", "")
            # Probe size/headers via origin HEAD (Range ignored there
            # is fine: Content-Length = full size).
            try:
                req = urllib.request.Request(url, method="HEAD")
                req.add_header("User-Agent", "AnonnWorker/1.0")
                with urllib.request.urlopen(req, timeout=30) as r:
                    size = int(r.headers.get("Content-Length") or 0)
                    ctype = r.headers.get("Content-Type",
                                          "application/octet-stream")
                    disp = r.headers.get("Content-Disposition", "")
            except Exception as e:
                code = getattr(e, "code", 502)
                return self._send(code if code in (403, 404, 410)
                                  else 502, {"error": "origin error"})
            if not size:
                return self._send(502, {"error": "origin no size"})
            start, end = 0, size - 1
            if rng.startswith("bytes="):
                lo, _, hi = rng[6:].partition("-")
                try:
                    if lo: start = int(lo)
                    if hi: end = min(int(hi), size - 1)
                    if not lo and hi:  # suffix range
                        start = max(0, size - int(hi)); end = size - 1
                except ValueError:
                    start, end = 0, size - 1
                if start > end or start >= size:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.end_headers(); return
            length = end - start + 1
            self.send_response(206 if rng else 200)
            self.send_header("Content-Type", ctype)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(length))
            if disp: self.send_header("Content-Disposition", disp)
            if rng:
                self.send_header("Content-Range",
                                 f"bytes {start}-{end}/{size}")
            self.end_headers()
            if getattr(self, "command", "") == "HEAD":
                return
            # Stream chunks in-order AS THEY ARRIVE. Never buffer a
            # whole segment first: origin aggregate is ~0.3MB/s, so
            # buffering 2MiB x6 meant ~40s of zero progress and
            # phones killed the download as "not working".
            import queue as _queue
            seg = 512 * 1024
            width = 3
            offsets = list(range(start, end + 1, seg))
            stop = threading.Event()
            def fetch(off, ln, q):
                sent = 0
                for attempt in range(4):
                    if sent >= ln or stop.is_set():
                        break
                    try:
                        rq = urllib.request.Request(url)
                        rq.add_header("User-Agent", "AnonnWorker/1.0")
                        rq.add_header("Range",
                                      f"bytes={off+sent}-{off+ln-1}")
                        with urllib.request.urlopen(rq, timeout=60) as r:
                            while sent < ln and not stop.is_set():
                                chunk = r.read1(65536)
                                if not chunk:
                                    break
                                chunk = chunk[:ln - sent]
                                sent += len(chunk)
                                while not stop.is_set():
                                    try:
                                        q.put(chunk, timeout=5); break
                                    except _queue.Full:
                                        continue
                    except Exception:
                        time.sleep(1 + attempt)
                q.put(None if sent >= ln else False)
            with _lock: _state["active_downloads"] += 1
            try:
                queues = {}
                def launch(j):
                    q = _queue.Queue(maxsize=16)
                    queues[j] = q
                    threading.Thread(
                        target=fetch,
                        args=(offsets[j],
                              min(seg, end + 1 - offsets[j]), q),
                        daemon=True).start()
                for j in range(min(width, len(offsets))):
                    launch(j)
                for idx in range(len(offsets)):
                    q = queues.pop(idx)
                    ok = False
                    while True:
                        item = q.get()
                        if item is None:
                            ok = True; break
                        if item is False:
                            break
                        self.wfile.write(item)
                        with _lock:
                            _state["egress_bytes"] += len(item)
                    self.wfile.flush()
                    if not ok:
                        break  # truncated: close, client can resume
                    if idx + width < len(offsets):
                        launch(idx + width)
            except Exception:
                pass
            finally:
                stop.set()
                with _lock: _state["active_downloads"] -= 1

        def _download(self, token):
            job_id, state = check_link_token(token)
            if state == "expired":
                return self._send(410, {"error": "link expired"})
            if state != "ok":
                return self._send(403, {"error": "bad link"})
            with _lock:
                path = _state["jobs"].get(job_id)
            if not path or not os.path.exists(path):
                return self._send(404, {"error": "file gone"})
            size = os.path.getsize(path)
            start, end = 0, size - 1
            rng = self.headers.get("Range", "")
            if rng.startswith("bytes="):
                lo, _, hi = rng[6:].partition("-")
                try:
                    if lo: start = int(lo)
                    if hi: end = min(int(hi), size - 1)
                except ValueError: start, end = 0, size-1
                if start > end or start >= size:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.end_headers()
                    return
            length = end - start + 1
            with _lock:
                overloaded = _state["active_downloads"] >= MAX_CONCURRENT
                _state["active_downloads"] += 1
            try:
                self._serve_download(path, start, length, size, rng,
                                     overloaded)
            finally:
                with _lock:
                    _state["active_downloads"] -= 1

        def _serve_download(self, path, start, length, size, rng,
                            overloaded):
            end = start + length - 1
            self.send_response(206 if rng else 200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(length))
            self.send_header("Content-Disposition",
                             f'attachment; filename="{os.path.basename(path)}"')
            if overloaded:
                # Header-safe ASCII twin of OVERLOAD_WARNING.
                self.send_header("X-Anonn-Overloaded", "1")
                self.send_header(
                    "X-Anonn-Warning",
                    "Servers overloaded - download started, "
                    "but speed will be slow.")
            if rng:
                self.send_header("Content-Range",
                                 f"bytes {start}-{end}/{size}")
            self.end_headers()
            with open(path, "rb") as f:
                f.seek(start)
                left = length
                while left > 0:
                    chunk = f.read(min(1024 * 1024, left))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    left -= len(chunk)
            with _lock:
                _state["egress_bytes"] += length

        def _authorized(self):
            return bool(SECRET) and hmac.compare_digest(
                f"Bearer {SECRET}",
                self.headers.get("Authorization", ""))

        def _job_cancel(self):
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            try:
                n = min(int(self.headers.get("Content-Length") or 0), 10_000)
                job_id = json.loads(self.rfile.read(n))["job_id"]
            except Exception:
                return self._send(400, {"error": "bad request"})
            with _lock:
                running = (_registry.get(str(job_id)) or {}).get(
                    "status") == "running"
            if running:
                open(progress_path(job_id) + ".cancel", "w").close()
            return self._send(200, {"ok": True, "cancelling": running})

        def do_POST(self):
            try: return self._post()
            except Exception as e: return self._send(500,{"error":"internal","error_type":_error_type(e),"category":"server_failure"})
        def _post(self):
            if self.path.split("?")[0] == "/remote-extract":
                return self._remote_extract()
            if self.path.split("?")[0] == "/standalone-extract":
                return self._standalone_extract()
            if self.path.split("?")[0] == "/job-cancel":
                return self._job_cancel()
            if self.path.split("?")[0] in ("/admin/clean","/admin/restart"):
                if not SECRET or not hmac.compare_digest(f"Bearer {SECRET}",self.headers.get("Authorization","")):
                    return self._send(401,{"error":"unauthorized"})
                import glob,shutil
                freed=0
                for pat in ("/tmp/anonn-*","/tmp/work/*"):
                    for x in glob.glob(pat):
                        try:
                            freed+=os.path.getsize(x) if os.path.isfile(x) else sum(os.path.getsize(os.path.join(r,f)) for r,_,fs in os.walk(x) for f in fs)
                            shutil.rmtree(x,ignore_errors=True) if os.path.isdir(x) else os.remove(x)
                        except Exception: pass
                self._send(200,{"ok":True,"freed_mb":round(freed/1e6,1)})
                if self.path.split("?")[0]=="/admin/restart":
                    import threading; threading.Timer(1,lambda:os._exit(0)).start()
                return
            if self.path.split("?")[0] != "/jobs":
                return self._send(404, {"error": "not found"})
            try: n = min(int(self.headers.get("Content-Length") or 0), 10_000_000)
            except Exception: n = 0
            raw = self.rfile.read(n) if n else b""
            if not SECRET:
                return self._send(503, {"error": "worker not configured"})
            if not hmac.compare_digest(
                    sign(SECRET, raw),
                    self.headers.get("X-Anonn-Signature", "")):
                return self._send(401, {"error": "bad signature"})
            try:
                job = json.loads(raw or b"{}")
            except ValueError:
                return self._send(400, {"error": "bad json"})
            pw = (job.get("payload") or {}).get("password")
            if job.get("kind") in ASYNC_KINDS and MANAGER_URL:
                def work():
                    try:
                        callback(job["job_id"], True, run_job(job))
                    except Exception as e:  # noqa: BLE001
                        callback(job["job_id"], False, error_dict(e, pw))
                threading.Thread(target=work, daemon=True).start()
                return self._send(202, {"status": "accepted",
                                        "job_id": job.get("job_id")})
            try:
                return self._send(200, run_job(job))
            except Exception as e:  # noqa: BLE001
                d = error_dict(e, pw)
                code = {"disk_full": 507, "timeout": 504,
                        "server_busy": 429}.get(
                            d["category"],
                            422 if d["cause"] == "user" else 500)
                return self._send(code, d)

        def _standalone_extract(self):
            # Worker does everything: Telegram download/preview/
            # extract/upload. Payload may carry `password` (sent by
            # the bot only to this selected worker, Bearer auth);
            # standalone.py passes it to 7z via pty prompt, never
            # argv/logs, and deletes the job file after reading it.
            # job_id deduped + extract hard cap: retries never
            # double-upload, tiny servers never take a 2nd extract.
            if not SECRET or not hmac.compare_digest(
                    f"Bearer {SECRET}",
                    self.headers.get("Authorization", "")):
                return self._send(401, {"error": "unauthorized"})
            try:
                n = min(int(self.headers.get("Content-Length") or 0),
                        1_000_000)
            except Exception:
                n = 0
            raw = self.rfile.read(n) if n else b"{}"
            try:
                payload = json.loads(raw or b"{}")
            except ValueError:
                return self._send(400, error_dict(
                    JobError("bad_archive", "bad json")))
            job_id = payload.get("job_id") or payload.get(
                "idempotency_key")
            seen = registry_begin(job_id)
            if seen is not None:
                if seen["status"] == "done":
                    return self._send(200, {**(seen["result"] or {}),
                                            "duplicate": True})
                return self._send(409, {**JobError("duplicate").as_dict(),
                                        "status": "running",
                                        "duplicate": True})
            script = os.path.join(os.path.dirname(
                os.path.abspath(__file__)), "standalone.py")
            if not os.path.isfile(script):
                registry_release(job_id)
                return self._send(501, error_dict(JobError(
                    "server_failure", "standalone not installed")))
            if not _extract_slot_acquire():
                # Not a failure of the job: release the dedupe claim
                # so the bot's retry (here or elsewhere) can run it.
                with _lock:
                    _registry.pop(str(job_id), None)
                return self._send(429, JobError("server_busy").as_dict())
            tmp = None
            ok = False
            try:
                fd, tmp = tempfile.mkstemp(dir=WORK_DIR, suffix=".json")
                if job_id:
                    progress_clear(progress_path(job_id))
                    raw = json.dumps(
                        {**payload, "progress_file": progress_path(job_id)}
                    ).encode()
                else:
                    payload.pop("progress_file", None)
                    raw = json.dumps(payload).encode()
                with os.fdopen(fd, "wb") as f:
                    f.write(raw)
                returncode, stdout = _run_standalone_process(
                    script, tmp, timeout=7200)
                lines = [l for l in stdout.strip().splitlines() if l]
                result = json.loads(lines[-1]) if lines else {}
                if returncode == 0 and result.get("ok"):
                    ok = True
                    registry_finish(job_id, result)
                    return self._send(200, result)
                # stderr can carry paths/secrets: category only.
                result = result or error_dict(
                    JobError("server_failure"))
                if "category" not in result:
                    result = {**error_dict(JobError("server_failure")),
                              **result}
                if result.get("partial") or \
                        result.get("category") == "timeout":
                    registry_finish(job_id, result)
                else:
                    registry_release(job_id)
                code = {"disk_full": 507, "timeout": 504,
                        "server_busy": 429}.get(
                            result.get("category"),
                            422 if result.get("cause") == "user" else 500)
                return self._send(code, result)
            except subprocess.TimeoutExpired:
                d = JobError("timeout").as_dict()
                registry_finish(job_id, d)
                return self._send(504, d)
            except Exception as e:
                d = error_dict(e, payload.get("password"))
                registry_release(job_id)
                return self._send(500, d)
            finally:
                _extract_slot_release(ok)
                if job_id:
                    progress_clear(progress_path(job_id))
                if tmp:
                    try: os.unlink(tmp)
                    except OSError: pass

        def _remote_extract(self):
            # Raw archive body, Bearer SECRET. Returns zip of outputs.
            # Optional headers: X-Selected (base64 JSON list),
            # X-Archive-Password (base64), X-Limits-Exempt: 1.
            # Same safety gate as standalone; failures structured.
            import base64, tempfile
            if not SECRET or not hmac.compare_digest(
                    f"Bearer {SECRET}",
                    self.headers.get("Authorization", "")):
                return self._send(401, {"error": "unauthorized"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except Exception:
                n = 0
            if n <= 0:
                return self._send(400, JobError(
                    "bad_archive", "empty archive").as_dict())
            selected = None
            sel = self.headers.get("X-Selected", "")
            if sel:
                try:
                    selected = json.loads(base64.b64decode(sel).decode())
                except Exception:
                    selected = None
            password = None
            pw_hdr = self.headers.get("X-Archive-Password", "")
            if pw_hdr:
                try:
                    password = base64.b64decode(pw_hdr).decode() or None
                except Exception:
                    password = None
            limits_exempt = self.headers.get("X-Limits-Exempt") == "1"
            name = os.path.basename(
                self.headers.get("X-Filename") or "archive.zip")
            if not _extract_slot_acquire():
                return self._send(429, JobError("server_busy").as_dict())
            tmp = tempfile.mkdtemp(dir=WORK_DIR)
            ok = False
            try:
                ensure_disk(n, tmp)
                src = os.path.join(tmp, name)
                left = n
                with open(src, "wb") as f:
                    while left > 0:
                        chunk = self.rfile.read(min(1024 * 1024, left))
                        if not chunk:
                            break
                        f.write(chunk); left -= len(chunk)
                if left > 0:
                    raise JobError("bad_archive", "truncated upload")
                dest = os.path.join(tmp, "out"); os.makedirs(dest)
                seven = shutil.which("7z") or shutil.which("7zz")
                if seven:
                    entries = list_archive(seven, src, password=password)
                    info = validate_entries(entries, n, limits_exempt)
                    if any(e.get("encrypted") for e in entries) \
                            and not password:
                        raise JobError("password_required")
                    need = sum(e["size"] for e in entries
                               if not e.get("is_dir")
                               and (not selected
                                    or e["name"] in selected))
                    ensure_disk(need, tmp)
                    outputs = extract_archive(
                        seven, src, dest, password=password,
                        selected=selected, limits_exempt=limits_exempt,
                        max_extracted_bytes=need)
                elif zipfile.is_zipfile(src):
                    job = {"job_id": os.path.basename(tmp),
                           "payload": {"file_path": src,
                                       "password": password,
                                       "selected": selected,
                                       "limits_exempt": limits_exempt}}
                    # handle_unzip writes under WORK_DIR/<id>-out;
                    # point it at our tmp by a symlink-free copy path:
                    result = handle_unzip(job)
                    out_dir = _safe_join(WORK_DIR,
                                         job["job_id"] + "-out")
                    outputs = [os.path.join(out_dir, rel)
                               for rel in result["extracted"]]
                    dest = out_dir
                else:
                    raise JobError("bad_archive")
                if not outputs:
                    raise JobError("bad_archive", "nothing extracted")
                out_zip = os.path.join(tmp, "outputs.zip")
                ensure_disk(sum(os.path.getsize(o) for o in outputs), tmp)
                with zipfile.ZipFile(out_zip, "w",
                                     zipfile.ZIP_STORED) as z:
                    for path in outputs:
                        z.write(path, os.path.relpath(path, dest))
                size = os.path.getsize(out_zip)
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Length", str(size))
                self.send_header("X-Count", str(len(outputs)))
                self.end_headers()
                with open(out_zip, "rb") as f:
                    shutil.copyfileobj(f, self.wfile, 1024 * 1024)
                with _lock:
                    _state["egress_bytes"] += size
                ok = True
                return
            except JobError as e:
                d = e.as_dict()
                code = {"disk_full": 507, "timeout": 504}.get(
                    d["category"], 422 if d["cause"] == "user" else 500)
                return self._send(code, d)
            except Exception as e:
                return self._send(500, error_dict(e, password))
            finally:
                password = None
                _extract_slot_release(ok)
                shutil.rmtree(tmp, ignore_errors=True)
                # zipfile fallback outputs live beside tmp
                shutil.rmtree(_safe_join(
                    WORK_DIR, os.path.basename(tmp) + "-out"),
                    ignore_errors=True)

    return H


def main():
    from http.server import ThreadingHTTPServer
    threading.Thread(target=heartbeat_loop, daemon=True).start()
    try: port = int(os.environ.get("PORT") or os.environ.get("SERVER_PORT") or "8080")
    except Exception: port = 8080
    while True:  # auto-restart: never die on bind/serve errors
        try:
            print(f"Anonn worker {WORKER_ID} on :{port}", flush=True)
            ThreadingHTTPServer.daemon_threads = True
            ThreadingHTTPServer.request_queue_size = 1024
            ThreadingHTTPServer.allow_reuse_address = True
            ThreadingHTTPServer(("0.0.0.0", port), make_handler()).serve_forever(poll_interval=0.5)
        except KeyboardInterrupt: raise
        except Exception as e:
            print(f"worker restart after: {e}", flush=True); time.sleep(2)


if __name__ == "__main__":
    while True:
        try: main()
        except KeyboardInterrupt: break
        except Exception: time.sleep(2)
