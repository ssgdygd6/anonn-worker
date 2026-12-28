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
    MAX_CONCURRENT       default 2 (512MB hosts: 2, Modal: 20)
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
"""
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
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
MAX_CONCURRENT = max(1, _env_num("MAX_CONCURRENT", "2", int))
OVERLOAD_WARNING = ("⚠️ Servers overloaded — download started, "
                    "but speed will be slow.")
WORK_DIR = os.environ.get("WORK_DIR", "work")
EGRESS_GB_MONTH = _env_num("EGRESS_GB_MONTH", "0", float)
ASYNC_KINDS = {"unzip", "convert"}  # long jobs callback instead of blocking

try: os.makedirs(WORK_DIR, exist_ok=True)
except Exception: WORK_DIR="/tmp/anonn-work"; os.makedirs(WORK_DIR, exist_ok=True)
_lock = threading.Lock()
_state = {"active": 0, "active_downloads": 0, "done": 0, "failed": 0,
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
    try:
        u=shutil.disk_usage("/")
        m["disk_free_gb"]=round(u.free/1e9,1);m["disk_total_gb"]=round(u.total/1e9,1)
    except Exception: pass
    cap_disk=_env_num("DISK_TOTAL_GB","0",float)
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
    q = _q.Queue(maxsize=16)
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
                left = length
                async for chunk in client.iter_download(
                        msg.media, offset=start,
                        limit=length if length else None,
                        chunk_size=512 * 1024):
                    if left and len(chunk) > left:
                        chunk = chunk[:left]
                    q.put(chunk)
                    if left:
                        left -= len(chunk)
                        if left <= 0:
                            break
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
    if payload.get("file_path"):
        shutil.copyfile(payload["file_path"], path)
    elif payload.get("source_url"):
        with urllib.request.urlopen(payload["source_url"], timeout=600) as r, \
                open(path, "wb") as f:
            shutil.copyfileobj(r, f, 1024 * 1024)
    else:
        raise ValueError("download job needs file_path or source_url")
    with _lock:
        _state["jobs"][job["job_id"]] = path
    token = job.get("link_token") or ""
    return {"download_url": f"{PUBLIC_BASE_URL}/d/{token}",
            "filename": name, "size_bytes": os.path.getsize(path)}


def handle_unzip(job):
    """Payload: {file_path, password?}. Lists + extracts safely
    (zip-slip guarded). Real bot wires Telegram in/out around this."""
    payload = job.get("payload", {})
    src = payload["file_path"]
    dest = _safe_join(WORK_DIR, job["job_id"] + "-out")
    os.makedirs(dest, exist_ok=True)
    names = []
    with zipfile.ZipFile(src) as z:
        for info in z.infolist():
            target = _safe_join(dest, info.filename)  # raises on ../
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(info, pwd=(payload.get("password") or "").encode()
                        or None) as r, open(target, "wb") as f:
                shutil.copyfileobj(r, f, 1024 * 1024)
            names.append(info.filename)
    return {"extracted": names, "count": len(names)}


HANDLERS = {"generic": handle_echo, "quote": handle_echo,
            "download": handle_download, "unzip": handle_unzip,
            "convert": handle_echo}  # convert: plug ffmpeg/Pillow here


def run_job(job):
    """Start NOW, always. Past MAX_CONCURRENT the job is flagged
    overloaded + warning instead of waiting in a queue; handlers
    stream in bounded chunks so parallel jobs share bandwidth/CPU
    (slower each) rather than piling up memory."""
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
        return result
    except Exception:
        with _lock:
            _state["failed"] += 1
        raise
    finally:
        with _lock:
            _state["active"] -= 1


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
            except Exception:
                return self._send(200,{"ok":True,"worker_id":WORKER_ID}) if self.path.split("?")[0] in ("/","/health","/status") else self._send(500,{"error":"internal"})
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
                    "uptime_s": int(time.time() - s["started"]), **system_metrics()})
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

        def do_POST(self):
            try: return self._post()
            except Exception: return self._send(500,{"error":"internal"})
        def _post(self):
            if self.path.split("?")[0] == "/remote-extract":
                return self._remote_extract()
            if self.path.split("?")[0] == "/standalone-extract":
                return self._standalone_extract()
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
            if job.get("kind") in ASYNC_KINDS and MANAGER_URL:
                def work():
                    try:
                        callback(job["job_id"], True, run_job(job))
                    except Exception as e:  # noqa: BLE001
                        callback(job["job_id"], False, {"error": str(e)})
                threading.Thread(target=work, daemon=True).start()
                return self._send(202, {"status": "accepted",
                                        "job_id": job.get("job_id")})
            try:
                return self._send(200, run_job(job))
            except Exception as e:  # noqa: BLE001
                return self._send(500, {"error": str(e)})

        def _standalone_extract(self):
            # Worker does everything: Telegram download/extract/upload.
            import subprocess, tempfile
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
            script = os.path.join(os.path.dirname(
                os.path.abspath(__file__)), "standalone.py")
            if not os.path.isfile(script):
                return self._send(501, {"error": "standalone not installed"})
            with _lock:
                _state["active"] += 1
            tmp = None
            try:
                fd, tmp = tempfile.mkstemp(dir=WORK_DIR, suffix=".json")
                with os.fdopen(fd, "wb") as f:
                    f.write(raw)
                r = subprocess.run([sys.executable, script, tmp],
                                   capture_output=True, text=True,
                                   timeout=7200)
                lines = [l for l in r.stdout.strip().splitlines() if l]
                result = json.loads(lines[-1]) if lines else {}
                if r.returncode == 0 and result.get("ok"):
                    with _lock:
                        _state["done"] += 1
                    return self._send(200, result)
                with _lock:
                    _state["failed"] += 1
                return self._send(422, result or
                                  {"error": r.stderr[-300:]})
            except Exception as e:
                return self._send(500, {"error": str(e)[:200]})
            finally:
                with _lock:
                    _state["active"] -= 1
                if tmp:
                    try: os.unlink(tmp)
                    except OSError: pass
        def _remote_extract(self):
            # Raw archive body, Bearer SECRET. Returns zip of outputs.
            # Password archives never come here (bot keeps them local).
            import base64, subprocess, tempfile
            if not SECRET or not hmac.compare_digest(
                    f"Bearer {SECRET}",
                    self.headers.get("Authorization", "")):
                return self._send(401, {"error": "unauthorized"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except Exception:
                n = 0
            if n <= 0:
                return self._send(400, {"error": "empty archive"})
            selected = None
            sel = self.headers.get("X-Selected", "")
            if sel:
                try:
                    selected = json.loads(
                        base64.b64decode(sel).decode())
                except Exception:
                    selected = None
            name = os.path.basename(
                self.headers.get("X-Filename") or "archive.zip")
            with _lock:
                _state["active"] += 1
            tmp = tempfile.mkdtemp(dir=WORK_DIR)
            try:
                src = os.path.join(tmp, name)
                left = n
                with open(src, "wb") as f:
                    while left > 0:
                        chunk = self.rfile.read(min(1024 * 1024, left))
                        if not chunk:
                            break
                        f.write(chunk); left -= len(chunk)
                dest = os.path.join(tmp, "out"); os.makedirs(dest)
                seven = shutil.which("7z") or shutil.which("7zz")
                if seven:
                    cmd = [seven, "x", "-y", f"-o{dest}", "--", src]
                    if selected:
                        cmd += selected
                    r = subprocess.run(cmd, capture_output=True,
                                       timeout=3600)
                    if r.returncode != 0:
                        return self._send(422, {"error": "extract failed"})
                else:
                    with zipfile.ZipFile(src) as z:
                        for info in z.infolist():
                            if info.is_dir():
                                continue
                            if selected and info.filename not in selected:
                                continue
                            target = _safe_join(dest, info.filename)
                            os.makedirs(os.path.dirname(target),
                                        exist_ok=True)
                            with z.open(info) as rr, open(target, "wb") as ff:
                                shutil.copyfileobj(rr, ff, 1024 * 1024)
                out_zip = os.path.join(tmp, "outputs.zip")
                count = 0
                with zipfile.ZipFile(out_zip, "w",
                                     zipfile.ZIP_STORED) as z:
                    for root, _dirs, files in os.walk(dest):
                        for fn in files:
                            p = os.path.join(root, fn)
                            z.write(p, os.path.relpath(p, dest))
                            count += 1
                if not count:
                    return self._send(422, {"error": "nothing extracted"})
                size = os.path.getsize(out_zip)
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Length", str(size))
                self.send_header("X-Count", str(count))
                self.end_headers()
                with open(out_zip, "rb") as f:
                    shutil.copyfileobj(f, self.wfile, 1024 * 1024)
                with _lock:
                    _state["done"] += 1
                    _state["egress_bytes"] += size
                return
            except Exception as e:
                with _lock:
                    _state["failed"] += 1
                try:
                    return self._send(500, {"error": str(e)[:200]})
                except Exception:
                    return
            finally:
                with _lock:
                    _state["active"] -= 1
                shutil.rmtree(tmp, ignore_errors=True)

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
