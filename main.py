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


def system_metrics():
    """Cheap live CPU/RAM/GPU for the owner Servers view.
    CPU = 1-min loadavg / cores; RAM from /proc/meminfo; GPU only
    if nvidia-smi exists (free hosts usually: none -> None)."""
    m={"cpu_pct":None,"ram_used_mb":None,"ram_total_mb":None,"gpu_pct":None,"disk_free_gb":None,"disk_total_gb":None}
    try: m["cpu_pct"]=round(min(100,os.getloadavg()[0]/max(1,os.cpu_count() or 1)*100),1)
    except Exception: pass
    try:
        d={}
        for line in open("/proc/meminfo"):
            k,v=line.split(":",1); d[k]=int(v.split()[0])//1024
        m["ram_total_mb"]=d.get("MemTotal"); m["ram_used_mb"]=d["MemTotal"]-d.get("MemAvailable",0)
    except Exception: pass
    try:
        out=subprocess.run(["nvidia-smi","--query-gpu=utilization.gpu","--format=csv,noheader,nounits"],capture_output=True,text=True,timeout=2)
        if out.returncode==0 and out.stdout.strip(): m["gpu_pct"]=float(out.stdout.splitlines()[0])
    except Exception: pass
    import shutil; u=shutil.disk_usage("/"); m["disk_free_gb"]=round(u.free/1e9,1); m["disk_total_gb"]=round(u.total/1e9,1); return m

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
            if path.startswith("/d/"):
                return self._download(path[3:])
            return self._send(404, {"error": "not found"})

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
            path = self.path.split("?")[0]
            if path in ("/admin/clean", "/admin/restart"):
                if not SECRET:
                    return self._send(503, {"error": "worker not configured"})
                if not hmac.compare_digest(self.headers.get("Authorization", ""), f"Bearer {SECRET}"):
                    return self._send(401, {"error": "unauthorized"})
                freed = deleted = 0
                targets = []
                for base, prefix in (("/tmp", "anonn-"), ("/tmp/work", "")):
                    try:
                        targets += [os.path.join(base, n) for n in os.listdir(base) if n.startswith(prefix)]
                    except OSError:
                        pass
                for target in targets:
                    size = 0
                    try:
                        if os.path.isdir(target) and not os.path.islink(target):
                            for root, _dirs, files in os.walk(target):
                                for name in files:
                                    try:
                                        size += os.path.getsize(os.path.join(root, name))
                                    except OSError:
                                        pass
                            shutil.rmtree(target, ignore_errors=True)
                        else:
                            size = os.path.getsize(target)
                            os.remove(target)
                    except OSError:
                        continue
                    if not os.path.lexists(target):
                        freed += size
                        deleted += 1
                if path == "/admin/restart":
                    threading.Timer(1.0, lambda: os._exit(0)).start()
                return self._send(200, {"ok": True, "freed_mb": round(freed / 1048576, 2), "deleted": deleted})
            if path != "/jobs":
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
