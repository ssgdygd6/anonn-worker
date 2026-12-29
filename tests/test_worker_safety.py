#!/usr/bin/env python3
"""Worker safety/password/category tests. Run:
python3 tests/test_worker_safety.py  (or pytest)"""
import json
import os
import subprocess
import time
import stat
import sys
import tempfile
import threading
import urllib.error
import urllib.request
import zipfile

_TMP = tempfile.mkdtemp(prefix="anonn-worker-test-")
os.environ.setdefault("WORK_DIR", os.path.join(_TMP, "work"))
os.environ.setdefault("ORCHESTRATOR_SECRET", "test-secret")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import main as W  # noqa: E402
import standalone as S  # noqa: E402

FAKE7Z = r'''#!/usr/bin/env python3
import json, os, signal, subprocess, sys, time
argv_file = os.environ.get("FAKE7Z_ARGV")
if argv_file:
    open(argv_file, "a").write(json.dumps(sys.argv) + "\n")
pw = os.environ.get("FAKE7Z_PW")
if pw:
    sys.stdout.write("Enter password: "); sys.stdout.flush()
    line = sys.stdin.readline().rstrip("\n")
    if os.environ.get("FAKE7Z_ECHO_PW"):
        print("you typed " + line)
    if line != pw:
        print("Can not open encrypted archive. Wrong password"
              if line else "Can not open encrypted archive")
        sys.exit(2)
mode = sys.argv[1]
behavior = os.environ.get("FAKE7Z_BEHAVIOR", "ok")
src = sys.argv[sys.argv.index("--") + 1] if "--" in sys.argv else ""
src_base = os.path.basename(src)
if mode == "l" and "slowlist" in src_base:
    time.sleep(8)  # listing that only cancel can cut short
if mode == "l":
    entries = json.loads(os.environ.get("FAKE7Z_ENTRIES", "[]"))
    print("Path = archive.zip\nType = zip\n----------")
    for e in entries:
        print(f"Path = {e['name']}\nSize = {e.get('size', 0)}\n"
              f"Encrypted = {'+' if e.get('encrypted') else '-'}\n"
              f"Folder = {'+' if e.get('is_dir') else '-'}\n")
    sys.exit(0)
dest = [a[2:] for a in sys.argv if a.startswith("-o")][0]
os.makedirs(dest, exist_ok=True)
if "slow" in src_base or "stubborn" in src_base:
    # Slow extract with a child process in the same group: cancel
    # must kill BOTH, and only this job's group. "keep" finishes
    # sooner with exact output; "stubborn" ignores SIGTERM.
    if "stubborn" in src_base:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"])
    with open(dest + ".pids", "w") as f:
        f.write(f"{os.getpid()} {child.pid}")
    time.sleep(2 if "keep" in src_base else 8)
    try:
        child.terminate()
        child.wait(timeout=5)
    except Exception:
        pass
    with open(os.path.join(dest, "hello.txt"), "w") as f:
        f.write("keep-exact" if "keep" in src_base else "hi")
elif behavior == "bomb":
    with open(os.path.join(dest, "big.bin"), "wb") as f:
        f.write(b"\0" * (5 * 1024 * 1024))
    time.sleep(3)
elif behavior == "symlink":
    os.symlink("/etc/passwd", os.path.join(dest, "evil"))
elif behavior == "hardlink":
    outside = os.path.join(os.path.dirname(dest), "outside-secret")
    open(outside, "w").write("secret")
    os.link(outside, os.path.join(dest, "evil"))
else:
    open(os.path.join(dest, "hello.txt"), "w").write("hi")
print("Everything is Ok")
'''


def fake7z():
    path = os.path.join(_TMP, "fake7z")
    with open(path, "w") as f:
        f.write(FAKE7Z)
    os.chmod(path, 0o755)
    return path


def expect_category(fn, category):
    try:
        fn()
    except (W.JobError, S.JobError) as e:
        assert e.category == category, (e.category, category)
        return e
    raise AssertionError(f"expected JobError {category}")


def test_validate_entries_both_modules():
    for mod in (W, S):
        ok = mod.validate_entries(
            [{"name": "a/b.txt", "size": 10}], archive_bytes=100)
        assert ok == {"file_count": 1, "total_extracted_bytes": 10}
        for bad in ("../evil", "a/../../evil", "/etc/passwd",
                    "C:\\evil", "a\\..\\evil"):
            expect_category(
                lambda b=bad: mod.validate_entries(
                    [{"name": b, "size": 1}]), "unsafe_path")
        expect_category(lambda: mod.validate_entries(
            [{"name": "x", "size": 1, "symlink": True}]), "unsafe_path")
        many = [{"name": f"f{i}", "size": 1} for i in range(20001)]
        expect_category(lambda: mod.validate_entries(many),
                        "too_many_files")
        mod.validate_entries(many, limits_exempt=True)  # owner exempt
        deep = "/".join(["d"] * 40) + "/f"
        expect_category(lambda: mod.validate_entries(
            [{"name": deep, "size": 1}]), "too_many_files")
        mod.validate_entries([{"name": deep, "size": 1}],
                             limits_exempt=True)
        expect_category(lambda: mod.validate_entries(
            [{"name": "big", "size": 10 ** 9}],
            max_extracted_bytes=10 ** 6), "zip_bomb")
        # absurd ratio: 300MB out of a 100KB archive
        expect_category(lambda: mod.validate_entries(
            [{"name": "big", "size": 300 * 1024 * 1024}],
            archive_bytes=100 * 1024), "zip_bomb")
        # legit compressible small archive passes
        mod.validate_entries([{"name": "log", "size": 5 * 1024 * 1024}],
                             archive_bytes=50 * 1024)


def test_categories_refundable():
    for cat in ("server_failure", "server_busy", "disk_full", "timeout"):
        d = W.JobError(cat).as_dict()
        assert d["cause"] == "server" and d["refundable"] and d["retryable"]
    for cat in ("bad_archive", "password_wrong", "password_required",
                "zip_bomb", "too_many_files", "unsafe_path"):
        d = W.JobError(cat).as_dict()
        assert d["cause"] == "user" and not d["refundable"]
    assert W.error_dict(W.JobError("disk_full"))["category"] == "disk_full"
    assert W._scrub("pw is hunter2 ok", "hunter2") == "pw is *** ok"


def test_disk_full_gate():
    expect_category(lambda: W.ensure_disk(10 ** 15, _TMP), "disk_full")
    W.ensure_disk(1024, _TMP)


def test_password_via_pty_never_argv():
    seven = fake7z()
    argv_file = os.path.join(_TMP, "argv.log")
    os.environ["FAKE7Z_PW"] = "hunter2"
    os.environ["FAKE7Z_ARGV"] = argv_file
    os.environ["FAKE7Z_ECHO_PW"] = "1"
    os.environ["FAKE7Z_ENTRIES"] = json.dumps(
        [{"name": "hello.txt", "size": 2, "encrypted": True}])
    try:
        entries = S.list_archive(seven, "archive.zip", password="hunter2")
        assert entries[0]["encrypted"] and entries[0]["name"] == "hello.txt"
        dest = os.path.join(_TMP, "out-pw")
        outputs = S.extract_archive(seven, "archive.zip", dest,
                                    password="hunter2")
        assert [os.path.basename(o) for o in outputs] == ["hello.txt"]
        argv_log = open(argv_file).read()
        assert "hunter2" not in argv_log, argv_log  # never in argv
        # wrong password -> plain category, password not in message
        e = expect_category(
            lambda: S.list_archive(seven, "a.zip", password="wrong1"),
            "password_wrong")
        assert "wrong1" not in str(e)
        # no password for encrypted archive
        expect_category(lambda: S.list_archive(seven, "a.zip"),
                        "password_required")
        # output scrubbing even if 7z echoes the password back
        rc, out = S.run_7z([seven, "l", "-slt", "--", "a.zip"],
                           password="hunter2")
        assert "hunter2" not in out and "***" in out
    finally:
        for k in list(os.environ):
            if k.startswith("FAKE7Z"):
                del os.environ[k]


def test_extract_monitor_cap_and_link_scan():
    seven = fake7z()
    os.environ["FAKE7Z_BEHAVIOR"] = "bomb"
    try:
        expect_category(lambda: S.extract_archive(
            seven, "a.zip", os.path.join(_TMP, "out-bomb"),
            max_extracted_bytes=1024 * 1024), "zip_bomb")
    finally:
        del os.environ["FAKE7Z_BEHAVIOR"]
    for behavior in ("symlink", "hardlink"):
        os.environ["FAKE7Z_BEHAVIOR"] = behavior
        try:
            expect_category(lambda b=behavior: S.extract_archive(
                seven, "a.zip", os.path.join(_TMP, "out-" + b)),
                "unsafe_path")
        finally:
            del os.environ["FAKE7Z_BEHAVIOR"]


def _zip(path, entries):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return path


def test_handle_unzip_generic():
    z = _zip(os.path.join(_TMP, "ok.zip"), [("a.txt", "hello")])
    r = W.handle_unzip({"job_id": "t-ok", "payload": {"file_path": z}})
    assert r["extracted"] == ["a.txt"] and r["count"] == 1
    z = _zip(os.path.join(_TMP, "evil.zip"), [("../evil.txt", "x")])
    expect_category(lambda: W.handle_unzip(
        {"job_id": "t-evil", "payload": {"file_path": z}}), "unsafe_path")
    assert not os.path.exists(os.path.join(W.WORK_DIR, "t-evil-out"))
    # symlink entry via unix mode bits
    zpath = os.path.join(_TMP, "link.zip")
    with zipfile.ZipFile(zpath, "w") as zf:
        info = zipfile.ZipInfo("evil-link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    expect_category(lambda: W.handle_unzip(
        {"job_id": "t-link", "payload": {"file_path": zpath}}),
        "unsafe_path")
    # count cap + owner exempt
    z = _zip(os.path.join(_TMP, "many.zip"),
             [(f"f{i}.txt", "x") for i in range(5)])
    saved = W.EXTRACT_MAX_FILES
    W.EXTRACT_MAX_FILES = 3
    try:
        expect_category(lambda: W.handle_unzip(
            {"job_id": "t-many", "payload": {"file_path": z}}),
            "too_many_files")
        r = W.handle_unzip({"job_id": "t-many2", "payload": {
            "file_path": z, "limits_exempt": True}})
        assert r["count"] == 5
    finally:
        W.EXTRACT_MAX_FILES = saved
    # bad archive category
    bad = os.path.join(_TMP, "bad.zip")
    open(bad, "wb").write(b"not a zip at all" * 10)
    # 7z may exist on host and list it as bad_archive too; either way
    expect_category(lambda: W.handle_unzip(
        {"job_id": "t-bad", "payload": {"file_path": bad}}),
        "bad_archive")


def test_run_job_dedupe_and_registry():
    job = {"job_id": "dup-1", "kind": "generic",
           "payload": {"x": 1}}
    r1 = W.run_job(job)
    r2 = W.run_job(job)
    assert r1["echo"] == {"x": 1} and r2.get("duplicate") is True
    assert W.registry_begin("dup-2") is None
    seen = W.registry_begin("dup-2")
    assert seen["status"] == "running"
    W.registry_finish("dup-2", {"ok": True})
    assert W.registry_begin("dup-2")["result"] == {"ok": True}
    assert W._state["active"] == 0


def _serve():
    from http.server import ThreadingHTTPServer
    srv = ThreadingHTTPServer(("127.0.0.1", 0), W.make_handler())
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _post(url, raw, headers):
    req = urllib.request.Request(url, data=raw, method="POST",
                                 headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers


def test_http_standalone_dedupe_cap_auth():
    srv, base = _serve()
    try:
        auth = {"Authorization": "Bearer test-secret",
                "Content-Type": "application/json"}
        code, _, _ = _post(base + "/standalone-extract", b"{}",
                           {"Content-Type": "application/json"})
        assert code == 401
        body = json.dumps({"job_id": "sa-1", "parts": [],
                           "chat_id": 1}).encode()
        code1, raw1, _ = _post(base + "/standalone-extract", body, auth)
        # telethon missing here / no parts: structured failure, cached
        d1 = json.loads(raw1)
        assert "category" in d1, d1
        # regression: missing `import tempfile` made every standalone
        # job die NameError before spawning (Modal 500s 2026-12-29)
        assert d1.get("error_type") != "NameError", d1
        # clean failure releases the claim: retry re-runs (nothing
        # was delivered), it does NOT return a cached duplicate
        code2, raw2, _ = _post(base + "/standalone-extract", body, auth)
        d2 = json.loads(raw2)
        assert "category" in d2 and not d2.get("duplicate")
        # success/partial stays cached: no double-upload on retry
        assert W.registry_begin("sa-ok") is None
        W.registry_finish("sa-ok", {"ok": True, "sent": 3})
        assert W.registry_begin("sa-ok")["result"]["sent"] == 3
        # hard cap: hold the only slot, next extract = 429 server_busy
        saved = W.MAX_CONCURRENT
        W.MAX_CONCURRENT = 1
        assert W._extract_slot_acquire()
        try:
            code, raw, _ = _post(
                base + "/standalone-extract",
                json.dumps({"job_id": "sa-2", "parts": []}).encode(),
                auth)
            assert code == 429
            assert json.loads(raw)["category"] == "server_busy"
        finally:
            W._extract_slot_release(True)
            W.MAX_CONCURRENT = saved
        # busy rejection released the dedupe claim: retry can run
        assert W.registry_begin("sa-2") is None
        W.registry_finish("sa-2", {"ok": True})
        assert W._state["active"] == 0
        assert W._state["active_extracts"] == 0
    finally:
        srv.shutdown()


def test_http_remote_extract_categories():
    srv, base = _serve()
    try:
        auth = {"Authorization": "Bearer test-secret",
                "X-Filename": "a.zip"}
        z = _zip(os.path.join(_TMP, "remote.zip"), [("x.txt", "hi")])
        code, raw, headers = _post(base + "/remote-extract",
                                   open(z, "rb").read(), auth)
        if code == 200:  # zipfile fallback (no 7z) or real 7z path
            assert headers.get("X-Count") == "1"
        else:  # host 7z present but archive odd: still structured
            assert "category" in json.loads(raw)
        z = _zip(os.path.join(_TMP, "remote-evil.zip"),
                 [("../evil.txt", "x")])
        code, raw, _ = _post(base + "/remote-extract",
                             open(z, "rb").read(), auth)
        assert code == 422, (code, raw)
        assert json.loads(raw)["category"] == "unsafe_path"
    finally:
        srv.shutdown()


def test_progress_reporter_cancel_and_path():
    path = W.progress_path("../../evil-job")
    assert os.path.dirname(path) == os.path.abspath(W.WORK_DIR)
    assert "evil" not in os.path.basename(path)
    rep = S.Reporter(path)
    rep("downloading", 50, 100, 0, 2)
    with open(path, encoding="utf-8") as f:
        assert json.load(f) == {"phase": "downloading", "done": 50,
                                "total": 100, "files": 0,
                                "files_total": 2}
    assert rep.cancelled() is False
    open(path + ".cancel", "w").close()
    assert rep.cancelled() is True
    try:
        rep.check()
        raise AssertionError("cancel flag ignored")
    except S.Cancelled:
        pass
    # download/upload progress callbacks go through __call__
    try:
        rep("uploading", 1, 10, 0, 1)
        raise AssertionError("cancel flag ignored by callback")
    except S.Cancelled:
        pass
    W.progress_clear(path)
    assert not os.path.exists(path)
    assert not os.path.exists(path + ".cancel")


def test_progress_endpoint_and_cancel_http():
    srv, base = _serve()
    job_id = "prog-1"
    path = W.progress_path(job_id)
    try:
        assert W.registry_begin(job_id) is None
        S.Reporter(path)("extracting", 3, 10, 1, 4)
        req = urllib.request.Request(
            base + "/job-progress?id=" + job_id,
            headers={"Authorization": "Bearer " + "test-" + "secret"})
        with urllib.request.urlopen(req, timeout=10) as r:
            assert json.loads(r.read())["phase"] == "extracting"
        try:
            urllib.request.urlopen(
                base + "/job-progress?id=" + job_id, timeout=10)
            raise AssertionError("progress without auth served")
        except urllib.error.HTTPError as e:
            assert e.code == 401
        auth = {"Authorization": "Bearer " + "test-" + "secret",
                "Content-Type": "application/json"}
        code, raw, _ = _post(base + "/job-cancel",
                             json.dumps({"job_id": job_id}).encode(),
                             auth)
        assert code == 200 and json.loads(raw)["cancelling"] is True
        assert os.path.exists(path + ".cancel")
        code, raw, _ = _post(base + "/job-cancel",
                             json.dumps({"job_id": "nope"}).encode(),
                             auth)
        assert json.loads(raw)["cancelling"] is False
        assert not os.path.exists(W.progress_path("nope") + ".cancel")
    finally:
        W.registry_finish(job_id, {"ok": True})
        W.progress_clear(path)
        srv.shutdown()


def test_split_output_small_part_size():
    src = os.path.join(_TMP, "big.bin")
    data = bytes(range(256)) * 10  # 2560 bytes
    with open(src, "wb") as f:
        f.write(data)
    parts = S.split_output(src, part_size=1000)
    assert [os.path.basename(p) for p in parts] == [
        "big.bin.001", "big.bin.002", "big.bin.003"]
    assert not os.path.exists(src)  # original deleted before upload
    joined = b"".join(open(p, "rb").read() for p in parts)
    assert joined == data
    small = os.path.join(_TMP, "small.bin")
    open(small, "wb").write(b"hi")
    assert S.split_output(small, part_size=1000) == [small]
    assert os.path.exists(small)
    # cancel before splitting: nothing touched
    src2 = os.path.join(_TMP, "big2.bin")
    with open(src2, "wb") as f:
        f.write(data)
    try:
        S.split_output(src2, part_size=1000, cancel_check=lambda: True)
        raise AssertionError("split ignored cancel")
    except S.Cancelled:
        pass
    assert os.path.exists(src2)
    assert not os.path.exists(src2 + ".001")
    # cancel landing mid-split: original still intact
    calls = {"n": 0}
    def cancel_soon():
        calls["n"] += 1
        return calls["n"] > 3
    try:
        S.split_output(src2, part_size=1000, cancel_check=cancel_soon)
        raise AssertionError("split ignored mid-split cancel")
    except S.Cancelled:
        pass
    assert os.path.exists(src2)  # deleted only once all parts exist


def test_error_type_sanitized_no_message():
    for mod in (W, S):
        d = mod.error_dict(RuntimeError("hunter2 at /secret/path"),
                           password="hunter2")
        assert d["error_type"] == "RuntimeError"
        assert d["category"] == "server_failure"
        assert "hunter2" not in json.dumps(d)
        assert "/secret/path" not in json.dumps(d)
        d = mod.error_dict(mod.JobError("disk_full"))
        assert d["error_type"] == "JobError"
        d = mod.error_dict(TimeoutError("hunter2"))
        assert d["error_type"] == "TimeoutError"
        assert "hunter2" not in json.dumps(d)


def test_claim_session_slots_under_base_dir():
    base = os.path.join(_TMP, "bot.session")  # Modal: /tmp/bot.session
    p1, h1 = S.claim_session(base)
    p2, h2 = S.claim_session(base)
    try:
        assert os.path.basename(p1) == "bot-s1.session"
        assert os.path.basename(p2) == "bot-s2.session"
        assert os.path.dirname(p1) == _TMP
    finally:
        h1.close(); h2.close()
    p3, h3 = S.claim_session(base)  # slot reused, login persists
    assert os.path.basename(p3) == "bot-s1.session"
    h3.close()



def _assert_pids_dead(pids_file):
    pids = [int(x) for x in open(pids_file).read().split()]
    assert pids, pids_file
    deadline = time.time() + 3
    alive = pids
    while time.time() < deadline:
        alive = []
        for pid in pids:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                continue
            except PermissionError:
                alive.append(pid)
                continue
            try:  # zombie = dead, just not reaped yet
                state = open(f"/proc/{pid}/stat", "rb").read() \
                    .rsplit(b")", 1)[1].split()[0]
            except OSError:
                continue
            if state != b"Z":
                alive.append(pid)
        if not alive:
            return
        time.sleep(0.05)
    raise AssertionError(f"leftover processes {alive} from {pids_file}")


def test_cancel_one_extract_other_completes_exact():
    # Two concurrent slow extracts (standalone + worker modules):
    # cancelling one mid-extract kills only its process group,
    # quickly; the other finishes with exact output.
    seven = fake7z()
    cancel_event = threading.Event()
    results = {}

    def run(name, mod, src, dest, cancel_check):
        start = time.time()
        try:
            outputs = mod.extract_archive(
                seven, src, dest, cancel_check=cancel_check)
            results[name] = ("ok", time.time() - start, outputs)
        except (W.JobError, S.JobError) as e:
            results[name] = (e.category, time.time() - start, None)

    dest_cancel = os.path.join(_TMP, "out-slow-cancel")
    dest_keep = os.path.join(_TMP, "out-slow-keep")
    threads = [
        threading.Thread(target=run, args=(
            "cancel", S, "slow-cancel.zip", dest_cancel,
            cancel_event.is_set)),
        threading.Thread(target=run, args=(
            "keep", W, "slow-keep.zip", dest_keep, lambda: False)),
    ]
    for t in threads:
        t.start()
    time.sleep(0.5)
    cancel_event.set()
    for t in threads:
        t.join(timeout=10)
        assert not t.is_alive(), "extract thread hung after cancel"
    category, elapsed, _ = results["cancel"]
    assert category == "cancelled", results
    assert elapsed < 4, elapsed  # fake extract sleeps 8s
    status, _, outputs = results["keep"]
    assert status == "ok", results
    assert outputs == [os.path.join(dest_keep, "hello.txt")]
    with open(outputs[0]) as f:
        assert f.read() == "keep-exact"
    _assert_pids_dead(dest_cancel + ".pids")  # leader + child gone
    _assert_pids_dead(dest_keep + ".pids")


def test_cancel_stubborn_7z_escalates_and_list_cancel():
    seven = fake7z()
    # SIGTERM-ignoring 7z: TERM, ~2s grace, then SIGKILL.
    cancel_event = threading.Event()
    threading.Timer(0.4, cancel_event.set).start()
    dest = os.path.join(_TMP, "out-stubborn")
    start = time.time()
    expect_category(lambda: W.extract_archive(
        seven, "stubborn.zip", dest,
        cancel_check=cancel_event.is_set), "cancelled")
    elapsed = time.time() - start
    assert 2.0 <= elapsed < 6, elapsed  # grace honoured, not 8s
    _assert_pids_dead(dest + ".pids")
    # Slow listing is cut short the same way.
    cancel_event = threading.Event()
    threading.Timer(0.4, cancel_event.set).start()
    start = time.time()
    expect_category(lambda: S.list_archive(
        seven, "slowlist.zip", cancel_check=cancel_event.is_set),
        "cancelled")
    assert time.time() - start < 4
    # Already-cancelled: 7z is never even spawned.
    expect_category(lambda: S.extract_archive(
        seven, "slow-cancel.zip", os.path.join(_TMP, "out-precancel"),
        cancel_check=lambda: True), "cancelled")
    assert not os.path.exists(
        os.path.join(_TMP, "out-precancel") + ".pids")


def test_terminate_group_identity_guard():
    # A recorded identity whose start ticks do not match the live
    # process (pid reuse) must never be signalled.
    sleeper = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        start_new_session=True)
    dummy = subprocess.Popen([sys.executable, "-c", "pass"])
    dummy.wait()
    try:
        pid, pgid, ticks = S._proc_identity(sleeper)
        assert pid == sleeper.pid and pgid == sleeper.pid and ticks
        S._terminate_process_group(
            dummy, (pid, pgid, ticks + 1), grace=0.2)
        assert sleeper.poll() is None  # wrong identity: untouched
        S._terminate_process_group(sleeper, (pid, pgid, ticks),
                                   grace=2.0)
        assert sleeper.poll() is not None
    finally:
        if sleeper.poll() is None:
            sleeper.kill()
            sleeper.wait()


def test_standalone_process_timeout_kills_only_its_group():
    script = os.path.join(_TMP, "fake_standalone.py")
    with open(script, "w") as f:
        f.write(
            "import json, os, subprocess, sys, time\n"
            "if 'slow' in sys.argv[1]:\n"
            "    child = subprocess.Popen([sys.executable, '-c',"
            " 'import time; time.sleep(30)'])\n"
            "    open(sys.argv[1] + '.pids', 'w').write("
            "f'{os.getpid()} {child.pid}')\n"
            "    time.sleep(30)\n"
            "print(json.dumps({'ok': True, 'sent': 1}))\n")
    rc, out = W._run_standalone_process(
        script, os.path.join(_TMP, "fast.json"), timeout=10)
    assert rc == 0 and json.loads(out) == {"ok": True, "sent": 1}
    slow_job = os.path.join(_TMP, "slow.json")
    start = time.time()
    try:
        W._run_standalone_process(script, slow_job, timeout=0.6)
        raise AssertionError("timeout not raised")
    except subprocess.TimeoutExpired:
        pass
    assert time.time() - start < 4  # TERM/grace/KILL, not 30s
    _assert_pids_dead(slow_job + ".pids")  # leader + child gone


def _cache_part(tmp_name, data, chat=1, msg=2, name="a.zip"):
    path = os.path.join(_TMP, tmp_name)
    with open(path, "wb") as f:
        f.write(data)
    part = {"chat_id": chat, "message_id": msg, "name": name,
            "size": len(data)}
    return part, path


def test_archive_cache_store_lookup_and_key():
    root = os.path.join(_TMP, "cache-basic")
    part, path = _cache_part("cache-a.zip", b"x" * 100)
    part2, path2 = _cache_part("cache-b.zip", b"y" * 50, msg=3,
                               name="b.zip")
    # key: parts identity only, order-insensitive, no password input
    assert S.archive_cache_key([part, part2]) == \
        S.archive_cache_key([part2, part])
    assert S.archive_cache_key([part]) != S.archive_cache_key(
        [dict(part, message_id=99)])
    stored = S.archive_cache_store([part], [path], cache_dir=root)
    assert stored["cached_bytes"] == 100
    assert stored["cache_key"] == S.archive_cache_key([part])
    meta = json.load(open(os.path.join(
        root, stored["cache_key"], "meta.json")))
    assert meta["parts"] == [{"name": "a.zip", "size": 100}]
    assert meta["ttl"] == 2100 and meta["expires_at"] > meta["created"]
    assert "password" not in json.dumps(meta)
    assert "chat_id" not in json.dumps(meta)
    # extract lookup requires the bot's key to match the computed key
    assert S.archive_cache_lookup(
        [part], expected_key="0" * 64, require_key=True,
        cache_dir=root) is None
    assert os.path.isdir(os.path.join(root, stored["cache_key"]))
    hit = S.archive_cache_lookup(
        [part], expected_key=stored["cache_key"], require_key=True,
        cache_dir=root)
    assert hit["cached_bytes"] == 100
    assert open(hit["paths"][0], "rb").read() == b"x" * 100
    # read-only in place; delete (successful extract) removes entry
    assert not os.stat(hit["paths"][0]).st_mode & 0o222
    assert S.archive_cache_delete(hit) is True
    assert not os.path.exists(os.path.join(root, stored["cache_key"]))
    # preview-style lookup (no key required) after a fresh store
    S.archive_cache_store([part], [path], cache_dir=root)
    hit = S.archive_cache_lookup([part], cache_dir=root)
    assert hit and hit["paths"]
    S._cache_release(hit)


def test_archive_cache_expiry_mismatch_eviction():
    root = os.path.join(_TMP, "cache-evict")
    pa, fa = _cache_part("cache-ea.zip", b"a" * 100, msg=11)
    pb, fb = _cache_part("cache-eb.zip", b"b" * 100, msg=12)
    pc, fc = _cache_part("cache-ec.zip", b"c" * 100, msg=13)
    # cap fits two: storing the third evicts the oldest
    S.archive_cache_store([pa], [fa], cache_dir=root, now=1000,
                          ttl=10000, max_bytes=250)
    S.archive_cache_store([pb], [fb], cache_dir=root, now=1001,
                          ttl=10000, max_bytes=250)
    S.archive_cache_store([pc], [fc], cache_dir=root, now=1002,
                          ttl=10000, max_bytes=250)
    assert not os.path.exists(os.path.join(
        root, S.archive_cache_key([pa])))
    assert os.path.isdir(os.path.join(root, S.archive_cache_key([pb])))
    assert os.path.isdir(os.path.join(root, S.archive_cache_key([pc])))
    # archive bigger than the whole cap is never cached
    big, fbig = _cache_part("cache-big.zip", b"z" * 300, msg=14)
    assert S.archive_cache_store([big], [fbig], cache_dir=root,
                                 max_bytes=250) is None
    # disk reserve threatened -> not cached
    assert S.archive_cache_store([pa], [fa], cache_dir=root,
                                 reserve_bytes=10 ** 18) is None
    # expiry: lookup after ttl is a clean miss and removes the entry
    root2 = os.path.join(_TMP, "cache-expiry")
    S.archive_cache_store([pa], [fa], cache_dir=root2, now=1000,
                          ttl=10)
    hit = S.archive_cache_lookup([pa], cache_dir=root2, now=1005)
    assert hit is not None
    S._cache_release(hit)
    assert S.archive_cache_lookup([pa], cache_dir=root2,
                                  now=1011) is None
    assert not os.path.exists(os.path.join(
        root2, S.archive_cache_key([pa])))
    # sweep removes expired, keeps fresh
    S.archive_cache_store([pa], [fa], cache_dir=root2, now=2000,
                          ttl=10)
    S.archive_cache_store([pb], [fb], cache_dir=root2, now=2005,
                          ttl=10000)
    S.archive_cache_sweep(root2, now=2011)
    assert not os.path.exists(os.path.join(
        root2, S.archive_cache_key([pa])))
    assert os.path.isdir(os.path.join(root2, S.archive_cache_key([pb])))
    # size mismatch (corrupt/truncated) -> miss + entry removed
    hit = S.archive_cache_lookup([pb], cache_dir=root2, now=2012)
    cached_file = hit["paths"][0]
    S._cache_release(hit)
    os.chmod(cached_file, 0o644)
    with open(cached_file, "ab") as f:
        f.write(b"extra")
    assert S.archive_cache_lookup([pb], cache_dir=root2,
                                  now=2013) is None
    assert not os.path.exists(os.path.join(
        root2, S.archive_cache_key([pb])))


def test_archive_cache_lock_concurrency():
    root = os.path.join(_TMP, "cache-lock")
    part, path = _cache_part("cache-lock.zip", b"L" * 64, msg=21)
    stored = S.archive_cache_store([part], [path], cache_dir=root)
    # Entry locked by a running job: lookup/store/sweep all skip it
    # (miss / no-cache / retained) instead of corrupting it.
    handle = S._cache_lock_acquire(stored["cache_key"], root, 0)
    assert handle is not None
    try:
        assert S.archive_cache_lookup(
            [part], cache_dir=root, lock_timeout=0) is None
        assert S.archive_cache_store(
            [part], [path], cache_dir=root, lock_timeout=0) is None
        S.archive_cache_sweep(root, now=time.time() + 99999)
        assert os.path.isdir(os.path.join(root, stored["cache_key"]))
    finally:
        handle.close()
    hit = S.archive_cache_lookup([part], cache_dir=root)
    assert hit and open(hit["paths"][0], "rb").read() == b"L" * 64
    S._cache_release(hit)
    # Two concurrent stores of the same archive: serialized by the
    # lock, final entry valid.
    _p, path_b = _cache_part("cache-lock-b.zip", b"L" * 64, msg=21)
    results = []
    threads = [threading.Thread(target=lambda p=p: results.append(
        S.archive_cache_store([part], [p], cache_dir=root,
                              lock_timeout=10)))
        for p in (path, path_b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
        assert not t.is_alive()
    assert any(results), results
    hit = S.archive_cache_lookup([part], cache_dir=root)
    assert hit and hit["cached_bytes"] == 64
    S._cache_release(hit)


def test_archive_cache_main_preview_extract_no_second_download():
    import asyncio as _aio
    import contextlib
    import io
    import types
    root = os.path.join(_TMP, "cache-main")
    data = b"archive-bytes!"
    downloads, sends, starts, reports = [], [], [], []

    class FakeClient:
        def __init__(self, *a, **kw):
            pass

        async def start(self, bot_token=None):
            starts.append(1)

        async def get_messages(self, chat_id, ids=None):
            return object()

        async def download_media(self, msg, file=None,
                                 progress_callback=None):
            downloads.append(file)
            with open(file, "wb") as f:
                f.write(data)
            if progress_callback:
                progress_callback(len(data), len(data))
            return file

        async def send_file(self, chat_id, piece, **kw):
            sends.append(piece)

        async def disconnect(self):
            pass

    class RecReporter(S.Reporter):
        def __call__(self, phase, done=0, total=0, files=0,
                     files_total=0):
            reports.append((phase, done, total))
            return super().__call__(phase, done, total, files,
                                    files_total)

    bindir = os.path.join(_TMP, "cache-bin")
    os.makedirs(bindir, exist_ok=True)
    seven_path = os.path.join(bindir, "7z")
    with open(seven_path, "w") as f:
        f.write(FAKE7Z)
    os.chmod(seven_path, 0o755)
    saved_env = {k: os.environ.get(k) for k in (
        "ARCHIVE_CACHE_DIR", "TELEGRAM_BOT_TOKEN", "TELEGRAM_API_ID",
        "TELEGRAM_API_HASH", "TELEGRAM_SESSION_FILE", "PATH",
        "FAKE7Z_ENTRIES")}
    saved_argv, saved_reporter = sys.argv, S.Reporter
    saved_telethon = sys.modules.get("telethon")
    os.environ.update(
        ARCHIVE_CACHE_DIR=root, TELEGRAM_BOT_TOKEN="test-token",
        TELEGRAM_API_ID="1", TELEGRAM_API_HASH="test-hash",
        TELEGRAM_SESSION_FILE=os.path.join(_TMP, "cache-bot.session"),
        PATH=bindir + os.pathsep + os.environ.get("PATH", ""),
        FAKE7Z_ENTRIES=json.dumps(
            [{"name": "hello.txt", "size": 2}]))
    sys.modules["telethon"] = types.SimpleNamespace(
        TelegramClient=FakeClient)
    S.Reporter = RecReporter

    def run_job(mode, **extra):
        job = {"mode": mode, "chat_id": 999, "size_bytes": len(data),
               "parts": [{"chat_id": 1, "message_id": 2,
                          "name": "a.zip", "size": len(data)}],
               "progress_file": os.path.join(_TMP, "cache-prog")}
        job.update(extra)
        job_path = os.path.join(_TMP, f"cache-job-{mode}.json")
        with open(job_path, "w") as f:
            json.dump(job, f)
        sys.argv = ["standalone.py", job_path]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            _aio.run(S.main())
        return json.loads(out.getvalue().strip().splitlines()[-1])

    try:
        preview = run_job("preview")
        assert preview["ok"] and preview["cached"] is False, preview
        assert preview["cached_bytes"] == len(data)
        assert len(downloads) == 1 and len(starts) == 1
        key = preview["cache_key"]
        assert key == S.archive_cache_key(
            [{"chat_id": 1, "message_id": 2, "name": "a.zip",
              "size": len(data)}])
        # Second preview hits the cache: no download, no Telegram
        # session at all.
        preview2 = run_job("preview")
        assert preview2["ok"] and preview2["cached"] is True
        assert preview2["cache_key"] == key
        assert len(downloads) == 1 and len(starts) == 1
        # Extract with the key: still one download total, progress
        # downloading done=total instantly, cache deleted on success.
        reports.clear()
        extract = run_job("extract", cache_key=key)
        assert extract["ok"] and extract["sent"] == 1, extract
        assert extract["cached"] is True
        assert extract["cached_bytes"] == len(data)
        assert len(downloads) == 1 and len(sends) == 1
        assert ("downloading", len(data), len(data)) in reports
        assert ("downloading", 0, len(data)) not in reports
        assert not os.path.exists(os.path.join(root, key))
        # Same key again: entry gone -> normal download (miss path).
        extract2 = run_job("extract", cache_key=key)
        assert extract2["ok"] and extract2["cached"] is False
        assert len(downloads) == 2 and len(sends) == 2
    finally:
        S.Reporter = saved_reporter
        sys.argv = saved_argv
        if saved_telethon is None:
            sys.modules.pop("telethon", None)
        else:
            sys.modules["telethon"] = saved_telethon
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v



def test_upload_failure_fix_wave():
    """2026-12-29: FilePartsInvalidError on standalone upload killed
    the whole job and was recorded as corrupt. Per-file retry +
    continue + server classification must stay fixed."""
    import asyncio

    class FilePartsInvalidError(Exception):
        pass

    # error_dict: upload RPC = server_failure, refundable, never
    # bad_archive.
    for mod in (W, S):
        d = mod.error_dict(FilePartsInvalidError("parts invalid"))
        assert d["category"] == "server_failure", d
        assert d["cause"] == "server" and d["refundable"], d
        assert d["error_type"] == "FilePartsInvalidError", d
    assert S._is_upload_rpc_error(FilePartsInvalidError("x"))
    assert S._is_upload_rpc_error(RuntimeError("Server closed connection"))

    # Retry once fresh 256KB then success.
    calls = []

    class Flaky:
        async def send_file(self, chat, media, **kw):
            calls.append(("send", media))
            if isinstance(media, str):
                raise FilePartsInvalidError("parts invalid")

        async def upload_file(self, piece, part_size_kb=512,
                              progress_callback=None):
            calls.append(("upload", part_size_kb))
            return ("handle", piece)
    assert asyncio.run(S.send_piece_resilient(
        Flaky(), 1, "/tmp/a.mp4")) is True
    assert ("upload", 256) in calls, calls

    # Always fails -> False (caller records + continues), no raise.
    class Bad:
        async def send_file(self, chat, media, **kw):
            raise FilePartsInvalidError("parts invalid")
    assert asyncio.run(S.send_piece_resilient(
        Bad(), 1, "/tmp/bad.mp4")) is False

    # Cancel propagates, never swallowed as a failed file.
    class Cancelling:
        async def send_file(self, chat, media, **kw):
            raise S.Cancelled()
    try:
        asyncio.run(S.send_piece_resilient(Cancelling(), 1, "/tmp/x"))
        raise AssertionError("cancel must propagate")
    except S.Cancelled:
        pass

    # Reporter cancel flag stops a download progress callback.
    with tempfile.TemporaryDirectory() as td:
        prog = os.path.join(td, "prog.json")
        rep = S.Reporter(prog)
        rep("downloading", 10, 100)
        open(prog + ".cancel", "w").write("1")
        assert rep.cancelled()
        try:
            rep("downloading", 20, 100)
            raise AssertionError("cancelled reporter must raise")
        except S.Cancelled:
            pass



if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for t in tests:
        t()
        print("PASS", t.__name__)
    print(f"{len(tests)} tests passed")
