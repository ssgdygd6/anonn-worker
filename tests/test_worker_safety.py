#!/usr/bin/env python3
"""Worker safety/password/category tests. Run:
python3 tests/test_worker_safety.py  (or pytest)"""
import json
import os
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
import json, os, sys, time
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
if behavior == "bomb":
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
    open(path + ".cancel", "w").close()
    try:
        rep.check()
        raise AssertionError("cancel flag ignored")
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


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for t in tests:
        t()
        print("PASS", t.__name__)
    print(f"{len(tests)} tests passed")
