#!/usr/bin/env python3
"""Standalone worker extract: Telegram download -> extract -> upload.
Runs on the worker server itself. Job JSON file path = argv[1].
Prints JSON result last line. Password jobs never sent here."""
import asyncio, json, os, shutil, subprocess, sys, tempfile

async def main():
    job = json.load(open(sys.argv[1]))
    from telethon import TelegramClient
    from telethon.sessions import StringSession
    token = os.environ["TELEGRAM_BOT_TOKEN"]
    api_id = int(os.environ["TELEGRAM_API_ID"])
    api_hash = os.environ["TELEGRAM_API_HASH"]
    # Persistent session file (fresh login per job => FloodWait).
    sess = os.environ.get("TELEGRAM_SESSION_FILE") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "bot.session")
    client = TelegramClient(sess, api_id, api_hash)
    await client.start(bot_token=token)
    tmp = tempfile.mkdtemp(prefix="anonn-standalone-")
    sent = 0
    try:
        parts = []
        for i, p in enumerate(job["parts"]):
            msg = await client.get_messages(p["chat_id"], ids=p["message_id"])
            if not msg:
                raise RuntimeError("message not found")
            name = p.get("name") or f"part{i}.zip"
            path = await client.download_media(
                msg, file=os.path.join(tmp, os.path.basename(name)))
            parts.append(path)
        src = parts[0]
        if len(parts) > 1:  # split archive: 7z reads .001 chain
            src = sorted(parts)[0]
        seven = shutil.which("7z") or shutil.which("7zz")
        if not seven:
            raise RuntimeError("7z missing")
        if job.get("mode") == "preview":
            r = subprocess.run([seven, "l", "-slt", "--", src],
                               capture_output=True, text=True,
                               timeout=1800)
            entries, cur = [], {}
            for line in r.stdout.splitlines():
                if line.startswith("Path = "):
                    if cur.get("name"):
                        entries.append(cur)
                    cur = {"name": line[7:], "size": 0,
                           "encrypted": False}
                elif line.startswith("Size = ") and cur:
                    try: cur["size"] = int(line[7:])
                    except ValueError: pass
                elif line.startswith("Encrypted = ") and cur:
                    cur["encrypted"] = line[12:].strip() == "+"
                elif line.startswith("Folder = +") and cur:
                    cur["name"] = ""
            if cur.get("name"):
                entries.append(cur)
            entries = [e for e in entries
                       if e["name"] != os.path.basename(src)]
            print(json.dumps({"ok": True, "entries": entries}))
            return
        dest = os.path.join(tmp, "out"); os.makedirs(dest)
        cmd = [seven, "x", "-y", f"-o{dest}", "--", src]
        if job.get("selected"):
            cmd += job["selected"]
        r = subprocess.run(cmd, capture_output=True, timeout=3600)
        if r.returncode != 0:
            raise RuntimeError("extract failed")
        outputs = []
        for root, _d, files in os.walk(dest):
            for fn in sorted(files):
                outputs.append(os.path.join(root, fn))
        if not outputs:
            raise RuntimeError("nothing extracted")
        for path in outputs:
            await client.send_file(job["chat_id"], path,
                                   force_document=True)
            sent += 1
        print(json.dumps({"ok": True, "sent": sent}))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        await client.disconnect()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)[:300]}))
        sys.exit(1)
