#!/usr/bin/env python3
"""Autonomous, non-AI software research pipeline. Python 3.11+."""
import argparse
import base64
import datetime as dt
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONF = Path.home() / ".config/software-factory"
DATA = Path.home() / ".local/share/software-factory"
LIMIT = 8 * 1024 * 1024
BODY = 12 * 1024 * 1024
MAX_JOBS = 1000
MAX_BYTES = 2 * 1024**3
LEASE = 900
ROLES = ("scout", "worker", "archive", "development")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
SHA = re.compile(r"[0-9a-f]{40}")
STATES = {"passed", "failed", "unsupported", "review", "error"}
QUERIES = ["topic:self-hosted", "topic:homelab", "topic:sysadmin",
           "topic:backup", "topic:monitoring", "topic:developer-tools"]

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()

def atomic(path, content):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        p = Path(f.name)
        try:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
            os.replace(p, path)
        finally:
            p.unlink(missing_ok=True)

def event(kind, **fields):
    atomic(DATA/"last-event.json",json_bytes({"kind":kind,"time":now(),**fields}))

def json_bytes(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False).encode()

def bounded(response, limit=BODY):
    data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("response exceeds limit")
    return data

def decode_source(value):
    raw = base64.b64decode(value, validate=True)
    if not raw or len(raw) > LIMIT:
        raise ValueError("invalid archive size")
    return raw

def connect(path):
    db = sqlite3.connect(path, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA busy_timeout=30000")
    return db

def init_db(path):
    with connect(path) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript("""
        CREATE TABLE IF NOT EXISTS jobs (
          id INTEGER PRIMARY KEY, repo TEXT NOT NULL, sha TEXT NOT NULL,
          meta TEXT NOT NULL, source BLOB NOT NULL, digest TEXT NOT NULL,
          state TEXT NOT NULL DEFAULT 'queued', lease TEXT, expires REAL,
          attempts INTEGER NOT NULL DEFAULT 0, report TEXT,
          UNIQUE(repo,sha)
        );
        CREATE TABLE IF NOT EXISTS results (
          seq INTEGER PRIMARY KEY, job_id INTEGER UNIQUE NOT NULL
        );
        """)

def enqueue(db, data):
    repo, sha = data["repo"], data["sha"]
    if not REPO.fullmatch(repo) or not SHA.fullmatch(sha):
        raise ValueError("bad repository or commit")
    raw = decode_source(data["source"])
    meta = data["meta"]
    if not isinstance(meta, dict) or len(json_bytes(meta)) > 16000:
        raise ValueError("bad metadata")
    digest = hashlib.sha256(raw).hexdigest()
    db.execute("BEGIN IMMEDIATE")
    old = db.execute("SELECT id FROM jobs WHERE repo=? AND sha=?", (repo,sha)).fetchone()
    if old:
        return {"id": old["id"], "duplicate": True}
    n, size = db.execute("SELECT count(*),coalesce(sum(length(source)),0) FROM jobs").fetchone()
    if n >= MAX_JOBS or size + len(raw) > MAX_BYTES:
        return {"full": True}
    cur = db.execute("INSERT INTO jobs(repo,sha,meta,source,digest) VALUES(?,?,?,?,?)",
                     (repo,sha,json_bytes(meta).decode(),raw,digest))
    return {"id": cur.lastrowid}

def claim(db):
    t = time.time()
    db.execute("BEGIN IMMEDIATE")
    expired = db.execute("SELECT id FROM jobs WHERE state='running' AND expires<? AND attempts>=3",(t,)).fetchall()
    for row in expired:
        report = {"state":"error","reason":"worker lease expired three times","time":now()}
        db.execute("UPDATE jobs SET state='done', report=?, lease=NULL WHERE id=?",
                   (json_bytes(report).decode(),row["id"]))
        db.execute("INSERT INTO results(job_id) VALUES(?)",(row["id"],))
    db.execute("UPDATE jobs SET state='queued',lease=NULL WHERE state='running' AND expires<?",(t,))
    row = db.execute("SELECT * FROM jobs WHERE state='queued' ORDER BY id LIMIT 1").fetchone()
    if not row:
        return None
    lease = secrets.token_hex(24)
    db.execute("UPDATE jobs SET state='running',lease=?,expires=?,attempts=attempts+1 WHERE id=?",
               (lease,t+LEASE,row["id"]))
    return {"id":row["id"],"repo":row["repo"],"sha":row["sha"],"meta":json.loads(row["meta"]),
            "source":base64.b64encode(row["source"]).decode(),"digest":row["digest"],"lease":lease}

def finish(db, data):
    report = data["report"]
    if report["state"] not in STATES or len(json_bytes(report)) > 150000:
        raise ValueError("bad report")
    db.execute("BEGIN IMMEDIATE")
    cur = db.execute("""UPDATE jobs SET state='done',report=?,lease=NULL
                         WHERE id=? AND state='running' AND lease=? AND expires>=?""",
                     (json_bytes(report).decode(),int(data["id"]),data["lease"],time.time()))
    if cur.rowcount != 1:
        return {"accepted": False}
    db.execute("INSERT INTO results(job_id) VALUES(?)",(int(data["id"]),))
    return {"accepted": True}

def next_result(db, after):
    row = db.execute("""SELECT r.seq,j.* FROM results r JOIN jobs j ON j.id=r.job_id
                         WHERE r.seq>? ORDER BY r.seq LIMIT 1""",(after,)).fetchone()
    if not row:
        return None
    return {"seq":row["seq"],"repo":row["repo"],"sha":row["sha"],"meta":json.loads(row["meta"]),
            "digest":row["digest"],"source":base64.b64encode(row["source"]).decode(),
            "report":json.loads(row["report"])}

def serve(cfg):
    path = DATA / "hub.sqlite"
    init_db(path)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass
        def respond(self, code, obj):
            payload = json_bytes(obj)
            self.send_response(code)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        def do_POST(self):
            expected = {"/enqueue":("scout",),"/claim":("worker",),
                        "/finish":("worker",),"/health":ROLES,"/result":("archive","development")}.get(self.path,())
            auth = self.headers.get("Authorization","")
            if not any(hmac.compare_digest(auth,"Bearer "+cfg["tokens"][r]) for r in expected):
                self.respond(403,{"error":"forbidden"})
                return
            try:
                n = int(self.headers.get("Content-Length","0"))
                if not 0 < n <= BODY:
                    self.respond(413,{"error":"size"})
                    return
                self.connection.settimeout(30)
                raw = self.rfile.read(n)
                if len(raw) != n:
                    raise ValueError("short body")
                data = json.loads(raw)
                with connect(path) as db:
                    if self.path == "/health":
                        result = {"ok": True}
                    elif self.path == "/enqueue":
                        result = enqueue(db,data)
                    elif self.path == "/claim":
                        result = claim(db)
                    elif self.path == "/finish":
                        result = finish(db,data)
                    else:
                        result = next_result(db,int(data["after"]))
                self.respond(200,result)
            except (ValueError,TypeError,KeyError,OverflowError):
                self.respond(400,{"error":"invalid request"})
            except sqlite3.Error:
                self.respond(503,{"error":"database busy"})
    server = ThreadingHTTPServer((cfg["bind"],cfg["port"]),Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CONF/"hub.crt",CONF/"hub.key")
    server.socket = ctx.wrap_socket(server.socket,server_side=True)
    print("Hub listening",flush=True)
    server.serve_forever()

def call(cfg,path,data):
    ctx = ssl.create_default_context(cafile=str(CONF/"hub.crt"))
    req = urllib.request.Request(cfg["hub"]+path,data=json_bytes(data),
        headers={"Authorization":"Bearer "+cfg["token"],"Content-Type":"application/json"})
    with urllib.request.urlopen(req,context=ctx,timeout=60) as response:
        return json.loads(bounded(response))

def github_json(path):
    req = urllib.request.Request("https://api.github.com"+path,
        headers={"User-Agent":"homelab-software-factory","Accept":"application/vnd.github+json"})
    with urllib.request.urlopen(req,timeout=25) as response:
        return json.loads(bounded(response,2*1024*1024))

def scout(cfg):
    # Cycle topic and page, using public API only. No account or token required.
    cursor = DATA/"scout.cursor"
    i = int(cursor.read_text()) if cursor.exists() else 0
    q = QUERIES[i % len(QUERIES)]+" archived:false fork:false stars:>=5"
    page = (i // len(QUERIES)) % 10 + 1
    args = urllib.parse.urlencode({"q":q,"sort":"updated","order":"desc","per_page":4,"page":page})
    items = github_json("/search/repositories?"+args)["items"]
    queued = duplicates = skipped = 0
    for item in items:
        repo = item["full_name"]
        if not REPO.fullmatch(repo):
            continue
        license_data = item.get("license") or {}
        # Skip repositories without an explicit detected license.
        if license_data.get("spdx_id") in (None,"NOASSERTION"):
            continue
        try:
            branch = urllib.parse.quote(item["default_branch"],safe="")
            sha = github_json("/repos/"+repo+"/commits/"+branch)["sha"]
            if not SHA.fullmatch(sha):
                continue
            url = "https://codeload.github.com/"+repo+"/zip/"+sha
            req = urllib.request.Request(url,headers={"User-Agent":"homelab-software-factory"})
            with urllib.request.urlopen(req,timeout=45) as response:
                raw = bounded(response,LIMIT)
            meta = {k:item.get(k) for k in ("description","language","stargazers_count","pushed_at","html_url","topics")}
            meta["license"] = license_data["spdx_id"]
            meta["discovered"] = now()
            result = call(cfg,"/enqueue",{"repo":repo,"sha":sha,"meta":meta,
                     "source":base64.b64encode(raw).decode()})
            if result.get("full"):
                event("scout",queued=queued,duplicates=duplicates,skipped=skipped,full=True)
                print("Hub quota reached; no further downloads this cycle",flush=True)
                return
            duplicates += int(bool(result.get("duplicate")))
            queued += int(not result.get("duplicate"))
            print("Scout:",repo, "duplicate" if result.get("duplicate") else "queued",flush=True)
        except (urllib.error.HTTPError,ValueError) as e:
            if isinstance(e,urllib.error.HTTPError) and e.code in (403,429):
                raise
            skipped += 1
            print("Skipped candidate:",repo,flush=True)
    atomic(cursor,str(i+1).encode())
    event("scout",queued=queued,duplicates=duplicates,skipped=skipped,full=False)

def run_sandbox(archive, fixtures, image):
    # Enforce rootless execution, never fall back to host or privileged mode.
    rootless = subprocess.check_output(["podman","info","--format","{{.Host.Security.Rootless}}"],
                                      text=True,timeout=30).strip()
    if rootless != "true":
        raise RuntimeError("rootless Podman required")
    name = "factory-"+secrets.token_hex(8)
    cmd = ["podman","run","--name",name,"--rm","--pull=never","--network=none",
           "--cap-drop=ALL","--security-opt=no-new-privileges","--read-only",
           "--user=65534:65534","--pids-limit=128","--memory=768m","--cpus=1",
           "--ulimit","nofile=256:256","--log-driver=none",
           "--tmpfs","/work:rw,exec,nosuid,nodev,size=512m,mode=1777",
           "--tmpfs","/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
           "-v",str(archive)+":/input/source.zip:ro",
           "-v",str(fixtures)+":/fixtures:ro",
           image]
    import selectors
    output = bytearray()
    p = None
    deadline = time.monotonic()+240
    reason = "completed"
    try:
        p = subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ)
            while sel.get_map():
                remaining = deadline-time.monotonic()
                if remaining <= 0:
                    reason = "timeout"
                    break
                for key,_ in sel.select(min(remaining,1)):
                    chunk = os.read(key.fileobj.fileno(),8192)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        break
                    output.extend(chunk[:max(0,60000-len(output))])
                    if len(output) >= 60000:
                        reason = "output limit"
                        break
                if reason != "completed":
                    break
        if reason == "completed":
            try:
                code = p.wait(timeout=max(1,deadline-time.monotonic()))
            except subprocess.TimeoutExpired:
                reason,code = "timeout",-1
        else:
            code = -1
    finally:
        if p is not None:
            subprocess.run(["podman","rm","-f",name],stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,timeout=30,check=False)
            if p.poll() is None:
                p.kill()
            p.wait(timeout=10)
            p.stdout.close()
    states = {0:"passed",10:"unsupported",11:"failed",12:"review"}
    state = states.get(code,"error") if reason == "completed" else "error"
    return {"state":state,"reason":reason,"exit_code":code,
            "log":output.decode("utf-8","replace"),"time":now(),
            "profile":"source-inventory/python-unittest","image":image}

def worker(cfg):
    fixtures = DATA/"fixtures"
    if not (fixtures/"manifest.json").is_file():
        raise RuntimeError("generate fixtures before running worker")
    job = call(cfg,"/claim",{})
    if not job:
        return
    try:
        raw = decode_source(job["source"])
        if hashlib.sha256(raw).hexdigest() != job["digest"]:
            raise ValueError("checksum mismatch")
        with tempfile.TemporaryDirectory(dir=DATA) as d:
            archive = Path(d)/"source.zip"
            archive.write_bytes(raw)
            archive.chmod(0o444)
            report = run_sandbox(archive,fixtures,cfg["image"])
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as e:
        report = {"state":"error","reason":type(e).__name__,"time":now()}
    result = call(cfg,"/finish",{"id":job["id"],"lease":job["lease"],"report":report})
    event("worker",repo=job["repo"],sha=job["sha"],state=report["state"],accepted=result["accepted"])
    print("Worker:",job["repo"],report["state"],"accepted",result["accepted"],flush=True)

def sink(cfg):
    role = cfg["role"]
    root = DATA/role
    root.mkdir(exist_ok=True,mode=0o700)
    cursor = root/"cursor"
    after = int(cursor.read_text()) if cursor.exists() else 0
    saved = 0
    for _ in range(20):
        item = call(cfg,"/result",{"after":after})
        if not item:
            break
        after = int(item["seq"])
        state = item["report"]["state"]
        if role == "archive" or state in ("failed","review"):
            raw = decode_source(item.pop("source"))
            if hashlib.sha256(raw).hexdigest()!=item["digest"]:
                raise ValueError("archive checksum mismatch")
            # Filenames are derived from sequence numbers, not remote paths.
            dest = root/str(after)
            dest.mkdir(exist_ok=True,mode=0o700)
            if role == "development":
                item["triage"] = "Needs human verification; no automatic patch/deploy"
            atomic(dest/"source.zip",raw)
            atomic(dest/"record.json",json_bytes(item))
            saved += 1
        atomic(cursor,str(after).encode())
    event("sink",saved=saved,cursor=after)

def configure(role):
    path = CONF/"config.json"
    if path.exists():
        raise SystemExit("Config exists. Edit locally; not overwritten.")
    if role == "hub":
        cfg = {"role":role,"bind":input("Bind IP: ").strip(),"port":8443,
               "tokens":{r:secrets.token_urlsafe(32) for r in ROLES}}
    else:
        hub = input("Hub HTTPS URL: ").strip().rstrip("/")
        parsed = urllib.parse.urlsplit(hub)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
            raise SystemExit("Use HTTPS base URL")
        cfg = {"role":role,"hub":hub,"token":getpass.getpass("Role token: ")}
        if role == "worker":
            cfg["image"] = input("Local trusted test image ID (sha256:...): ").strip()
            if not re.fullmatch(r"sha256:[0-9a-f]{64}",cfg["image"]):
                raise SystemExit("Use a full image ID")
    atomic(path,json_bytes(cfg))
    print("Local configuration saved.")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=["configure","run","once","status"])
    parser.add_argument("role",nargs="?",choices=("hub",)+ROLES)
    args = parser.parse_args()
    os.umask(0o077)
    DATA.mkdir(parents=True,exist_ok=True)
    CONF.mkdir(parents=True,exist_ok=True)
    if args.command=="configure":
        if not args.role:
            parser.error("role required")
        configure(args.role)
        return
    cfg = json.loads((CONF/"config.json").read_text())
    role = cfg["role"]
    if args.command=="status":
        if role=="hub":
            init_db(DATA/"hub.sqlite")
            with connect(DATA/"hub.sqlite") as db:
                print(dict(db.execute("SELECT state,count(*) FROM jobs GROUP BY state").fetchall()))
        else:
            print("Role:",role,"Data:",DATA)
        return
    if role=="hub":
        serve(cfg)
        return
    fn = {"scout":scout,"worker":worker,"archive":sink,"development":sink}[role]
    while True:
        try:
            fn(cfg)
        except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as e:
            event("error",error_type=type(e).__name__)
            print("Cycle failed:",type(e).__name__,flush=True)
            if args.command=="once":
                raise SystemExit(1)
        if args.command=="once":
            return
        time.sleep(900 if role=="scout" else 30)

if __name__=="__main__":
    main()
