#!/usr/bin/env python3
"""Structured, secret-free diagnostics. Never export raw journal or environment."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import factory

ROLE_IDS={"scout":100,"worker":101,"archive":102,"hub":103,"development":104}
ERROR_TYPES={"HTTPError","URLError","TimeoutError","OSError","ValueError","RuntimeError",
             "KeyError","CalledProcessError","TimeoutExpired","PermissionError",
             "FileNotFoundError","ConnectionError","SSLError","JSONDecodeError"}

def command(args,timeout=15):
    try:
        p=subprocess.run(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                         timeout=timeout,check=False)
        return p.returncode==0
    except (OSError,subprocess.SubprocessError):
        return False

def nonnegative(x):
    return x if type(x) is int and 0<=x<=10**12 else None

def clean_event(event):
    kind=event.get("kind")
    if kind not in ("scout","worker","sink","error"):
        return None
    out={"kind":kind}
    t=event.get("time")
    if isinstance(t,str) and factory.re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?\+00:00",t):
        out["time"]=t
    if kind=="worker":
        repo,sha=event.get("repo"),event.get("sha")
        if isinstance(repo,str) and len(repo)<=200 and factory.REPO.fullmatch(repo):
            out["public_repo"]=repo
        if isinstance(sha,str) and factory.SHA.fullmatch(sha):
            out["sha"]=sha
        if event.get("state") in factory.STATES:
            out["state"]=event["state"]
        out["accepted"]=event.get("accepted") is True
    elif kind=="error":
        out["error_type"]=event.get("error_type") if event.get("error_type") in ERROR_TYPES else "Other"
    else:
        for k in ("queued","duplicates","skipped","saved","cursor"):
            if k in event:
                out[k]=nonnegative(event[k])
        if kind=="scout":
            out["full"]=event.get("full") is True
    return out

def collect():
    cfg=json.loads((factory.CONF/"config.json").read_text())
    role=cfg["role"]
    if role not in ROLE_IDS:
        raise ValueError("invalid role")
    disk=shutil.disk_usage(factory.DATA)
    memory={}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key,value=line.split(":",1)
        if key in ("MemTotal","MemAvailable"):
            memory[key+"_mib"]=int(value.split()[0])//1024
    report={"schema":1,"node":ROLE_IDS[role],"role":role,"time":factory.now(),
            "code_sha256":hashlib.sha256(Path(factory.__file__).read_bytes()).hexdigest(),
            "load1":round(os.getloadavg()[0],2),"cpu_count":os.cpu_count(),
            "memory":memory,"disk_free_mib":disk.free//1024**2,
            "checks":{"service_active":command(["systemctl","--user","is-active","--quiet","software-factory.service"])}}
    checks=report["checks"]
    if role=="hub":
        try:
            path=factory.DATA/"hub.sqlite"
            with factory.connect(path) as db:
                report["queue"]={k:v for k,v in db.execute("SELECT state,count(*) FROM jobs GROUP BY state") if k in ("queued","running","done")}
                report["outcomes"]={k:v for k,v in db.execute("SELECT json_extract(report,'$.state'),count(*) FROM jobs WHERE state='done' GROUP BY 1") if k in factory.STATES}
                checks["database"]=True
        except (OSError,factory.sqlite3.Error):
            checks["database"]=False
        # Probe the configured TLS endpoint locally using one of its scoped tokens.
        try:
            probe={"hub":"https://"+cfg["bind"]+":"+str(cfg["port"]),"token":cfg["tokens"]["worker"]}
            checks["hub_https"]=factory.call(probe,"/health",{}).get("ok") is True
        except (OSError,ValueError,KeyError):
            checks["hub_https"]=False
    else:
        try:
            checks["hub_https"]=factory.call(cfg,"/health",{}).get("ok") is True
        except (OSError,ValueError,KeyError):
            checks["hub_https"]=False
    if role=="worker":
        try:
            p=subprocess.run(["podman","info","--format","{{.Host.Security.Rootless}}"],
                             capture_output=True,text=True,timeout=15,check=True)
            checks["rootless"]=p.stdout.strip()=="true"
        except (OSError,subprocess.SubprocessError):
            checks["rootless"]=False
        checks["image_present"]=command(["podman","image","exists",cfg["image"]])
        checks["fixtures_present"]=(factory.DATA/"fixtures/manifest.json").is_file()
    if role in ("archive","development"):
        root=factory.DATA/role
        report["saved_records"]=sum(1 for p in root.glob("*/record.json") if p.parent.name.isdecimal())
    path=factory.DATA/"last-event.json"
    if path.exists() and path.stat().st_size<=16384:
        try:
            report["last_event"]=clean_event(json.loads(path.read_text()))
        except (ValueError,TypeError):
            pass
    return report

def main():
    report=collect()
    factory.atomic(factory.DATA/"doctor.json",factory.json_bytes(report))
    print(json.dumps(report,indent=2,ensure_ascii=False))
    return 0 if all(report["checks"].values()) else 1

if __name__=="__main__":
    raise SystemExit(main())
