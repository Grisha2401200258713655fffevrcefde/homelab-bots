#!/usr/bin/env python3
"""From a trusted Linux admin workstation with existing SSH and gh access."""
import argparse
import json
import pathlib
import re
import shlex
import subprocess
import sys
import time

HERE=pathlib.Path(__file__).resolve().parent
REPO="Grisha2401200258713655fffevrcefde/homelab-telemetry"
NODES=(100,101,102,103,104)
RUNNER='u=$(id -u factory); cd /home/factory/factory-src/software-factory; exec runuser -u factory -- env HOME=/home/factory XDG_RUNTIME_DIR=/run/user/$u DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$u/bus "$@"'

def run(args,data=None,capture=False):
    return subprocess.run(args,cwd=HERE,input=data,stdin=subprocess.DEVNULL if data is None else None,
                          stdout=subprocess.PIPE if capture else None,check=True).stdout

def main():
    p=argparse.ArgumentParser()
    p.add_argument("admin")
    p.add_argument("--start-pipeline",action="store_true",help="only after verifying existing network isolation")
    p.add_argument("--activate-only",action="store_true",help="start worker and scout after successful initial setup")
    a=p.parse_args()
    if not re.fullmatch(r"[a-z_][a-z0-9_-]*",a.admin):
        p.error("invalid SSH user")
    def ssh(n,cmd,data=None,capture=False):
        return run(["ssh","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","ConnectTimeout=8",
                    a.admin+"@192.168.5."+str(n),cmd],data,capture)
    def node(n,*args,data=None,capture=False):
        return ssh(n,shlex.join(["sudo","-n","bash","-c",RUNNER,"_",*args]),data,capture)
    def gh(*args,capture=True):
        return run(["gh",*args],capture=capture)
    for n in NODES:
        print("Preflight",n,flush=True)
        ssh(n,"sudo -n true && ip -o -4 addr show | grep -F "+shlex.quote("192.168.5."+str(n)+"/")+" >/dev/null")
    def start(n):
        node(n,"systemctl","--user","enable","--now","software-factory.service")
    def health(n):
        node(n,"python3","-c",'import json,factory; c=json.loads((factory.CONF/"config.json").read_text()); assert factory.call(c,"/health",{})["ok"]')
    if a.activate_only:
        if not a.start_pipeline:
            p.error("--activate-only requires --start-pipeline")
        for n in (101,100): health(n)
        for n in (101,100): start(n)
        return
    gh("auth","status","--hostname","github.com",capture=False)
    if gh("api","repos/"+REPO,"--jq",".visibility").strip()!=b"private":
        raise SystemExit("Telemetry repository must be private")
    revision=run(["git","rev-parse","HEAD"],capture=True).decode().strip()
    run(["git","diff","--quiet","HEAD","--","."])
    hosts=gh("api","meta","--jq",'.ssh_keys[] | "github.com " + .')
    if not hosts.strip():
        raise SystemExit("GitHub host keys unavailable")
    for n in NODES:
        gh("api","repos/"+REPO+"/git/ref/heads/server-"+str(n),"--silent")
    gh("api","repos/"+REPO+"/keys","--silent")
    for n in (103,102,104,101,100):
        print("Prepare",n,flush=True)
        ssh(n,shlex.join(["sudo","-n","bash","-s","--",str(n),revision]),
            (HERE/"remote_prepare.sh").read_bytes())
    node(103,"python3","node_setup.py","hub","103")
    for n in (102,104,101,100):
        payload=node(103,"python3","node_setup.py","export",str(n),capture=True)
        node(n,"python3","node_setup.py","client",str(n),data=payload)
    for n in NODES:
        pub=node(n,"python3","node_setup.py","key",str(n),capture=True).decode().strip()
        if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+",pub):
            raise SystemExit("Invalid public key")
        keys=json.loads(gh("api","repos/"+REPO+"/keys?per_page=100"))
        if not any(" ".join(k["key"].split()[:2])==pub and not k["read_only"] for k in keys):
            gh("api","--method","POST","repos/"+REPO+"/keys","-f","title=factory-server-"+str(n),
               "-f","key="+pub,"-F","read_only=false","--silent")
        node(n,"python3","node_setup.py","reporter",str(n),data=hosts)
    start(103)
    time.sleep(3)
    for n in (102,104,101,100): health(n)
    for n in (102,104): start(n)
    if a.start_pipeline:
        for n in (101,100): start(n)
    else:
        print("Scout/worker installed, not started; verify isolation first.",flush=True)
    for n in NODES:
        node(n,"python3","reporter.py","publish")
        node(n,"systemctl","--user","enable","--now","software-factory-report.timer")
    print("Rollout complete; inspect all five telemetry branches.",flush=True)

if __name__=="__main__":
    try:
        main()
    except subprocess.CalledProcessError:
        print("Rollout stopped on failed command. Earlier steps may remain.",file=sys.stderr)
        raise SystemExit(1)
