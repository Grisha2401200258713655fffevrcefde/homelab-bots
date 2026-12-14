#!/usr/bin/env python3
"""Publish allowlisted diagnostics only, to a verified PRIVATE telemetry repository."""
import argparse
import base64
import getpass
import json
import re
import os
import shlex
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import doctor
import factory

SETTINGS=factory.CONF/"reporter.json"
TARGET_NAME="homelab-telemetry"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def request(repo,token,path="",method="GET",payload=None):
    if not re.fullmatch(r"[A-Za-z0-9-]+/homelab-telemetry",repo):
        raise ValueError("only a dedicated homelab-telemetry repository is permitted")
    req=urllib.request.Request("https://api.github.com/repos/"+repo+path,
            data=None if payload is None else factory.json_bytes(payload),
            method=method,headers={"Authorization":"Bearer "+token,
              "Accept":"application/vnd.github+json","User-Agent":"homelab-factory-reporter",
              "Content-Type":"application/json"})
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=30) as resp:
        return json.loads(factory.bounded(resp,1024*1024))

def private_repo(repo,token):
    meta=request(repo,token)
    if meta.get("private") is not True or meta.get("visibility")!="private":
        raise RuntimeError("Refusing to publish: repository is not private")
    return meta

def ensure_branch(repo,token,branch,default):
    try:
        request(repo,token,"/git/ref/heads/"+branch)
    except urllib.error.HTTPError as e:
        if e.code!=404:
            raise
        base=request(repo,token,"/git/ref/heads/"+urllib.parse.quote(default,safe="/"))
        private_repo(repo,token)
        request(repo,token,"/git/refs","POST",{"ref":"refs/heads/"+branch,
                "sha":base["object"]["sha"]})

def assert_not_public(repo):
    req=urllib.request.Request("https://api.github.com/repos/"+repo,
        headers={"User-Agent":"homelab-factory-reporter"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=20):
            raise RuntimeError("Telemetry repo publicly visible")
    except urllib.error.HTTPError as e:
        if e.code!=404:
            raise

def publish_ssh(cfg):
    repo=cfg["repository"]
    if not re.fullmatch(r"[A-Za-z0-9-]+/homelab-telemetry",repo):
        raise ValueError("Invalid telemetry repo")
    assert_not_public(repo)
    report=doctor.collect()
    branch="server-"+str(report["node"])
    ssh="ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o GlobalKnownHostsFile=/dev/null"
    ssh+=" -i "+shlex.quote(str(factory.CONF/"telemetry_ed25519"))
    ssh+=" -o UserKnownHostsFile="+shlex.quote(str(factory.CONF/"github_known_hosts"))
    env={**os.environ,"GIT_SSH_COMMAND":ssh,"GIT_TERMINAL_PROMPT":"0",
         "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null",
         "GIT_AUTHOR_NAME":"Software Factory","GIT_AUTHOR_EMAIL":"factory@users.noreply.github.com",
         "GIT_COMMITTER_NAME":"Software Factory","GIT_COMMITTER_EMAIL":"factory@users.noreply.github.com"}
    with tempfile.TemporaryDirectory(dir=factory.DATA) as d:
        def git(*args,data=None):
            p=subprocess.run(["git","-c","core.hooksPath=/dev/null",*args],cwd=d,
                env=env,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,check=True)
            return p.stdout.decode().strip()
        git("clone","--no-checkout","--depth=1","--single-branch","--branch",branch,
            "git@github.com:"+repo+".git",".")
        git("read-tree","HEAD")
        blob=git("hash-object","-w","--stdin",data=factory.json_bytes(report)+b"\n")
        git("update-index","--add","--cacheinfo","100644,"+blob+",status.txt")
        tree=git("write-tree")
        commit=git("commit-tree",tree,"-p","HEAD","-m","Update structured node status")
        assert_not_public(repo)
        git("push","origin",commit+":refs/heads/"+branch)
    print("Published "+branch+"/status.txt",flush=True)

def publish():
    cfg=json.loads(SETTINGS.read_text())
    if cfg.get("transport")=="ssh":
        publish_ssh(cfg)
        return
    repo,token=cfg["repository"],cfg["token"]
    meta=private_repo(repo,token)
    report=doctor.collect()
    branch="server-"+str(report["node"])
    ensure_branch(repo,token,branch,meta["default_branch"])
    # Single UTF-8 text file, structured JSON. No stdout/stderr or untrusted test log.
    body=json.dumps(report,ensure_ascii=False,indent=2)+"\n"
    path="/contents/status.txt"
    data={"message":"Update structured node status","branch":branch,
          "content":base64.b64encode(body.encode()).decode()}
    try:
        current=request(repo,token,path+"?"+urllib.parse.urlencode({"ref":branch}))
        data["sha"]=current["sha"]
    except urllib.error.HTTPError as e:
        if e.code!=404:
            raise
    private_repo(repo,token)
    request(repo,token,path,"PUT",data)
    print("Published "+branch+"/status.txt",flush=True)

def configure():
    if SETTINGS.exists():
        raise SystemExit("Reporter config exists. Edit locally.")
    owner=input("GitHub repository owner: ").strip()
    repo=owner+"/"+TARGET_NAME
    token=getpass.getpass("Fine-grained repository token: ").strip()
    if not token:
        raise SystemExit("Token required")
    private_repo(repo,token)
    factory.atomic(SETTINGS,factory.json_bytes({"repository":repo,"token":token}))
    print("Reporter configured.")

def main():
    p=argparse.ArgumentParser()
    p.add_argument("command",choices=["configure","publish"])
    args=p.parse_args()
    try:
        if args.command=="configure":
            configure()
        else:
            publish()
    except urllib.error.HTTPError as e:
        print("Reporter HTTP status:",e.code)
        raise SystemExit(1)
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as e:
        print("Reporter stopped:",type(e).__name__)
        raise SystemExit(1)

if __name__=="__main__":
    main()
