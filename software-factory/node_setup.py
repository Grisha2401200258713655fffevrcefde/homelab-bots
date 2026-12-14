"""Noninteractive setup; runs as factory, never root."""
import base64
import hashlib
import json
import os
import pathlib
import secrets
import subprocess
import sys
import factory
import fixtures

OWNER="Grisha2401200258713655fffevrcefde"
ROLE={100:"scout",101:"worker",102:"archive",103:"hub",104:"development"}
CFG=factory.CONF/"config.json"
CERT=factory.CONF/"hub.crt"
KEY=factory.CONF/"hub.key"

def save_once(path,value):
    if path.exists():
        if json.loads(path.read_text())!=value:
            raise SystemExit("Existing config differs: "+path.name)
    else:
        factory.atomic(path,factory.json_bytes(value))

def hub():
    if CFG.exists():
        c=json.loads(CFG.read_text())
        if c.get("role")!="hub" or c.get("bind")!="192.168.5.103" or c.get("port")!=8443:
            raise SystemExit("Existing hub config differs")
    else:
        save_once(CFG,{"role":"hub","bind":"192.168.5.103","port":8443",
             "tokens":{r:secrets.token_urlsafe(32) for r in factory.ROLES}})
    if CERT.exists()!=KEY.exists():
        raise SystemExit("Incomplete TLS material")
    if not CERT.exists():
        subprocess.run(["openssl","req","-x509","-newkey","rsa:3072","-nodes",
                        "-days","365","-keyout",str(KEY),"-out",str(CERT),
                        "-subj","/CN=software-factory","-addext","subjectAltName=IP:192.168.5.103"],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    KEY.chmod(0o600)
    CERT.chmod(0o600)

def worker():
    path=factory.DATA/"fixtures"
    if not path.exists():
        fixtures.generate(path)
    manifest=json.loads((path/"manifest.json").read_text())
    for name,meta in manifest["files"].items():
        if pathlib.Path(name).name!=name or hashlib.sha256((path/name).read_bytes()).hexdigest()!=meta["sha256"]:
            raise SystemExit("Fixture checksum mismatch")
    rootless=subprocess.check_output(["podman","info","--format","{{.Host.Security.Rootless}}"],text=True,timeout=30).strip()
    if rootless!="true":
        raise SystemExit("Rootless Podman required")
    if CFG.exists():
        cfg=json.loads(CFG.read_text())
        if cfg.get("role")!="worker":
            raise SystemExit("Existing role differs")
        image=cfg["image"]
        subprocess.run(["podman","image","exists",image],check=True)
        return image
    subprocess.run(["podman","build","-t","factory-test:v1","-f","Containerfile","."],check=True)
    image=subprocess.check_output(["podman","image","inspect","--format","{{.Id}}","factory-test:v1"],text=True).strip()
    return image if image.startswith("sha256:") else "sha256:"+image

def main():
    if os.geteuid()==0:
        raise SystemExit("Never run as root")
    os.umask(0o077)
    factory.DATA.mkdir(parents=True,exist_ok=True)
    factory.CONF.mkdir(parents=True,exist_ok=True)
    action=sys.argv[1]
    node=int(sys.argv[2])
    role=ROLE[node]
    if action=="hub" and node==103:
        hub()
    elif action=="export" and role in factory.ROLES:
        c=json.loads(CFG.read_text())
        print(json.dumps({"role":role,"hub":"https://192.168.5.103:8443",
            "token":c["tokens"][role],"certificate":base64.b64encode(CERT.read_bytes()).decode()}))
    elif action=="client" and role in factory.ROLES:
        incoming=json.load(sys.stdin)
        if incoming["role"]!=role:
            raise SystemExit("Incorrect role")
        cert=base64.b64decode(incoming.pop("certificate"),validate=True)
        if CERT.exists() and CERT.read_bytes()!=cert:
            raise SystemExit("Certificate differs")
        if role=="worker":
            incoming["image"]=worker()
        save_once(CFG,incoming)
        factory.atomic(CERT,cert)
    elif action=="key":
        key=factory.CONF/"telemetry_ed25519"
        if not key.exists():
            subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(key),
                            "-C","factory-server-"+str(node)],check=True)
        pub=subprocess.check_output(["ssh-keygen","-y","-f",str(key)],text=True).strip()
        print(" ".join(pub.split()[:2]))
    elif action=="reporter":
        hosts=sys.stdin.buffer.read(65536)
        if not hosts or not all(factory.re.fullmatch(r"github\.com (ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/=]+",line) for line in hosts.decode().splitlines()):
            raise SystemExit("Invalid GitHub host keys")
        factory.atomic(factory.CONF/"github_known_hosts",hosts)
        save_once(factory.CONF/"reporter.json",{"transport":"ssh","repository":OWNER+"/homelab-telemetry"})
    else:
        raise SystemExit("Invalid action")

if __name__=="__main__":
    main()
