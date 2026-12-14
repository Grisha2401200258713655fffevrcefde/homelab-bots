#!/usr/bin/env python3
"""Read-only Homelab group diagnostics; Python standard library only."""
import argparse
import ipaddress
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"
NODES = [
    (100, "srv1", "production/core"),
    (101, "sand-box", "development/test"),
    (102, "mini-prod", "storage/utilities"),
    (103, "infra01", "control plane"),
    (104, "node104", "role pending verification"),
]

def utc():
    return datetime.now(timezone.utc).isoformat()

def atomic_json(path, obj, mode=0o600):
    path = pathlib.Path(path)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False,
                                     encoding="utf-8") as f:
        tmp = pathlib.Path(f.name)
        try:
            os.fchmod(f.fileno(), mode)
            json.dump(obj, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)

def read_memory():
    values = {}
    for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
        key, val = line.split(":", 1)
        if key in ("MemTotal", "MemAvailable"):
            values[key] = int(val.split()[0]) * 1024
    return values

def failed_units():
    try:
        p = subprocess.run(
            ["systemctl", "--failed", "--type=service", "--no-legend",
             "--plain", "--no-pager"], capture_output=True, text=True,
            timeout=10, check=True, env={**os.environ, "LC_ALL": "C"})
        return {"available": True, "units": [
            line.split()[0] for line in p.stdout.splitlines() if line.strip()]}
    except (OSError, subprocess.SubprocessError):
        return {"available": False, "units": []}

def audit():
    fs = os.statvfs("/")
    return {"version": VERSION, "time": utc(), "hostname": os.uname().nodename,
            "kernel": os.uname().release, "cpu_count": os.cpu_count(),
            "load": os.getloadavg(), "memory_bytes": read_memory(),
            "root_bytes": {"total": fs.f_blocks * fs.f_frsize,
                           "available": fs.f_bavail * fs.f_frsize},
            "systemd_failed": failed_units()}

def init_config(prefix, prometheus, admin_id, path):
    network = ipaddress.IPv4Network(prefix + ".0/24", strict=True)
    parsed = urllib.parse.urlsplit(prometheus)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Prometheus URL must be an HTTP(S) base URL without credentials")
    if admin_id <= 0:
        raise ValueError("Telegram private user ID must be positive")
    path = pathlib.Path(path)
    if path.exists():
        raise FileExistsError("Config already exists; edit it manually")
    cfg = {"prometheus_url": prometheus.rstrip("/"), "admin_id": admin_id,
           "nodes": [{"name": name, "role": role,
                      "instance": str(network[n]) + ":9100"} for n, name, role in NODES]}
    atomic_json(path, cfg)

def get_json(url, params, timeout=8):
    body = urllib.parse.urlencode(params).encode() if params is not None else None
    with urllib.request.urlopen(url, data=body, timeout=timeout) as response:
        return json.load(response)

def query(base, expr):
    url = base.rstrip("/") + "/api/v1/query?" + urllib.parse.urlencode({"query": expr})
    response = get_json(url, None)
    if response.get("status") != "success":
        raise RuntimeError("Prometheus query failed")
    return response["data"]["result"]

METRICS = {
    "up": "up",
    "memory": "100 * node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes",
    "disk": '100 * node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"}',
    "load": "node_load1",
}
def metric_index(series):
    result = {}
    for sample in series:
        instance = sample.get("metric", {}).get("instance")
        if not instance:
            continue
        try:
            value = float(sample["value"][1])
            if not (-float("inf") < value < float("inf")):
                continue
        except (KeyError, ValueError, TypeError, IndexError):
            continue
        # Ambiguous labels are not silently resolved.
        result.setdefault(instance, []).append(value)
    return {k: v[0] for k, v in result.items() if len(v) == 1}

def collect(cfg, query_fn=query):
    indexes, errors = {}, []
    for key, expr in METRICS.items():
        try:
            indexes[key] = metric_index(query_fn(cfg["prometheus_url"], expr))
        except (OSError, RuntimeError, ValueError, KeyError, TypeError):
            indexes[key] = {}
            errors.append(key)
    rows = []
    for node in cfg["nodes"]:
        instance = node["instance"]
        up = indexes["up"].get(instance)
        row = dict(node)
        row["state"] = "UP" if up == 1 else "DOWN" if up == 0 else "UNKNOWN"
        for key in ("memory", "disk", "load"):
            row[key] = indexes[key].get(instance) if up == 1 else None
        rows.append(row)
    return rows, errors

def report(cfg):
    rows, errors = collect(cfg)
    lines = ["Homelab | " + utc()]
    for row in rows:
        def fmt(key, suffix=""):
            return "н/д" if row[key] is None else f"{row[key]:.1f}{suffix}"
        lines.append(f'{row["name"]} [{row["instance"]}] {row["state"]}\n'
                     f'  RAM свободно: {fmt("memory", "%")} | / свободно: {fmt("disk", "%")} | load1: {fmt("load")}')
    if errors:
        lines.append("Нет ответа на запросы Prometheus: " + ", ".join(errors))
    lines.append("UP/DOWN — статус scrape node_exporter, не доказательство доступности всего сервера.")
    return "\n".join(lines)

def authorized(message, admin):
    return (message.get("chat", {}).get("type") == "private"
            and message.get("chat", {}).get("id") == admin
            and message.get("from", {}).get("id") == admin)

def telegram(cfg, token):
    if not token or ":" not in token or any(c.isspace() for c in token):
        raise ValueError("Invalid Telegram token file")
    base = "https://api.telegram.org/bot" + token + "/"
    def api(method, params, timeout=10):
        result = get_json(base + method, params, timeout)
        if not result.get("ok"):
            raise RuntimeError("Telegram API rejected request")
        return result["result"]
    offset = 0
    admin = int(cfg["admin_id"])
    while True:
        try:
            updates = api("getUpdates", {"offset": offset, "timeout": 25,
                          "allowed_updates": '["message"]'}, timeout=35)
            for update in updates:
                offset = update["update_id"] + 1
                msg = update.get("message", {})
                if not authorized(msg, admin):
                    continue
                words = msg.get("text", "").split()
                command = words[0].split("@")[0] if words else ""
                if command in ("/status", "/health"):
                    answer = report(cfg)
                elif command in ("/start", "/help"):
                    answer = "/status — состояние пяти узлов\n/health — ресурсы\nТолько чтение. Никаких SSH-команд и развёртываний."
                else:
                    continue
                api("sendMessage", {"chat_id": admin, "text": answer})
        except (OSError, RuntimeError, ValueError, KeyError, TypeError):
            # Never log URL/exception: Telegram token is part of the URL.
            print("Telegram/monitoring request failed; retry in 10 seconds", file=sys.stderr, flush=True)
            time.sleep(10)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit")
    a.add_argument("--output")
    i = sub.add_parser("init")
    i.add_argument("--prefix", required=True)
    i.add_argument("--prometheus", required=True)
    i.add_argument("--admin-id", type=int, required=True)
    i.add_argument("--config", required=True)
    for name in ("status", "bot"):
        s = sub.add_parser(name)
        s.add_argument("--config", required=True)
        if name == "bot":
            s.add_argument("--token-file", required=True)
    args = parser.parse_args()
    if args.cmd == "audit":
        data = audit()
        if args.output:
            atomic_json(args.output, data)
        else:
            print(json.dumps(data, ensure_ascii=False, indent=2))
    elif args.cmd == "init":
        init_config(args.prefix, args.prometheus, args.admin_id, args.config)
    else:
        cfg = json.loads(pathlib.Path(args.config).read_text())
        if args.cmd == "status":
            print(report(cfg))
        else:
            telegram(cfg, pathlib.Path(args.token_file).read_text().strip())

if __name__ == "__main__":
    main()
