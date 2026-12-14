"""Build persistent synthetic fixtures on the permanent test host."""
import csv
import hashlib
import json
import math
from pathlib import Path
import sqlite3
import struct
import tempfile
import wave
import zipfile
import zlib

def generate(dest):
    if dest.exists():
        raise SystemExit("Fixture directory exists; preserve baseline or rename explicitly.")
    dest.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        p=Path(tmp)/"fixtures"
        p.mkdir(mode=0o755)
        rows=[{"id":i,"name":f"User {i}","active":i%2==0} for i in range(1000)]
        (p/"users.json").write_text(json.dumps(rows,ensure_ascii=False),encoding="utf-8")
        with (p/"users.csv").open("w",newline="",encoding="utf-8") as f:
            w=csv.DictWriter(f,fieldnames=["id","name","active"])
            w.writeheader()
            w.writerows(rows)
        with sqlite3.connect(p/"sample.sqlite") as db:
            db.execute("CREATE TABLE users(id INTEGER PRIMARY KEY,name TEXT,active INTEGER)")
            db.executemany("INSERT INTO users VALUES(?,?,?)",[(r["id"],r["name"],r["active"]) for r in rows])
        with wave.open(str(p/"tone.wav"),"wb") as w:
            w.setparams((1,2,8000,0,"NONE","not compressed"))
            w.writeframes(b"".join(struct.pack("<h",int(8000*math.sin(2*math.pi*440*i/8000))) for i in range(8000)))
        def chunk(name,data):
            return struct.pack(">I",len(data))+name+data+struct.pack(">I",zlib.crc32(name+data)&0xffffffff)
        png=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",32,32,8,2,0,0,0))
        png+=chunk(b"IDAT",zlib.compress((b"\x00"+b"\x22\x99\xee"*32)*32))+chunk(b"IEND",b"")
        (p/"image.png").write_bytes(png)
        (p/"events.log").write_text("INFO synthetic start\nWARN synthetic timeout\nERROR synthetic failure\n",encoding="utf-8")
        (p/"empty.txt").touch()
        (p/"large.bin").write_bytes(bytes(range(256))*4096)
        (p/"broken.json").write_text('{"truncated":')
        with zipfile.ZipFile(p/"sample.zip","w") as z:
            z.write(p/"users.csv","users.csv")
        (p/"broken.zip").write_bytes(b"PK\x03\x04invalid")
        manifest={x.name:{"sha256":hashlib.sha256(x.read_bytes()).hexdigest(),"size":x.stat().st_size} for x in sorted(p.iterdir())}
        (p/"manifest.json").write_text(json.dumps({"version":1,"files":manifest},indent=2))
        for x in p.iterdir():
            x.chmod(0o444)
        p.chmod(0o555)
        p.rename(dest)

if __name__=="__main__":
    generate(Path.home()/".local/share/software-factory/fixtures")
