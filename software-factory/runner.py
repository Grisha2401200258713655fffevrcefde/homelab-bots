"""Trusted test harness inside the restricted container."""
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import sys
import time
import unittest
import zipfile

def extract(source, dest):
    with zipfile.ZipFile(source) as z:
        entries = z.infolist()
        if len(entries)>6000 or sum(x.file_size for x in entries)>120*1024**2:
            raise ValueError("archive expansion limit")
        for info in entries:
            p=PurePosixPath(info.filename)
            kind=stat.S_IFMT(info.external_attr>>16)
            if p.is_absolute() or ".." in p.parts or "\\" in info.filename or kind not in (0,stat.S_IFREG,stat.S_IFDIR):
                raise ValueError("unsafe archive entry")
            target=dest.joinpath(*p.parts)
            if info.is_dir():
                target.mkdir(parents=True,exist_ok=True)
            else:
                target.parent.mkdir(parents=True,exist_ok=True)
                with z.open(info) as inp,target.open("xb") as out:
                    shutil.copyfileobj(inp,out,1024*1024)

def main():
    root=Path("/work/src")
    root.mkdir()
    try:
        extract("/input/source.zip",root)
    except (ValueError,OSError,zipfile.BadZipFile,RuntimeError) as e:
        print("Archive rejected:",type(e).__name__)
        return 12
    children=list(root.iterdir())
    if len(children)==1 and children[0].is_dir():
        root=children[0]
    shutil.copytree("/fixtures","/work/fixtures")
    Path("/work/fixtures").chmod(0o700)
    for p in Path("/work/fixtures").rglob("*"):
        p.chmod(0o700 if p.is_dir() else 0o600)
    os.environ["FACTORY_FIXTURES"]="/work/fixtures"
    os.environ["HOME"]="/work"
    files=[p for p in root.rglob("*") if p.is_file()]
    suffixes={}
    for p in files:
        suffixes[p.suffix]=suffixes.get(p.suffix,0)+1
    print("Source inventory:",repr(sorted(suffixes.items(),key=lambda x:-x[1])[:20]),flush=True)
    py=[p for p in files if p.suffix==".py"]
    failures=0
    for p in py:
        try:
            compile(p.read_bytes(),str(p.relative_to(root)),"exec")
        except (SyntaxError,ValueError):
            failures+=1
    if failures:
        print("Python syntax failures:",failures,flush=True)
        return 11
    if not py or not (root/"tests").is_dir():
        print("No supported unittest layout; static inventory only",flush=True)
        return 10
    os.chdir(root)
    sys.path.insert(0,str(root))
    if (root/"src").is_dir():
        sys.path.insert(0,str(root/"src"))
    started=time.monotonic()
    try:
        suite=unittest.defaultTestLoader.discover(str(root/"tests"))
        if not suite.countTestCases():
            print("No unittest cases discovered",flush=True)
            return 10
        result=unittest.TextTestRunner(verbosity=2).run(suite)
        print("Duration seconds:",round(time.monotonic()-started,3),flush=True)
        if result.errors:
            return 12
        if result.failures:
            return 11
        if result.testsRun==len(result.skipped):
            return 10
        return 0
    except Exception as e:
        print("Test discovery/import error:",type(e).__name__,flush=True)
        return 12

if __name__=="__main__":
    raise SystemExit(main())
