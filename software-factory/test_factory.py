import base64
import hashlib
import io
import json
import pathlib
import tempfile
import unittest
import zipfile
import factory
import fixtures
import runner

class Pipeline(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=pathlib.Path(self.tmp.name)/"test.sqlite"
        factory.init_db(self.path)
        self.job={"repo":"test/example","sha":"a"*40,"meta":{"license":"MIT"},
                  "source":base64.b64encode(b"example").decode()}
    def tearDown(self):
        self.tmp.cleanup()
    def test_roundtrip(self):
        with factory.connect(self.path) as db:
            first=factory.enqueue(db,self.job)
        with factory.connect(self.path) as db:
            self.assertTrue(factory.enqueue(db,self.job)["duplicate"])
        with factory.connect(self.path) as db:
            claimed=factory.claim(db)
        self.assertEqual(claimed["id"],first["id"])
        with factory.connect(self.path) as db:
            self.assertIsNone(factory.claim(db))
        payload={"id":claimed["id"],"lease":"wrong","report":{"state":"passed"}}
        with factory.connect(self.path) as db:
            self.assertFalse(factory.finish(db,payload)["accepted"])
        payload["lease"]=claimed["lease"]
        with factory.connect(self.path) as db:
            self.assertTrue(factory.finish(db,payload)["accepted"])
        with factory.connect(self.path) as db:
            result=factory.next_result(db,0)
            self.assertEqual(result["digest"],hashlib.sha256(b"example").hexdigest())
            self.assertEqual(result["report"]["state"],"passed")
            self.assertIsNone(factory.next_result(db,result["seq"]))
    def test_expired_lease(self):
        with factory.connect(self.path) as db:
            factory.enqueue(db,self.job)
        with factory.connect(self.path) as db:
            old=factory.claim(db)
        with factory.connect(self.path) as db:
            db.execute("UPDATE jobs SET expires=0")
        with factory.connect(self.path) as db:
            new=factory.claim(db)
        self.assertEqual(old["id"],new["id"])
        self.assertNotEqual(old["lease"],new["lease"])
    def test_bad_repo(self):
        with factory.connect(self.path) as db:
            with self.assertRaises(ValueError):
                factory.enqueue(db,{**self.job,"repo":"../../escape"})
    def test_fixture_integrity(self):
        p=pathlib.Path(self.tmp.name)/"fixtures"
        fixtures.generate(p)
        manifest=json.loads((p/"manifest.json").read_text())
        for name,meta in manifest["files"].items():
            self.assertEqual(hashlib.sha256((p/name).read_bytes()).hexdigest(),meta["sha256"])
        p.chmod(0o755)
        for f in p.iterdir():
            f.chmod(0o644)
    def test_zip_traversal(self):
        p=pathlib.Path(self.tmp.name)
        with zipfile.ZipFile(p/"bad.zip","w") as z:
            z.writestr("../escaped","no")
        (p/"dest").mkdir()
        with self.assertRaises(ValueError):
            runner.extract(p/"bad.zip",p/"dest")
        self.assertFalse((p/"escaped").exists())
    def test_zip_good(self):
        p=pathlib.Path(self.tmp.name)
        with zipfile.ZipFile(p/"good.zip","w") as z:
            z.writestr("repo/example.py","print(1)")
        (p/"dest").mkdir()
        runner.extract(p/"good.zip",p/"dest")
        self.assertEqual((p/"dest/repo/example.py").read_text(),"print(1)")

if __name__=="__main__":
    unittest.main()
