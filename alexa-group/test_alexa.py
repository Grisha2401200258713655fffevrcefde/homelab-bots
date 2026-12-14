import json
import pathlib
import tempfile
import unittest
import alexa

class Tests(unittest.TestCase):
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "config.json"
            alexa.init_config("192.0.2", "http://localhost:9090", 42, p)
            cfg = json.loads(p.read_text())
            self.assertEqual(len(cfg["nodes"]), 5)
            self.assertEqual(cfg["nodes"][3]["instance"], "192.0.2.103:9100")
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                alexa.init_config("192.0.2", "http://localhost:9090", 42, p)

    def test_auth(self):
        msg = {"chat": {"type": "private", "id": 42}, "from": {"id": 42}}
        self.assertTrue(alexa.authorized(msg, 42))
        self.assertFalse(alexa.authorized(msg, 43))
        msg["chat"]["type"] = "group"
        self.assertFalse(alexa.authorized(msg, 42))

    def test_status(self):
        cfg = {"prometheus_url": "http://localhost:9090",
               "nodes": [{"name": "a", "instance": "a:9100"},
                         {"name": "b", "instance": "b:9100"},
                         {"name": "c", "instance": "c:9100"}]}
        def fake(base, expr):
            if expr == "up":
                vals = [("a:9100", 1), ("b:9100", 0)]
            else:
                vals = [("a:9100", 50), ("b:9100", 50)]
            return [{"metric": {"instance": k}, "value": [0, str(v)]} for k, v in vals]
        rows, errors = alexa.collect(cfg, fake)
        self.assertEqual([x["state"] for x in rows], ["UP", "DOWN", "UNKNOWN"])
        self.assertEqual(rows[0]["memory"], 50)
        self.assertIsNone(rows[1]["memory"])
        self.assertFalse(errors)

    def test_no_prometheus(self):
        def fake(*args):
            raise OSError()
        rows, errors = alexa.collect({"prometheus_url": "x", "nodes": [
            {"instance": "a:9100"}]}, fake)
        self.assertEqual(rows[0]["state"], "UNKNOWN")
        self.assertEqual(len(errors), 4)

    def test_duplicate_and_nonfinite(self):
        def sample(n, v):
            return {"metric": {"instance": n}, "value": [0, v]}
        self.assertEqual(alexa.metric_index([sample("a", "1"), sample("a", "0"),
            sample("b", "NaN"), sample("c", "2")]), {"c": 2.0})

    def test_local_audit(self):
        data = alexa.audit()
        self.assertGreater(data["memory_bytes"]["MemTotal"], 0)
        self.assertIn("available", data["systemd_failed"])

if __name__ == "__main__":
    unittest.main()
