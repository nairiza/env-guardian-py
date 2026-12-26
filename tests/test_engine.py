import json
import os
import tempfile
import unittest

from env_guardian.cli import main
from env_guardian.engine import AuditEngine


class TestEngineAndCli(unittest.TestCase):
    def test_full_audit_and_exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = os.path.join(tmp, ".env")
            ex_file = os.path.join(tmp, ".env.example")
            json_out = os.path.join(tmp, "report.json")
            html_out = os.path.join(tmp, "report.html")

            with open(env_file, "w", encoding="utf-8") as f:
                f.write("APP_NAME=test\nDEBUG=true\n")
            with open(ex_file, "w", encoding="utf-8") as f:
                f.write("APP_NAME=demo\nMISSING_VAR=1\n")

            code = main([env_file, "--example", ex_file, "--json", json_out, "--html", html_out, "--strict"])
            self.assertEqual(code, 1)
            self.assertTrue(os.path.isfile(json_out))
            self.assertTrue(os.path.isfile(html_out))

            with open(json_out, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(len(data["sha256"]), 64)
            self.assertLess(data["score"], 100)

    def test_missing_file_raises(self):
        engine = AuditEngine()
        with self.assertRaises(FileNotFoundError):
            engine.audit("no_existe.env")


if __name__ == "__main__":
    unittest.main()