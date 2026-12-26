import os
import tempfile
import unittest

from env_guardian.parser import parse_env_file


class TestParser(unittest.TestCase):
    def test_valid_and_quoted_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, ".env")
            with open(path, "w", encoding="utf-8") as f:
                f.write("# comentario\nAPP_NAME=\"Demo\"\nexport PORT='8080'\n")
            entries, findings = parse_env_file(path)
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[0].value, "Demo")
            self.assertEqual(entries[1].key, "PORT")
            self.assertEqual(len(findings), 0)

    def test_malformed_and_duplicate_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, ".env")
            with open(path, "w", encoding="utf-8") as f:
                f.write("LINEA_SIN_IGUAL\n1INVALID=abc\nKEY=1\nKEY=2\n")
            entries, findings = parse_env_file(path)
            rule_ids = {x.rule_id for x in findings}
            self.assertIn("PARSE_MALFORMED_LINE", rule_ids)
            self.assertIn("PARSE_INVALID_KEY", rule_ids)
            self.assertIn("PARSE_DUPLICATE_KEY", rule_ids)
            self.assertEqual(len(entries), 2)


if __name__ == "__main__":
    unittest.main()