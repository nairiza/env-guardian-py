import os
import tempfile
import unittest

from env_guardian.entropy import is_high_entropy_secret, shannon_entropy
from env_guardian.hasher import compute_file_sha256, compute_text_sha256
from env_guardian.models import EnvEntry
from env_guardian.rules import evaluate_entries


class TestSecurity(unittest.TestCase):
    def test_entropy_and_placeholder_filter(self):
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertFalse(is_high_entropy_secret("YOUR_API_KEY_EXAMPLE_123456"))
        self.assertTrue(is_high_entropy_secret("x9K2mP8qL4vR7nW1zT5bY0cF3"))

    def test_rules_detect_aws_and_weak_password(self):
        entries = [
            EnvEntry("AWS_KEY", "AKIAIOSFODNN7EXAMPLE", 1, ""),
            EnvEntry("ADMIN_PASSWORD", "password", 2, ""),
            EnvEntry("DEBUG", "true", 3, ""),
        ]
        findings = evaluate_entries(entries)
        rules = {f.rule_id for f in findings}
        self.assertIn("SECRET_AWS_KEY", rules)
        self.assertIn("SENSITIVE_WEAK_SECRET", rules)
        self.assertIn("CONFIG_DEBUG_ENABLED", rules)

    def test_sha256_consistency(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sample.env")
            content = "APP=1\n"
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(content)
            self.assertEqual(compute_file_sha256(path), compute_text_sha256(content))


if __name__ == "__main__":
    unittest.main()