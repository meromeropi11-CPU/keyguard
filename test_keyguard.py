import json
import tempfile
import unittest
from pathlib import Path

import keyguard as kg

FAKE_OPENAI = "sk-proj-" + "A" * 40
FAKE_GITHUB = "ghp_" + "B" * 36


class KeyGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def test_finds_keys_and_redacts(self):
        self.write("app.py", f'KEY = "{FAKE_OPENAI}"\nTOKEN = "{FAKE_GITHUB}"\n')
        findings = kg.scan(self.root, kg.RULES)
        rules = {f["rule"] for f in findings}
        self.assertIn("openai-key", rules)
        self.assertIn("github-token", rules)
        for finding in findings:
            self.assertNotIn(FAKE_OPENAI, finding["preview"])
            self.assertNotIn(FAKE_GITHUB, finding["preview"])

    def test_clean_tree_passes(self):
        self.write("main.py", "print('hello')\n")
        self.assertEqual(kg.scan(self.root, kg.RULES), [])
        self.assertEqual(kg.main([str(self.root)]), 0)

    def test_exit_code_one_on_findings(self):
        self.write("leak.txt", FAKE_OPENAI)
        self.assertEqual(kg.main([str(self.root), "--json"]), 1)

    def test_placeholders_and_allow_comment_skipped(self):
        self.write("example.py",
                   'KEY = "sk-proj-your-key-here-example"\n'
                   f'OK = "{FAKE_OPENAI}"  # keyguard:allow\n')
        self.assertEqual(kg.scan(self.root, kg.RULES), [])

    def test_keyguardignore(self):
        self.write("fixtures/data.txt", FAKE_OPENAI)
        self.write(".keyguardignore", "fixtures/\n")
        self.assertEqual(kg.scan(self.root, kg.RULES), [])

    def test_skips_git_and_binaries(self):
        self.write(".git/config", FAKE_OPENAI)
        self.write("image.png", FAKE_OPENAI)
        self.assertEqual(kg.scan(self.root, kg.RULES), [])

    def test_private_key_and_generic_secret(self):
        self.write("id.pem", "-----BEGIN OPENSSH PRIVATE KEY-----\n")  # keyguard:allow
        self.write("conf.py", 'api_key = "abcd1234efgh5678ijkl"\n')  # keyguard:allow
        rules = {f["rule"] for f in kg.scan(self.root, kg.RULES)}
        self.assertIn("private-key", rules)
        self.assertIn("generic-secret", rules)

    def test_custom_rules_require_pro(self):
        rules_file = self.write("rules.json", json.dumps(
            [{"name": "internal", "pattern": "INTERNAL-[0-9]+"}]))
        self.assertEqual(kg.main([str(self.root), "--rules", str(rules_file)]), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
