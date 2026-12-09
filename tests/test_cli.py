import subprocess
import sys
import unittest


class CliTests(unittest.TestCase):
    def test_local_fixture_extracts_main_text(self):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "aithos_pinned_https", "--fixture", "examples/sample.html"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("The sample offline report is ready.", result.stdout)
        self.assertNotIn("Example navigation", result.stdout)
        self.assertEqual(result.stderr, "")

    def test_cli_holds_private_url(self):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "aithos_pinned_https", "https://127.0.0.1/"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("127.0.0.1", result.stderr)
