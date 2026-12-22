"""Tests for secret_leak_detector. They only use temporary directories.

Fake secrets are assembled at runtime so this file never contains a
string that looks like a real credential.
"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest

import secret_leak_detector as sld

FAKE_GITHUB = "gh" + "p_" + "A1b2C3d4E5" * 4
FAKE_AWS_ID = "AK" + "IA" + "QWERTYUIOP123456"
FAKE_PRIVATE_KEY = "-----BEGIN " + "RSA PRIVATE KEY-----"
FAKE_SLACK = "xo" + "xb-" + "1234567890-abcdefghij"
FAKE_GENERIC = "Zq8#Lm2!Xv9$Rt4w"


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = sld.main(list(args))
    return code, out.getvalue(), err.getvalue()


class ScanTextTests(unittest.TestCase):
    def ids(self, text):
        return [f.rule_id for f in sld.scan_text(text)]

    def test_detects_known_formats(self):
        self.assertIn("github-token", self.ids(f"token = {FAKE_GITHUB}"))
        self.assertIn("aws-access-key-id", self.ids(f"key: {FAKE_AWS_ID}"))
        self.assertIn("private-key", self.ids(FAKE_PRIVATE_KEY))
        self.assertIn("slack-token", self.ids(FAKE_SLACK))

    def test_generic_assignment_with_high_entropy(self):
        self.assertEqual(self.ids(f'password = "{FAKE_GENERIC}"'), ["generic-secret"])

    def test_placeholders_and_low_entropy_are_ignored(self):
        self.assertEqual(self.ids('password = "TU_PASSWORD_AQUI"'), [])
        self.assertEqual(self.ids('api_key = "aaaaaaaaaaaa"'), [])
        self.assertEqual(self.ids('token = "${GITHUB_TOKEN}"'), [])

    def test_url_credentials(self):
        self.assertIn("url-credentials",
                      self.ids("db = postgres://user:" + "s3cr3tPw" + "@db.example.com/app"))

    def test_url_placeholder_is_ignored(self):
        self.assertEqual(self.ids("https://user:<password>@example.com"), [])

    def test_ignore_marker(self):
        self.assertEqual(self.ids(f"{FAKE_GITHUB}  # secret-scan: ignore"), [])

    def test_line_numbers_and_masking(self):
        findings = sld.scan_text(f"ok\nok\nx = {FAKE_AWS_ID}\n", "f.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 3)
        self.assertNotEqual(findings[0].match, FAKE_AWS_ID)
        self.assertTrue(findings[0].match.startswith(FAKE_AWS_ID[:4]))

    def test_clean_text(self):
        self.assertEqual(self.ids("def add(a, b):\n    return a + b\n"), [])


class HelperTests(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(sld.shannon_entropy(""), 0.0)
        self.assertEqual(sld.shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(sld.shannon_entropy("ab"), 1.0)

    def test_mask_short(self):
        self.assertEqual(sld.mask("abc"), "***")


class FileScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, rel, content, mode="w"):
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, mode) as fh:
            fh.write(content)
        return path

    def test_cli_finds_secret_and_exits_1(self):
        self.write("src/config.py", f"KEY = '{FAKE_AWS_ID}'\n")
        self.write("src/main.py", "print('hola')\n")
        code, out, _ = run_cli(self.tmp)
        self.assertEqual(code, 1)
        self.assertIn("aws-access-key-id", out)
        self.assertNotIn(FAKE_AWS_ID, out)

    def test_cli_clean_exits_0(self):
        self.write("a.txt", "nada que ver\n")
        code, out, _ = run_cli(self.tmp)
        self.assertEqual(code, 0)
        self.assertIn("Sin secretos", out)

    def test_excluded_dirs_binary_and_globs(self):
        self.write("node_modules/lib.js", FAKE_GITHUB)
        self.write("img.png", FAKE_GITHUB)
        self.write("data.bin", b"\0\0" + FAKE_GITHUB.encode(), mode="wb")
        self.write("tests/fixture.txt", FAKE_GITHUB)
        code, _, _ = run_cli(self.tmp, "--exclude", "tests/*")
        self.assertEqual(code, 0)

    def test_max_size(self):
        self.write("big.txt", FAKE_GITHUB + "\n" + "x" * 2000)
        self.assertEqual(run_cli(self.tmp, "--max-size", "100")[0], 0)
        self.assertEqual(run_cli(self.tmp)[0], 1)

    def test_json_output(self):
        self.write("k.pem", FAKE_PRIVATE_KEY + "\n")
        code, out, _ = run_cli(self.tmp, "--format", "json")
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["files_scanned"], 1)
        self.assertEqual(data["findings"][0]["rule_id"], "private-key")

    def test_missing_path(self):
        code, _, err = run_cli(os.path.join(self.tmp, "no-existe"))
        self.assertEqual(code, 2)
        self.assertIn("error", err)

    def test_list_rules(self):
        code, out, _ = run_cli("--list-rules")
        self.assertEqual(code, 0)
        self.assertIn("github-token", out)


@unittest.skipUnless(shutil.which("git"), "git not available")
class GitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        subprocess.run(["git", "init", "-q", self.tmp], check=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_staged_files(self):
        for name, content in (("staged.py", FAKE_GITHUB), ("unstaged.py", "x")):
            with open(os.path.join(self.tmp, name), "w") as fh:
                fh.write(content)
        subprocess.run(["git", "add", "staged.py"], cwd=self.tmp, check=True)
        files = [os.path.basename(p) for p in sld.staged_files(self.tmp)]
        self.assertEqual(files, ["staged.py"])

    def test_install_hook(self):
        hook = sld.install_hook(self.tmp)
        self.assertTrue(os.path.isfile(hook))
        with self.assertRaises(RuntimeError):
            sld.install_hook(self.tmp)

    def test_install_hook_outside_repo(self):
        other = tempfile.mkdtemp()
        try:
            with self.assertRaises(RuntimeError):
                sld.install_hook(other)
        finally:
            shutil.rmtree(other, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
