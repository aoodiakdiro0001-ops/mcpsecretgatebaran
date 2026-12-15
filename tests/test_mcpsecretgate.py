# -*- coding: utf-8 -*-
"""Tests for mcpsecretgate.py - standard library only, no network."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import mcpsecretgate as gate  # noqa: E402

FAKE_KEY = "sk-" + "ABCDEFGHIJKLMNOPQRSTUVWX"


def write(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


class MCPSecretGateTests(unittest.TestCase):
    def test_literal_openai_key_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(os.path.join(tmp, ".mcp.json"),
                  json.dumps({"mcpServers": {"x": {"env": {"OPENAI_API_KEY": FAKE_KEY}}}}))
            findings, scanned = gate.scan_paths(tmp)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["kind"], "openai")
        self.assertEqual(scanned, 1)

    def test_env_reference_not_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(os.path.join(tmp, ".mcp.json"),
                  json.dumps({"env": {"OPENAI_API_KEY": "${OPENAI_API_KEY}"}}))
            findings, _ = gate.scan_paths(tmp)
        self.assertEqual(findings, [])

    def test_generic_high_entropy_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(os.path.join(tmp, "mcp.json"),
                  json.dumps({"env": {"SERVICE_TOKEN": "aB3dE5gH7jK9mN1pQ2rS4t"}}))
            findings, _ = gate.scan_paths(tmp)
        self.assertEqual(findings[0]["kind"], "generic")

    def test_low_entropy_value_not_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(os.path.join(tmp, "mcp.json"),
                  json.dumps({"env": {"API_TOKEN": "a" * 24}}))
            findings, _ = gate.scan_paths(tmp)
        self.assertEqual(findings, [])

    def test_evidence_is_masked(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(os.path.join(tmp, "mcp.json"), json.dumps({"env": {"API_KEY": FAKE_KEY}}))
            findings, _ = gate.scan_paths(tmp)
        exported = json.dumps([gate.public(f) for f in findings])
        self.assertNotIn(FAKE_KEY, exported)
        self.assertIn("sk-A…WX", findings[0]["masked"])

    def test_jsonc_with_comments_still_detected(self):
        text = '{\n  // a comment\n  "env": {"API_KEY": "%s"}\n}\n' % FAKE_KEY
        self.assertTrue(gate.scan_text("mcp.json", text))

    def test_fix_replaces_and_updates_gitignore(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(os.path.join(tmp, ".mcp.json"),
                         json.dumps({"env": {"OPENAI_API_KEY": FAKE_KEY}}))
            findings, _ = gate.scan_paths(tmp)
            ok, env_name = gate.apply_fix(findings[0], tmp)
            self.assertTrue(ok)
            self.assertEqual(env_name, "OPENAI_API_KEY")
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("${OPENAI_API_KEY}", text)
            self.assertNotIn(FAKE_KEY, text)
            with open(os.path.join(tmp, ".gitignore"), encoding="utf-8") as fh:
                self.assertIn(".mcp.json", fh.read())

    def test_fix_dry_run_does_not_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(os.path.join(tmp, "mcp.json"),
                         json.dumps({"env": {"API_KEY": FAKE_KEY}}))
            findings, _ = gate.scan_paths(tmp)
            gate.apply_fix(findings[0], tmp, dry_run=True)
            with open(path, encoding="utf-8") as fh:
                self.assertIn(FAKE_KEY, fh.read())

    def test_install_hook_and_refuse_twice(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
            ok, _detail = gate.install_hook(tmp)
            self.assertTrue(ok)
            hook = os.path.join(tmp, ".git", "hooks", "pre-commit")
            self.assertTrue(os.access(hook, os.X_OK))
            ok2, _ = gate.install_hook(tmp)
            self.assertFalse(ok2)
            ok3, _ = gate.install_hook(tmp, force=True)
            self.assertTrue(ok3)

    def test_hook_requires_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, _detail = gate.install_hook(tmp)
        self.assertFalse(ok)

    def test_scan_staged(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=tmp, check=True)
            subprocess.run(["git", "config", "user.name", "T"], cwd=tmp, check=True)
            write(os.path.join(tmp, ".mcp.json"), json.dumps({"env": {"API_KEY": FAKE_KEY}}))
            subprocess.run(["git", "add", ".mcp.json"], cwd=tmp, check=True)
            findings, count, ai_signed = gate.scan_staged(tmp)
        self.assertEqual(count, 1)
        self.assertTrue(findings)
        self.assertFalse(ai_signed)

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(os.path.join(tmp, ".mcp.json"), json.dumps({"env": {"API_KEY": FAKE_KEY}}))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main(["scan", tmp]), 1)
            clean = os.path.join(tmp, "clean")
            os.makedirs(clean)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main(["scan", clean]), 0)

    def test_live_validate_with_fake_opener(self):
        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        calls = []

        def opener(request, timeout=10):
            calls.append(request.full_url)
            return Response()

        self.assertEqual(gate.live_validate({"kind": "github", "value": "ghp_x"},
                                            opener=opener), "valid")
        self.assertIn("api.github.com", calls[0])
        self.assertEqual(gate.live_validate({"kind": "unknown", "value": "x"},
                                            opener=opener), "unknown")


if __name__ == "__main__":
    unittest.main()
