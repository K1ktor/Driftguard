"""Integration tests that need a real Windows machine (run by the Windows CI job)."""

import json
import os
import subprocess
import unittest

from .helpers import TempTree, run

if os.name == "nt":
    from driftguard import winsec
    from driftguard.scanner import describe, scan

WINDOWS = unittest.skipUnless(os.name == "nt", "Windows only")


def sh(*args):
    return subprocess.run(list(args), capture_output=True, text=True)


@WINDOWS
class WinsecTests(TempTree):
    def test_file_has_owner_acl_and_attributes(self):
        e = describe(self.p("a.conf"))
        self.assertIn("\\", e["owner"])           # DOMAIN\\user
        self.assertRegex(e["acl"], r"^[0-9a-f]{64}$")
        self.assertIsInstance(e["attrs"], str)
        self.assertNotIn("mode", e)
        self.assertNotIn("uid", e)

    def test_system_file_owned_by_trustedinstaller(self):
        notepad = os.path.join(os.environ["SystemRoot"], "System32", "notepad.exe")
        owner, acl = winsec.security(notepad)
        self.assertIn("TrustedInstaller", owner)
        self.assertEqual(len(acl), 64)

    def test_attr_string(self):
        self.assertEqual(winsec.attr_string(0x1 | 0x2 | 0x4 | 0x20), "RHS")  # archive ignored
        self.assertEqual(winsec.attr_string(0), "")

    def test_missing_file_raises(self):
        with self.assertRaises(OSError):
            winsec.security(self.p("nope"))

    def test_long_path(self):
        deep = self.root
        while len(deep) < 300:
            deep = os.path.join(deep, "d" * 40)
        os.makedirs("\\\\?\\" + deep)
        owner, _ = winsec.security(deep)
        self.assertTrue(owner)

    def test_junction_recorded_not_followed(self):
        res = sh("cmd", "/c", "mklink", "/J", self.p("junction"), self.p("sub"))
        self.assertEqual(res.returncode, 0, res.stderr)
        entries = scan([self.root], [])
        self.assertEqual(entries[self.p("junction")]["type"], "symlink")
        self.assertIn("sub", entries[self.p("junction")]["target"])
        self.assertNotIn(os.path.join(self.p("junction"), "b.bin"), entries)


@WINDOWS
class WindowsCliTests(TempTree):
    def setUp(self):
        super().setUp()
        self.db = os.path.join(self.tmp, "state", "baseline.json")
        self.key = os.path.join(self.tmp, "state", "key")
        self.args = ["-p", self.root, "--db", self.db, "--key", self.key]
        self.assertEqual(run("genkey", "--key", self.key)[0], 0)
        self.assertEqual(run("init", *self.args)[0], 0)

    def check(self):
        code, out, _ = run("check", "--json", "--no-alert", *self.args)
        return code, json.loads(out)

    def test_clean(self):
        self.assertEqual(self.check()[0], 0)

    def test_hidden_attribute_detected(self):
        sh("attrib", "+h", self.p("a.conf"))
        code, r = self.check()
        self.assertEqual(code, 1)
        self.assertIn("H", r["modified"][0]["changes"]["attrs"]["new"])
        _, out, _ = run("check", "--no-alert", "--color", "never", *self.args)
        self.assertIn("now hidden", out)

    def test_acl_change_detected(self):
        res = sh("icacls", self.p("a.conf"), "/grant", "*S-1-1-0:F")  # Everyone: full control
        self.assertEqual(res.returncode, 0, res.stderr)
        code, r = self.check()
        self.assertEqual(code, 1)
        self.assertIn("acl", r["modified"][0]["changes"])
        _, out, _ = run("check", "--no-alert", "--color", "never", *self.args)
        self.assertIn("ACL changed", out)

    def test_new_dll_flagged(self):
        self.write("evil.dll", "MZ")
        _, out, _ = run("check", "--no-alert", "--color", "never", *self.args)
        self.assertIn("new executable", out)

    def test_key_and_baseline_restricted(self):
        for path in (self.key, self.db):
            acl = sh("icacls", path).stdout
            self.assertNotIn("Everyone", acl)
            self.assertNotIn("BUILTIN\\Users", acl)
            self.assertNotIn("(I)", acl)  # nothing inherited


@WINDOWS
class EventLogTests(unittest.TestCase):
    def test_alert_written_to_application_log(self):
        from driftguard import alerts
        from driftguard.config import Config

        marker = f"driftguard-ci-{os.getpid()}"
        errors = alerts.send(Config(eventlog=True), alerts.build_payload("changes", marker, {}), marker)
        self.assertEqual(errors, [])
        res = sh("wevtutil", "qe", "Application", "/q:*[System[Provider[@Name='Driftguard']]]",
                 "/c:5", "/rd:true", "/f:text")
        self.assertIn(marker, res.stdout)


@WINDOWS
class RealSystemTests(unittest.TestCase):
    def test_scan_hosts_folder(self):
        etc = os.path.join(os.environ["SystemRoot"], "System32", "drivers", "etc")
        entries = scan([etc], [])
        hosts = entries[os.path.join(etc, "hosts")]
        self.assertEqual(len(hosts["sha256"]), 64)
        self.assertTrue(hosts["owner"])
