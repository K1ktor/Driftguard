import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from driftguard import store
from driftguard.cli import EXIT_CHANGES, EXIT_OK, EXIT_TAMPER, main
from driftguard.diff import compare
from driftguard.scanner import is_excluded, scan


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "watched")
        os.makedirs(os.path.join(self.root, "sub"))
        self.write("a.conf", "alpha\n")
        self.write("sub/b.bin", "beta\n")
        self.db = os.path.join(self.tmp.name, "state", "baseline.json")
        self.key = os.path.join(self.tmp.name, "state", "key")
        self.log = os.path.join(self.tmp.name, "alerts.log")
        self.cfg = os.path.join(self.tmp.name, "dg.conf")
        with open(self.cfg, "w") as fh:
            fh.write(f"[paths]\ninclude = {self.root}\nexclude = *.swp\n"
                     f"[database]\npath = {self.db}\nkey_file = {self.key}\n"
                     f"[alerts]\nlog_file = {self.log}\n")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        with open(os.path.join(self.root, rel), "w") as fh:
            fh.write(text)

    def dg(self, *argv):
        return run(argv[0], "-c", self.cfg, *argv[1:])


class ScannerTests(Base):
    def test_scan_records_hash_and_types(self):
        entries = scan([self.root], [])
        a = entries[os.path.join(self.root, "a.conf")]
        self.assertEqual(a["type"], "file")
        self.assertEqual(len(a["sha256"]), 64)
        self.assertEqual(entries[os.path.join(self.root, "sub")]["type"], "dir")

    def test_symlink_not_followed(self):
        os.symlink("/etc/passwd", os.path.join(self.root, "link"))
        e = scan([self.root], [])[os.path.join(self.root, "link")]
        self.assertEqual(e["type"], "symlink")
        self.assertEqual(e["target"], "/etc/passwd")
        self.assertNotIn("sha256", e)

    def test_exclude_patterns(self):
        self.assertTrue(is_excluded("/etc/x.swp", ["*.swp"]))
        self.assertTrue(is_excluded("/var/log/syslog", ["/var/log"]))
        self.assertFalse(is_excluded("/var/logs", ["/var/log"]))
        self.write("junk.swp", "x")
        self.assertNotIn(os.path.join(self.root, "junk.swp"), scan([self.root], ["*.swp"]))

    def test_missing_root_is_reported_not_fatal(self):
        errors = []
        self.assertEqual(scan(["/no/such/dir"], [], errors=errors), {})
        self.assertEqual(len(errors), 1)


class DiffTests(unittest.TestCase):
    def test_compare(self):
        old = {"/a": {"sha256": "1", "mode": "0o644"}, "/b": {"sha256": "2"}}
        new = {"/a": {"sha256": "9", "mode": "0o600"}, "/c": {"sha256": "3"}}
        r = compare(old, new, ["sha256", "mode"])
        self.assertEqual(r.added, ["/c"])
        self.assertEqual(r.removed, ["/b"])
        self.assertEqual(r.modified[0].fields, {"sha256": ("1", "9"), "mode": ("0o644", "0o600")})

    def test_ignored_fields(self):
        r = compare({"/a": {"mtime": 1}}, {"/a": {"mtime": 2}}, ["sha256"])
        self.assertTrue(r.clean)


class CliTests(Base):
    def init(self):
        self.assertEqual(self.dg("genkey")[0], EXIT_OK)
        code, out, _ = self.dg("init")
        self.assertEqual(code, EXIT_OK, out)

    def test_clean_check(self):
        self.init()
        code, out, _ = self.dg("check")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("no changes", out)
        self.assertFalse(os.path.exists(self.log))

    def test_detects_modify_add_remove_and_alerts(self):
        self.init()
        self.write("a.conf", "tampered\n")
        self.write("new.sh", "evil\n")
        os.remove(os.path.join(self.root, "sub", "b.bin"))
        os.chmod(os.path.join(self.root, "sub"), 0o700)

        code, out, _ = self.dg("check", "--json")
        self.assertEqual(code, EXIT_CHANGES)
        report = json.loads(out)
        self.assertEqual(report["added"], [os.path.join(self.root, "new.sh")])
        self.assertEqual(report["removed"], [os.path.join(self.root, "sub", "b.bin")])
        modified = {m["path"]: m["changes"] for m in report["modified"]}
        self.assertIn("sha256", modified[os.path.join(self.root, "a.conf")])
        self.assertIn("mode", modified[os.path.join(self.root, "sub")])

        with open(self.log) as fh:
            self.assertIn("[MODIFIED]", fh.read())

    def test_update_accepts_changes(self):
        self.init()
        self.write("a.conf", "new legit content\n")
        self.assertEqual(self.dg("update", "--yes")[0], EXIT_OK)
        self.assertEqual(self.dg("check")[0], EXIT_OK)

    def test_check_update_flag(self):
        self.init()
        self.write("x", "1")
        self.assertEqual(self.dg("check", "--update", "--no-alert")[0], EXIT_CHANGES)
        self.assertEqual(self.dg("check")[0], EXIT_OK)

    def test_tampered_baseline_detected(self):
        self.init()
        with open(self.db) as fh:
            doc = json.load(fh)
        doc["entries"].pop(os.path.join(self.root, "a.conf"))
        with open(self.db, "w") as fh:
            json.dump(doc, fh)
        code, _, err = self.dg("check")
        self.assertEqual(code, EXIT_TAMPER)
        self.assertIn("INVALID", err)
        with open(self.log) as fh:
            self.assertIn("INVALID", fh.read())

    def test_deleted_key_detected(self):
        self.init()
        os.remove(self.key)
        self.assertEqual(self.dg("check")[0], EXIT_TAMPER)

    def test_init_refuses_overwrite(self):
        self.init()
        self.assertNotEqual(self.dg("init")[0], EXIT_OK)
        self.assertEqual(self.dg("init", "--force")[0], EXIT_OK)

    def test_unsigned_mode_works(self):
        code, _, err = run("init", "-p", self.root, "--db", self.db, "--key", "")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("not signed", err)
        self.assertEqual(run("check", "-p", self.root, "--db", self.db, "--key", "", "-q")[0], EXIT_OK)


class StoreTests(unittest.TestCase):
    def test_key_file_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            k = os.path.join(d, "key")
            store.generate_key(k)
            self.assertEqual(os.stat(k).st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                store.generate_key(k)


if __name__ == "__main__":
    unittest.main()
