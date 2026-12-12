import hashlib
import os
import unittest

POSIX_ONLY = unittest.skipIf(os.name == "nt", "POSIX-only behaviour")
from unittest import mock

from driftguard import scanner
from driftguard.scanner import describe, is_excluded, scan, sha256_file

from .helpers import TempTree


class Sha256Tests(TempTree):
    def test_matches_hashlib(self):
        self.write("a.conf", "hello\n")
        self.assertEqual(sha256_file(self.p("a.conf")), hashlib.sha256(b"hello\n").hexdigest())

    def test_large_file_read_in_chunks(self):
        data = os.urandom(scanner.CHUNK * 2 + 123)
        with open(self.p("big"), "wb") as fh:
            fh.write(data)
        self.assertEqual(sha256_file(self.p("big")), hashlib.sha256(data).hexdigest())

    def test_empty_file(self):
        self.write("empty", "")
        self.assertEqual(sha256_file(self.p("empty")), hashlib.sha256(b"").hexdigest())


class ExcludeTests(unittest.TestCase):
    def test_glob_on_name(self):
        self.assertTrue(is_excluded("/etc/x.swp", ["*.swp"]))
        self.assertFalse(is_excluded("/etc/x.swp.conf", ["*.swp"]))

    def test_glob_on_full_path(self):
        self.assertTrue(is_excluded("/var/cache/a/b", ["/var/cache/*"]))

    def test_exact_path(self):
        self.assertTrue(is_excluded("/etc/mtab", ["/etc/mtab"]))

    def test_directory_prefix(self):
        self.assertTrue(is_excluded("/var/log/syslog", ["/var/log"]))
        self.assertTrue(is_excluded("/var/log/syslog", ["/var/log/"]))

    @unittest.skipUnless(os.name == "nt", "Windows paths")
    def test_windows_case_and_separators(self):
        self.assertTrue(is_excluded(r"C:\Windows\System32\LogFiles\x.txt", [r"c:\windows\system32\logfiles"]))
        self.assertTrue(is_excluded(r"C:\Windows\System32\LogFiles\x.txt", ["C:/Windows/System32/LogFiles/"]))
        self.assertTrue(is_excluded(r"C:\Temp\TRACE.ETL", ["*.etl"]))

    def test_prefix_needs_separator(self):
        self.assertFalse(is_excluded("/var/logs", ["/var/log"]))

    def test_no_patterns(self):
        self.assertFalse(is_excluded("/etc/passwd", []))


class DescribeTests(TempTree):
    def test_regular_file_portable(self):
        e = describe(self.p("a.conf"))
        self.assertEqual(e["type"], "file")
        self.assertEqual(e["size"], 6)
        self.assertEqual(e["sha256"], hashlib.sha256(b"alpha\n").hexdigest())
        self.assertIsInstance(e["mtime"], int)
        if os.name == "nt":
            self.assertNotIn("mode", e)
            self.assertIn("attrs", e)
        else:
            self.assertNotIn("attrs", e)
            self.assertIn("mode", e)

    @POSIX_ONLY
    def test_regular_file(self):
        os.chmod(self.p("a.conf"), 0o640)
        e = describe(self.p("a.conf"))
        self.assertEqual(e["type"], "file")
        self.assertEqual(e["size"], 6)
        self.assertEqual(e["mode"], "0o640")
        self.assertEqual(e["uid"], os.getuid())
        self.assertEqual(e["sha256"], hashlib.sha256(b"alpha\n").hexdigest())
        self.assertIn("inode", e)
        self.assertIsInstance(e["mtime"], int)

    def test_directory_has_no_size_or_mtime(self):
        e = describe(self.p("sub"))
        self.assertEqual(e["type"], "dir")
        self.assertNotIn("size", e)
        self.assertNotIn("mtime", e)
        self.assertNotIn("sha256", e)

    def test_symlink_not_followed(self):
        os.symlink("a.conf", self.p("link"))
        e = describe(self.p("link"))
        self.assertEqual(e["type"], "symlink")
        self.assertEqual(e["target"], "a.conf")
        self.assertNotIn("sha256", e)

    def test_dangling_symlink(self):
        os.symlink("/no/such/file", self.p("dangling"))
        self.assertEqual(describe(self.p("dangling"))["target"], "/no/such/file")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no FIFOs on this OS")
    def test_fifo_is_other(self):
        os.mkfifo(self.p("pipe"))
        self.assertEqual(describe(self.p("pipe"))["type"], "other")

    def test_unreadable_file_records_error(self):
        with mock.patch.object(scanner, "sha256_file", side_effect=PermissionError(13, "Permission denied")):
            e = describe(self.p("a.conf"))
        self.assertIn("PermissionError", e["error"])
        self.assertNotIn("sha256", e)

    def test_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            describe(self.p("nope"))


class ScanTests(TempTree):
    def test_finds_everything(self):
        entries = scan([self.root], [])
        self.assertEqual(set(entries), {self.root, self.p("a.conf"), self.p("sub"), self.p("sub/b.bin")})

    def test_relative_root_becomes_absolute(self):
        cwd = os.getcwd()
        os.chdir(self.tmp)
        try:
            entries = scan(["watched"], [])
        finally:
            os.chdir(cwd)
        self.assertIn(self.p("a.conf"), entries)

    def test_excluded_file_and_directory(self):
        self.write("junk.swp", "x")
        entries = scan([self.root], ["*.swp", self.p("sub")])
        self.assertNotIn(self.p("junk.swp"), entries)
        self.assertNotIn(self.p("sub"), entries)
        self.assertNotIn(self.p("sub/b.bin"), entries)

    def test_excluded_root_skipped(self):
        self.assertEqual(scan([self.root], [self.root]), {})

    def test_single_file_root(self):
        self.assertEqual(list(scan([self.p("a.conf")], [])), [self.p("a.conf")])

    def test_overlapping_roots_not_duplicated(self):
        entries = scan([self.root, self.p("sub")], [])
        self.assertEqual(len(entries), 4)

    def test_does_not_descend_into_symlinked_dir(self):
        os.symlink(self.p("sub"), self.p("sublink"))
        entries = scan([self.root], [])
        self.assertEqual(entries[self.p("sublink")]["type"], "symlink")
        self.assertNotIn(self.p("sublink/b.bin"), entries)

    def test_missing_root_reported(self):
        errors = []
        self.assertEqual(scan(["/no/such/dir"], [], errors=errors), {})
        self.assertIn("does not exist", errors[0])

    def test_unreadable_directory_reported(self):
        with mock.patch("os.listdir", side_effect=PermissionError(13, "Permission denied")):
            errors = []
            entries = scan([self.root], [], errors=errors)
        self.assertIn(self.root, entries)
        self.assertTrue(any("Permission denied" in e for e in errors))

    def test_hash_error_goes_to_errors(self):
        with mock.patch.object(scanner, "sha256_file", side_effect=OSError(5, "I/O error")):
            errors = []
            scan([self.root], [], errors=errors)
        self.assertEqual(len(errors), 2)  # a.conf and sub/b.bin

    def test_one_file_system_stops_at_other_device(self):
        real_lstat = os.lstat

        class FakeStat:
            def __init__(self, st, dev):
                self._st, self.st_dev = st, dev

            def __getattr__(self, name):
                return getattr(self._st, name)

        def fake_lstat(path):
            st = real_lstat(path)
            return FakeStat(st, 999) if path == self.p("sub") else st

        with mock.patch("os.lstat", side_effect=fake_lstat):
            on = scan([self.root], [], one_file_system=True)
            off = scan([self.root], [], one_file_system=False)
        self.assertIn(self.p("sub"), on)
        self.assertNotIn(self.p("sub/b.bin"), on)
        self.assertIn(self.p("sub/b.bin"), off)


if __name__ == "__main__":
    unittest.main()
