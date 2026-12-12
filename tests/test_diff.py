import unittest

from driftguard.diff import Report, compare, format_text

H1, H2 = "a" * 64, "b" * 64


class CompareTests(unittest.TestCase):
    def test_identical_is_clean(self):
        state = {"/a": {"sha256": H1}}
        r = compare(state, dict(state), ["sha256"])
        self.assertTrue(r.clean)
        self.assertEqual(r.total, 0)

    def test_added_removed_sorted(self):
        r = compare({"/z": {}, "/b": {}}, {"/y": {}, "/a": {}}, [])
        self.assertEqual(r.added, ["/a", "/y"])
        self.assertEqual(r.removed, ["/b", "/z"])

    def test_modified_lists_only_changed_fields(self):
        old = {"/a": {"sha256": H1, "mode": "0o644", "uid": 0}}
        new = {"/a": {"sha256": H2, "mode": "0o644", "uid": 1000}}
        r = compare(old, new, ["sha256", "mode", "uid"])
        self.assertEqual(r.modified[0].fields, {"sha256": (H1, H2), "uid": (0, 1000)})

    def test_ignored_fields_not_compared(self):
        r = compare({"/a": {"mtime": 1, "inode": 5}}, {"/a": {"mtime": 2, "inode": 6}}, ["sha256"])
        self.assertTrue(r.clean)

    def test_type_change(self):
        r = compare({"/a": {"type": "file"}}, {"/a": {"type": "symlink", "target": "/x"}}, ["type", "target"])
        self.assertEqual(r.modified[0].fields, {"type": ("file", "symlink"), "target": (None, "/x")})

    def test_total(self):
        r = compare({"/a": {"x": 1}, "/b": {}}, {"/a": {"x": 2}, "/c": {}}, ["x"])
        self.assertEqual(r.total, 3)

    def test_to_dict(self):
        r = compare({"/a": {"x": 1}}, {"/a": {"x": 2}}, ["x"])
        self.assertEqual(r.to_dict(), {
            "added": [], "removed": [],
            "modified": [{"path": "/a", "changes": {"x": {"old": 1, "new": 2}}}],
        })


class FormatTests(unittest.TestCase):
    def report(self):
        return compare(
            {"/etc/hosts": {"sha256": H1, "size": 10}, "/etc/old": {}},
            {"/etc/hosts": {"sha256": H2, "size": 12}, "/etc/new": {}},
            ["sha256", "size"],
        )

    def test_clean(self):
        self.assertEqual(format_text(Report()), "OK: no changes since the baseline.")

    def test_changes(self):
        text = format_text(self.report())
        self.assertTrue(text.startswith("ALERT: 3 change(s)"))
        self.assertIn("(1 modified, 1 added, 1 removed)", text)
        self.assertIn("[MODIFIED] /etc/hosts", text)
        self.assertIn("[ADDED]    /etc/new", text)
        self.assertIn("[REMOVED]  /etc/old", text)
        self.assertIn("size: 10 -> 12", text)

    def test_hashes_shortened(self):
        text = format_text(self.report())
        self.assertIn("aaaaaaaaaaaaaaaa… -> bbbbbbbbbbbbbbbb…", text)
        self.assertNotIn(H1, text)

    def test_none_shown_explicitly(self):
        r = compare({"/a": {}}, {"/a": {"target": "/x"}}, ["target"])
        self.assertIn("target: None -> /x", format_text(r))

    def test_empty_value_shown_as_none(self):
        r = compare({"/a": {"attrs": ""}}, {"/a": {"attrs": "H"}}, ["attrs"])
        self.assertIn("attrs: (none) -> H", format_text(r))

    def test_no_color_by_default(self):
        self.assertNotIn("\033[", format_text(self.report()))

    def test_color(self):
        text = format_text(self.report(), color=True)
        self.assertIn("\033[31mALERT", text)
        self.assertIn("\033[32mOK", format_text(Report(), color=True))


if __name__ == "__main__":
    unittest.main()
