import io
import os
import unittest
from unittest import mock

from driftguard import ui
from driftguard.diff import compare

PLAIN = ui.Style(color=False)
COLOR = ui.Style(color=True)
ASCII = ui.Style(color=False, unicode=False)


class FakeStream(io.StringIO):
    def __init__(self, tty, encoding="utf-8"):
        super().__init__()
        self._tty, self._enc = tty, encoding

    def isatty(self):
        return self._tty

    @property
    def encoding(self):
        return self._enc


class StyleTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(ui, "enable_windows_ansi", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_plain_returns_text(self):
        self.assertEqual(PLAIN("hi", "red", "bold"), "hi")

    def test_color_wraps_ansi(self):
        self.assertEqual(COLOR("hi", "red", "bold"), "\033[31;1mhi\033[0m")

    def test_no_styles(self):
        self.assertEqual(COLOR("hi"), "hi")

    def test_visible_len_ignores_ansi(self):
        self.assertEqual(ui.visible_len(COLOR("hello", "bred")), 5)

    def test_auto_color_on_tty(self):
        with mock.patch.dict(os.environ, {"TERM": "xterm"}, clear=True):
            self.assertTrue(ui.Style.for_stream(FakeStream(True)).color)
            self.assertFalse(ui.Style.for_stream(FakeStream(False)).color)

    def test_no_color_env_and_dumb_term(self):
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
            self.assertFalse(ui.Style.for_stream(FakeStream(True)).color)
        with mock.patch.dict(os.environ, {"TERM": "dumb"}, clear=True):
            self.assertFalse(ui.Style.for_stream(FakeStream(True)).color)

    def test_forced_modes(self):
        self.assertTrue(ui.Style.for_stream(FakeStream(False), "always").color)
        self.assertFalse(ui.Style.for_stream(FakeStream(True), "never").color)

    def test_ascii_fallback_for_non_utf_terminals(self):
        st = ui.Style.for_stream(FakeStream(True, "ascii"))
        self.assertEqual(st.sym["ok"], "OK")
        self.assertEqual(ui.Style.for_stream(FakeStream(True, "UTF-8")).sym["ok"], "✔")


class HumanValueTests(unittest.TestCase):
    def test_size(self):
        self.assertEqual(ui.human_size(0), "0 B")
        self.assertEqual(ui.human_size(1023), "1023 B")
        self.assertEqual(ui.human_size(1536), "1.5 KB")
        self.assertEqual(ui.human_size(5 * 1024 ** 2), "5.0 MB")
        self.assertEqual(ui.human_size(3 * 1024 ** 4), "3072.0 GB")
        self.assertEqual(ui.human_size(None), "-")

    def test_mode(self):
        self.assertEqual(ui.human_mode("0o755"), "rwxr-xr-x")
        self.assertEqual(ui.human_mode("0o4755"), "rwsr-xr-x")
        self.assertEqual(ui.human_mode("0o4644"), "rwSr--r--")
        self.assertEqual(ui.human_mode("0o1777", "dir"), "rwxrwxrwt")
        self.assertEqual(ui.human_mode(None), "-")

    def test_time(self):
        self.assertRegex(ui.human_time(0), r"^19(69|70)-\d\d-\d\d \d\d:\d\d:\d\d$")
        self.assertEqual(ui.human_time(None), "-")

    def test_value_by_field(self):
        self.assertEqual(ui.human_value("sha256", "ab" * 32), "abababababab…")
        self.assertEqual(ui.human_value("mode", "0o644"), "rw-r--r-- (644)")
        self.assertEqual(ui.human_value("size", 2048), "2.0 KB")
        self.assertEqual(ui.human_value("target", None), "(none)")
        self.assertEqual(ui.human_value("type", "file"), "file")

    @unittest.skipIf(os.name == "nt", "no POSIX users on Windows")
    def test_uid_names(self):
        self.assertIn("(0)", ui.human_value("uid", 0))
        self.assertEqual(ui.human_value("uid", 98765), "98765")  # unknown user
        self.assertEqual(ui.human_value("gid", 98765), "98765")

    def test_windows_values(self):
        self.assertEqual(ui.human_value("attrs", "HS"), "HS (hidden, system)")
        self.assertEqual(ui.human_value("attrs", ""), "none")
        self.assertEqual(ui.human_value("acl", "f" * 64), "ffffffffffff…")
        self.assertEqual(ui.human_value("acl", "f" * 64, ell="..."), "ffffffffffff...")
        self.assertEqual(ui.human_value("owner", "NT SERVICE\\TrustedInstaller"), "NT SERVICE\\TrustedInstaller")

    def test_duration(self):
        self.assertEqual(ui.human_duration(0.25), "250 ms")
        self.assertEqual(ui.human_duration(2.345), "2.3 s")


class RiskTests(unittest.TestCase):
    def f(self, mode, **kw):
        return {"type": "file", "mode": mode, "uid": 0, **kw}

    def test_suid_and_sgid(self):
        self.assertEqual(ui.risk_notes(self.f("0o755"), self.f("0o4755")), ["SUID bit set"])
        self.assertEqual(ui.risk_notes(self.f("0o755"), self.f("0o2755")), ["SGID bit set"])

    def test_sgid_on_directory_is_normal(self):
        d = {"type": "dir", "mode": "0o755", "uid": 0}
        self.assertEqual(ui.risk_notes(d, dict(d, mode="0o2755")), [])

    def test_already_suid_is_not_new(self):
        self.assertEqual(ui.risk_notes(self.f("0o4755"), self.f("0o4755", size=1)), [])

    def test_world_writable(self):
        self.assertIn("now world-writable", ui.risk_notes(self.f("0o644"), self.f("0o666")))

    def test_owner_changed(self):
        self.assertIn("owner changed", ui.risk_notes(self.f("0o644"), self.f("0o644", uid=1000)))

    def test_replaced_by_symlink(self):
        link = {"type": "symlink", "mode": "0o777", "uid": 0}
        notes = ui.risk_notes(self.f("0o644"), link)
        self.assertIn("file replaced by a symlink", notes)
        self.assertNotIn("now world-writable", notes)

    def test_new_executable(self):
        self.assertEqual(ui.risk_notes(None, self.f("0o755")), ["new executable"])
        self.assertEqual(ui.risk_notes(None, self.f("0o644")), [])

    # Windows-style entries: no mode/uid, but attrs, owner and acl.
    def w(self, **kw):
        return {"type": "file", "attrs": "A", "owner": "NT SERVICE\\TrustedInstaller", "acl": "1" * 64, **kw}

    def test_windows_acl_changed(self):
        self.assertEqual(ui.risk_notes(self.w(), self.w(acl="2" * 64)), ["ACL changed"])

    def test_windows_owner_changed(self):
        self.assertEqual(ui.risk_notes(self.w(), self.w(owner="BUILTIN\\Users")), ["owner changed"])

    def test_windows_now_hidden(self):
        self.assertEqual(ui.risk_notes(self.w(attrs=""), self.w(attrs="HS")), ["now hidden"])

    def test_windows_new_executable_by_extension(self):
        self.assertEqual(ui.risk_notes(None, self.w(), r"C:\Windows\System32\evil.DLL"), ["new executable"])
        self.assertEqual(ui.risk_notes(None, self.w(), r"C:\Windows\System32\notes.txt"), [])

    def test_extension_ignored_when_posix_mode_known(self):
        self.assertEqual(ui.risk_notes(None, self.f("0o644"), "/tmp/x.exe"), [])

    def test_harmless_change(self):
        self.assertEqual(ui.risk_notes(self.f("0o644"), self.f("0o600")), [])


class LayoutTests(unittest.TestCase):
    def test_box_is_rectangular(self):
        out = ui.box(COLOR, "Title", ["short", COLOR("a much longer row", "red")])
        widths = {ui.visible_len(line) for line in out.splitlines()}
        self.assertEqual(len(widths), 1)
        self.assertIn("Title", out)

    def test_box_title_wider_than_rows(self):
        out = ui.box(PLAIN, "A very long title here", ["x"])
        self.assertEqual(len({len(line) for line in out.splitlines()}), 1)

    def test_ascii_ellipsis_in_report(self):
        r = compare({"/a": {"sha256": "a" * 64}}, {"/a": {"sha256": "b" * 64}}, ["sha256"])
        text, _ = ui.render_report(ASCII, r, {"/a": {}}, {"/a": {}})
        text.encode("ascii")
        self.assertIn("aaaaaaaaaaaa... -> bbbbbbbbbbbb...", text)

    def test_ascii_box(self):
        out = ui.box(ASCII, "T", ["row"])
        self.assertTrue(out.startswith("+-"))
        out.encode("ascii")

    def test_header(self):
        out = ui.header(PLAIN, "check", ["host vm", "", "signed"])
        self.assertEqual(out, "◆ Driftguard check  host vm · signed")

    def test_badge(self):
        self.assertEqual(ui.badge(PLAIN, "ALERT", "red"), "[ALERT]")
        self.assertIn("41m", ui.badge(COLOR, "ALERT", "red"))

    def test_status_warn_error(self):
        self.assertEqual(ui.status_line(PLAIN, True, "fine"), "✔ fine")
        self.assertEqual(ui.status_line(PLAIN, False, "bad"), "✖ bad")
        self.assertEqual(ui.warn(PLAIN, "careful", "do x"), "⚠ careful\n  do x")
        self.assertEqual(ui.error(PLAIN, "boom"), "✖ error: boom")

    def test_tamper_banner(self):
        out = ui.tamper_banner(PLAIN, "signature is INVALID")
        self.assertIn("[TAMPER ALERT]", out)
        self.assertIn("signature is INVALID", out)


class RenderReportTests(unittest.TestCase):
    def setUp(self):
        self.old = {
            "/etc/hosts": {"type": "file", "sha256": "a" * 64, "size": 10, "mode": "0o644", "uid": 0},
            "/usr/bin/ls": {"type": "file", "sha256": "c" * 64, "mode": "0o755", "uid": 0},
            "/etc/issue": {"type": "file", "size": 26, "mode": "0o644", "uid": 0},
        }
        self.new = {
            "/etc/hosts": {"type": "file", "sha256": "b" * 64, "size": 12, "mode": "0o644", "uid": 0},
            "/usr/bin/ls": {"type": "file", "sha256": "c" * 64, "mode": "0o4755", "uid": 0},
            "/usr/bin/backdoor": {"type": "file", "size": 48, "mode": "0o755", "uid": 0},
            "/tmp/link": {"type": "symlink", "target": "/etc/shadow", "mode": "0o777", "uid": 0},
        }
        self.report = compare(self.old, self.new, ["sha256", "size", "mode"])

    def test_windows_entry_summary(self):
        new = {"C:\\x.exe": {"type": "file", "size": 5, "attrs": "HS"}}
        r = compare({}, new, ["sha256"])
        text, risky = ui.render_report(PLAIN, r, {}, new)
        self.assertIn("(file, 5 B, attributes HS)", text)
        self.assertEqual(risky, 1)

    def test_contents(self):
        text, risky = ui.render_report(PLAIN, self.report, self.old, self.new)
        self.assertIn("~ MODIFIED  /etc/hosts", text)
        self.assertIn("content", text)
        self.assertIn("aaaaaaaaaaaa… → bbbbbbbbbbbb…", text)
        self.assertIn("10 B → 12 B", text)
        self.assertIn("rwxr-xr-x (755) → rwsr-xr-x (4755)", text)
        self.assertIn("+ ADDED     /usr/bin/backdoor (file, 48 B, rwxr-xr-x)", text)
        self.assertIn("(symlink, → /etc/shadow)", text)
        self.assertIn("− REMOVED   /etc/issue (file, 26 B, rw-r--r--)", text)
        self.assertIn("╭─ Summary", text)
        self.assertEqual(risky, 2)  # SUID on ls, new executable backdoor
        self.assertIn("suspicious", text)
        self.assertIn("SUID bit set", text)

    def test_accept_title(self):
        text, _ = ui.render_report(PLAIN, self.report, self.old, self.new, accept=True)
        self.assertIn("To accept", text)

    def test_no_suspicious_row_when_harmless(self):
        r = compare({"/a": {"size": 1}}, {"/a": {"size": 2}}, ["size"])
        text, risky = ui.render_report(PLAIN, r, {"/a": {"size": 1}}, {"/a": {"size": 2}})
        self.assertEqual(risky, 0)
        self.assertNotIn("suspicious", text)

    def test_color_output_has_same_visible_text(self):
        plain, _ = ui.render_report(PLAIN, self.report, self.old, self.new)
        colored, _ = ui.render_report(COLOR, self.report, self.old, self.new)
        self.assertIn("\033[", colored)
        self.assertEqual(ui._ANSI.sub("", colored), plain)


class ProgressTests(unittest.TestCase):
    def test_disabled_counts_silently(self):
        stream = FakeStream(False)
        p = ui.Progress(PLAIN, "Scanning", stream=stream)
        for i in range(5):
            p(f"/f{i}")
        p.done()
        self.assertEqual(p.count, 5)
        self.assertEqual(stream.getvalue(), "")

    def test_enabled_draws_and_clears(self):
        stream = FakeStream(True)
        p = ui.Progress(PLAIN, "Scanning", stream=stream)
        p("/etc/" + "x" * 80)
        self.assertIn("Scanning", stream.getvalue())
        self.assertIn("…", stream.getvalue())
        p.done()
        self.assertTrue(stream.getvalue().endswith("\r\033[K"))

    def test_throttled(self):
        stream = FakeStream(True)
        p = ui.Progress(PLAIN, "S", stream=stream)
        for i in range(1000):
            p(f"/f{i}")
        self.assertLess(stream.getvalue().count("\r"), 10)


if __name__ == "__main__":
    unittest.main()
