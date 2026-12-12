import json
import os
import unittest
from unittest import mock

from driftguard.cli import EXIT_CHANGES, EXIT_ERROR, EXIT_OK, EXIT_TAMPER, main

from .helpers import TempTree, run

POSIX_ONLY = unittest.skipIf(os.name == "nt", "POSIX permissions")


class CliTests(TempTree):
    def setUp(self):
        super().setUp()
        self.db = os.path.join(self.tmp, "state", "baseline.json")
        self.key = os.path.join(self.tmp, "state", "key")
        self.log = os.path.join(self.tmp, "alerts.log")
        self.cfg = os.path.join(self.tmp, "dg.conf")
        with open(self.cfg, "w") as fh:
            fh.write(f"[paths]\ninclude = {self.root}\nexclude = *.swp\n"
                     f"[database]\npath = {self.db}\nkey_file = {self.key}\n"
                     f"[alerts]\nlog_file = {self.log}\n")

    def dg(self, *argv):
        return run(argv[0], "-c", self.cfg, *argv[1:])

    def init(self):
        self.assertEqual(self.dg("genkey")[0], EXIT_OK)
        code, out, err = self.dg("init")
        self.assertEqual(code, EXIT_OK, err)
        self.assertIn("Baseline created: 4 entries", out)

    def check_json(self):
        code, out, _ = self.dg("check", "--json")
        return code, json.loads(out)

    # --- genkey / init -------------------------------------------------
    def test_genkey_twice_fails_without_force(self):
        self.assertEqual(self.dg("genkey")[0], EXIT_OK)
        self.assertEqual(self.dg("genkey")[0], EXIT_ERROR)
        self.assertEqual(self.dg("genkey", "--force")[0], EXIT_OK)

    def test_genkey_without_key_path(self):
        code, _, err = self.dg("genkey", "--key", "")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("no key file", err)

    def test_init_refuses_overwrite(self):
        self.init()
        self.assertEqual(self.dg("init")[0], EXIT_ERROR)
        self.assertEqual(self.dg("init", "--force")[0], EXIT_OK)

    def test_init_warns_about_unreadable_files(self):
        with mock.patch("driftguard.scanner.sha256_file", side_effect=PermissionError(13, "denied")):
            code, _, err = self.dg("init")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("could not be read", err)

    # --- check -----------------------------------------------------------
    def test_clean_check(self):
        self.init()
        code, out, _ = self.dg("check")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("no changes", out)
        self.assertFalse(os.path.exists(self.log), "no alert on a clean check")

    def test_check_without_baseline(self):
        code, _, err = self.dg("check")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("driftguard init", err)

    def test_modified_content(self):
        self.init()
        self.write("a.conf", "tampered\n")
        code, r = self.check_json()
        self.assertEqual(code, EXIT_CHANGES)
        self.assertEqual(r["status"], "changes")
        self.assertIn("sha256", r["modified"][0]["changes"])

    def test_same_size_content_change(self):
        self.init()
        self.write("a.conf", "ALPHA\n")
        os.utime(self.p("a.conf"), (0, os.stat(self.db).st_mtime))
        code, r = self.check_json()
        self.assertEqual(code, EXIT_CHANGES)
        self.assertIn("sha256", r["modified"][0]["changes"])
        self.assertNotIn("size", r["modified"][0]["changes"])

    @POSIX_ONLY
    def test_permission_change(self):
        self.init()
        os.chmod(self.p("a.conf"), 0o777)
        _, r = self.check_json()
        self.assertEqual(r["modified"][0]["changes"]["mode"]["new"], "0o777")

    def test_added_and_removed(self):
        self.init()
        self.write("backdoor.sh", "evil\n")
        os.remove(self.p("sub/b.bin"))
        _, r = self.check_json()
        self.assertEqual(r["added"], [self.p("backdoor.sh")])
        self.assertEqual(r["removed"], [self.p("sub/b.bin")])

    def test_file_replaced_by_symlink(self):
        self.init()
        os.remove(self.p("a.conf"))
        os.symlink("/etc/shadow", self.p("a.conf"))
        _, r = self.check_json()
        changes = r["modified"][0]["changes"]
        self.assertEqual(changes["type"], {"old": "file", "new": "symlink"})
        self.assertIn("shadow", changes["target"]["new"])

    def test_excluded_files_ignored(self):
        self.init()
        self.write("edit.swp", "x")
        self.assertEqual(self.dg("check")[0], EXIT_OK)

    def test_alert_written_to_log(self):
        self.init()
        self.write("a.conf", "x")
        self.dg("check")
        with open(self.log) as fh:
            log = fh.read()
        self.assertIn("[MODIFIED]", log)
        self.assertNotIn("\033[", log, "alerts are plain text")

    def test_no_alert_flag(self):
        self.init()
        self.write("a.conf", "x")
        self.assertEqual(self.dg("check", "--no-alert")[0], EXIT_CHANGES)
        self.assertFalse(os.path.exists(self.log))

    def test_check_update_flag(self):
        self.init()
        self.write("x", "1")
        self.assertEqual(self.dg("check", "--update", "--no-alert")[0], EXIT_CHANGES)
        self.assertEqual(self.dg("check")[0], EXIT_OK)

    def test_color_flag(self):
        self.init()
        self.assertIn("\033[32m", self.dg("check", "--color", "always")[1])
        self.assertNotIn("\033[", self.dg("check", "--color", "never")[1])

    def test_no_color_env(self):
        self.init()
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
            self.assertNotIn("\033[", self.dg("check")[1])

    def test_command_line_overrides_config(self):
        self.init()
        other = os.path.join(self.tmp, "other")
        os.makedirs(other)
        db2 = os.path.join(self.tmp, "db2.json")
        self.assertEqual(self.dg("init", "-p", other, "--db", db2)[0], EXIT_OK)
        with open(db2) as fh:
            self.assertEqual(json.load(fh)["include"], [other])

    # --- update ----------------------------------------------------------
    def test_update_yes(self):
        self.init()
        self.write("a.conf", "new legit content\n")
        code, out, _ = self.dg("update", "--yes")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Accepting:", out)
        self.assertEqual(self.dg("check")[0], EXIT_OK)

    def test_update_prompt_accept(self):
        self.init()
        self.write("a.conf", "x")
        with mock.patch("builtins.input", return_value="tak"):
            self.assertEqual(self.dg("update")[0], EXIT_OK)
        self.assertEqual(self.dg("check")[0], EXIT_OK)

    def test_update_prompt_decline(self):
        self.init()
        self.write("a.conf", "x")
        with mock.patch("builtins.input", return_value="n"):
            code, out, _ = self.dg("update")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("Aborted", out)
        self.assertEqual(self.dg("check", "--no-alert")[0], EXIT_CHANGES)

    def test_update_refuses_tampered_baseline_without_force(self):
        self.init()
        self.tamper_baseline()
        self.assertEqual(self.dg("update", "-y")[0], EXIT_ERROR)
        self.assertEqual(self.dg("update", "-y", "--force")[0], EXIT_OK)
        self.assertEqual(self.dg("check")[0], EXIT_OK)

    # --- tamper ------------------------------------------------------------
    def tamper_baseline(self):
        with open(self.db) as fh:
            doc = json.load(fh)
        doc["entries"].pop(self.p("a.conf"))
        with open(self.db, "w") as fh:
            json.dump(doc, fh)

    def test_tampered_baseline_detected_and_alerted(self):
        self.init()
        self.tamper_baseline()
        code, _, err = self.dg("check")
        self.assertEqual(code, EXIT_TAMPER)
        self.assertIn("INVALID", err)
        with open(self.log) as fh:
            self.assertIn("INVALID", fh.read())

    def test_tamper_json_output(self):
        self.init()
        self.tamper_baseline()
        code, out, _ = self.dg("check", "--json")
        self.assertEqual(code, EXIT_TAMPER)
        self.assertEqual(json.loads(out)["status"], "tamper")

    def test_deleted_key_detected(self):
        self.init()
        os.remove(self.key)
        self.assertEqual(self.dg("check")[0], EXIT_TAMPER)

    def test_unsigned_mode(self):
        code, _, err = run("init", "-p", self.root, "--db", self.db, "--key", "")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("not signed", err)
        self.assertEqual(run("check", "-p", self.root, "--db", self.db, "--key", "", "-q")[0], EXIT_OK)

    # --- status ------------------------------------------------------------
    def test_status_before_init(self):
        code, out, _ = self.dg("status")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Configuration", out)
        self.assertIn(self.root, out)
        self.assertIn("run: driftguard init", out)

    def test_status_after_init(self):
        self.init()
        code, out, _ = self.dg("status")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("valid", out)
        self.assertIn("2 files, 2 directories", out)
        self.assertIn(f"log file {self.log}", out)

    def test_status_wraps_long_lists(self):
        with open(self.cfg, "a") as fh:
            fh.write("[paths]\n" if False else "")
        excludes = ", ".join(f"/very/long/excluded/folder/number/{i}" for i in range(12))
        code, out, _ = run("status", "-p", self.root, "--db", self.db, "--key", "", "--color", "never",
                           *sum((["-x", e.strip()] for e in excludes.split(",")), []))
        self.assertEqual(code, EXIT_OK)
        self.assertTrue(all(len(line) < 110 for line in out.splitlines()), out)
        self.assertIn("number/11", out)

    def test_status_tampered(self):
        self.init()
        self.tamper_baseline()
        code, out, _ = self.dg("status")
        self.assertEqual(code, EXIT_TAMPER)
        self.assertIn("INVALID", out)

    # --- friendly output ---------------------------------------------------
    def test_check_shows_summary_and_risk(self):
        self.init()
        self.write("evil.cmd", "x")  # executable by extension (Windows) and mode (POSIX)
        os.chmod(self.p("evil.cmd"), 0o755)
        code, out, _ = self.dg("check", "--color", "never")
        self.assertEqual(code, EXIT_CHANGES)
        self.assertIn("[ALERT] 1 change(s)", out)
        self.assertIn("Summary", out)
        self.assertIn("new executable", out)
        self.assertIn("Alert sent via", out)
        self.assertIn("driftguard update", out)

    def test_check_without_alert_channels(self):
        code, _, _ = run("init", "-p", self.root, "--db", self.db, "--key", "")
        self.write("a.conf", "x")
        _, out, _ = run("check", "-p", self.root, "--db", self.db, "--key", "", "-q")
        self.assertIn("No alert channels configured", out)

    def test_failed_alert_delivery_is_reported(self):
        with open(self.cfg, "a") as fh:
            fh.write("command = exit 3\n")
        self.init()
        self.write("a.conf", "x")
        _, _, err = self.dg("check")
        self.assertIn("Alert delivery failed: command", err)

    def test_json_output_is_pure_json(self):
        self.init()
        self.write("a.conf", "x")
        _, out, _ = self.dg("check", "--json")
        json.loads(out)  # no header or decorations mixed in

    def test_update_nothing_to_accept(self):
        self.init()
        code, out, _ = self.dg("update")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Nothing to accept", out)

    @POSIX_ONLY
    def test_update_warns_about_suspicious(self):
        self.init()
        os.chmod(self.p("a.conf"), 0o4755)
        _, out, _ = self.dg("update", "-y")
        self.assertIn("look suspicious", out)

    def test_init_prints_next_step(self):
        self.dg("genkey")
        _, out, _ = self.dg("init")
        self.assertIn("2 files, 2 directories", out)
        self.assertIn("Next: run driftguard check", out)

    def test_help_lists_examples(self):
        from driftguard.cli import build_parser
        text = build_parser().format_help()
        self.assertIn("exit codes:", text)
        self.assertIn("status", text)

    # --- errors --------------------------------------------------------------
    def test_bad_config_is_error_not_crash(self):
        with open(self.cfg, "w") as fh:
            fh.write("[options]\nignore_fields = bogus\n")
        code, _, err = self.dg("check")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("bogus", err)

    def test_missing_config(self):
        code, _, err = run("check", "-c", os.path.join(self.tmp, "nope.conf"))
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("not found", err)

    def test_no_subcommand_exits(self):
        with self.assertRaises(SystemExit):
            run()

    def test_python_m_entry_point(self):
        import subprocess
        import sys

        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        res = subprocess.run([sys.executable, "-m", "driftguard", "--version"],
                             cwd=repo, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertIn("driftguard", res.stdout)


if __name__ == "__main__":
    unittest.main()
