import os
import tempfile
import unittest
from unittest import mock

from driftguard import config
from driftguard.config import ALL_FIELDS, Config, load_config


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self._tmp.name, "dg.conf")

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, text):
        with open(self.path, "w") as fh:
            fh.write(text)

    def test_defaults(self):
        cfg = Config()
        self.assertEqual(cfg.include, config.DEFAULT_INCLUDE)
        self.assertEqual(cfg.ignore_fields, ["inode"])
        self.assertNotIn("inode", cfg.compare_fields)
        self.assertIn("sha256", cfg.compare_fields)
        self.assertFalse(cfg.syslog)

    def test_no_path_and_no_default_file_gives_defaults(self):
        with mock.patch.object(config, "DEFAULT_CONFIG_PATH", os.path.join(self._tmp.name, "nope")):
            self.assertEqual(load_config(None), Config())

    def test_default_file_used_when_present(self):
        self.write("[database]\npath = /x/db.json\n")
        with mock.patch.object(config, "DEFAULT_CONFIG_PATH", self.path):
            self.assertEqual(load_config(None).database, "/x/db.json")

    def test_explicit_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            load_config(os.path.join(self._tmp.name, "missing.conf"))

    def test_full_file(self):
        self.write(
            "[paths]\ninclude =\n    /etc\n    /usr/bin\nexclude = *.swp, /etc/mtab\n"
            "[database]\npath = /db.json\nkey_file =\n"
            "[options]\nignore_fields = mtime, inode\none_file_system = no\n"
            "[alerts]\nsyslog = yes\nlog_file = /log\nwebhook = http://h/x\ncommand = mail root\n"
        )
        cfg = load_config(self.path)
        self.assertEqual(cfg.include, ["/etc", "/usr/bin"])
        self.assertEqual(cfg.exclude, ["*.swp", "/etc/mtab"])
        self.assertEqual(cfg.database, "/db.json")
        self.assertIsNone(cfg.key_file)
        self.assertEqual(cfg.ignore_fields, ["mtime", "inode"])
        self.assertNotIn("mtime", cfg.compare_fields)
        self.assertFalse(cfg.one_file_system)
        self.assertTrue(cfg.syslog)
        self.assertEqual((cfg.log_file, cfg.webhook, cfg.command), ("/log", "http://h/x", "mail root"))

    def test_partial_file_keeps_other_defaults(self):
        self.write("[alerts]\nlog_file = /var/log/dg.log\n")
        cfg = load_config(self.path)
        self.assertEqual(cfg.log_file, "/var/log/dg.log")
        self.assertEqual(cfg.include, Config().include)
        self.assertEqual(cfg.key_file, Config().key_file)

    def test_empty_alert_values_mean_off(self):
        self.write("[alerts]\nwebhook =\ncommand =   \n")
        cfg = load_config(self.path)
        self.assertIsNone(cfg.webhook)
        self.assertIsNone(cfg.command)

    def test_unknown_ignore_field_rejected(self):
        self.write("[options]\nignore_fields = sha256, colour\n")
        with self.assertRaisesRegex(ValueError, "colour"):
            load_config(self.path)

    def test_percent_sign_is_literal(self):
        self.write("[alerts]\nwebhook = https://h/x?a=%20b\n")
        self.assertEqual(load_config(self.path).webhook, "https://h/x?a=%20b")

    def test_environment_variables_expanded(self):
        with mock.patch.dict(os.environ, {"DG_TEST_DIR": "/srv/dg"}):
            self.write("[paths]\ninclude = $DG_TEST_DIR/a\n[database]\npath = ${DG_TEST_DIR}/db.json\n"
                       "key_file = ~/dg.key\n[alerts]\nlog_file = $DG_TEST_DIR/dg.log\n")
            cfg = load_config(self.path)
        self.assertEqual(cfg.include, ["/srv/dg/a"])
        self.assertEqual(cfg.database, "/srv/dg/db.json")
        self.assertFalse(cfg.key_file.startswith("~"))
        self.assertEqual(cfg.log_file, "/srv/dg/dg.log")

    def test_eventlog_option(self):
        self.write("[alerts]\neventlog = yes\n")
        self.assertTrue(load_config(self.path).eventlog)
        self.assertFalse(Config().eventlog)

    def test_platform_defaults(self):
        if os.name == "nt":
            self.assertTrue(any(p.lower().endswith("system32") for p in config.DEFAULT_INCLUDE))
            self.assertIn("programdata", config.DEFAULT_DATABASE.lower())
        else:
            self.assertIn("/etc", config.DEFAULT_INCLUDE)
            self.assertTrue(config.DEFAULT_DATABASE.startswith("/var/lib/"))

    def test_example_config_parses(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        cfg = load_config(os.path.join(here, "examples", "driftguard.conf"))
        self.assertIn("/etc", cfg.include)
        self.assertTrue(set(cfg.ignore_fields) <= set(ALL_FIELDS))


if __name__ == "__main__":
    unittest.main()
