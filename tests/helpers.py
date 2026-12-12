import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from driftguard.cli import main

NO_SYSTEM_CONFIG = "/nonexistent/driftguard-test.conf"


def run(*argv):
    """Run the CLI in-process; return (exit code, stdout, stderr).

    The system config (/etc/driftguard/driftguard.conf) is hidden so tests
    never pick up the settings of the machine they run on.
    """
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err), \
            mock.patch("driftguard.config.DEFAULT_CONFIG_PATH", NO_SYSTEM_CONFIG), \
            mock.patch("driftguard.cli.DEFAULT_CONFIG_PATH", NO_SYSTEM_CONFIG):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class TempTree(unittest.TestCase):
    """A temporary directory with a small tree of files to monitor."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name
        self.root = os.path.join(self.tmp, "watched")
        os.makedirs(os.path.join(self.root, "sub"))
        self.write("a.conf", "alpha\n")
        self.write("sub/b.bin", "beta\n")

    def tearDown(self):
        self._tmp.cleanup()

    def p(self, rel):
        return os.path.join(self.root, *rel.split("/"))

    def write(self, rel, text):
        # newline="" so Windows does not turn "\n" into "\r\n" (keeps sizes/hashes equal)
        with open(self.p(rel), "w", newline="") as fh:
            fh.write(text)
