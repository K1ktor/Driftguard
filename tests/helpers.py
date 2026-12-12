import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from driftguard.cli import main


def run(*argv):
    """Run the CLI in-process; return (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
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
        return os.path.join(self.root, rel)

    def write(self, rel, text):
        with open(self.p(rel), "w") as fh:
            fh.write(text)
