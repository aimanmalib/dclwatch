import contextlib
import io
import unittest

from dclwatch import cli


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(argv))
        except SystemExit as exc:  # argparse --help / errors
            rc = exc.code
    return rc, out.getvalue(), err.getvalue()


class Cli(unittest.TestCase):
    def test_all_subcommands_registered(self):
        for cmd in cli.COMMANDS:
            with self.subTest(cmd=cmd):
                rc, out, _ = run(cmd, "--help")
                self.assertEqual(rc, 0)
                self.assertIn(cmd, out)

    def test_unimplemented_command_reports_not_ready(self):
        rc, _, err = run("check", "--run", "1")
        self.assertEqual(rc, cli.EXIT_NOT_READY)
        self.assertIn("check", err)

    def test_malay_messages(self):
        rc, _, err = run("--lang", "ms", "check", "--run", "1")
        self.assertEqual(rc, cli.EXIT_NOT_READY)
        self.assertIn("belum tersedia", err)

    def test_bad_run_number(self):
        rc, _, err = run("crawl", "--run", "0")
        self.assertEqual(rc, cli.EXIT_INPUT)

    def test_version(self):
        rc, out, _ = run("--version")
        self.assertEqual(rc, 0)
        self.assertIn("dclwatch", out)


if __name__ == "__main__":
    unittest.main()
