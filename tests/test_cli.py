import contextlib
import io
import tempfile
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

    def test_every_command_has_a_handler(self):
        for cmd in cli.COMMANDS:
            with self.subTest(cmd=cmd):
                self.assertIsNot(cli.HANDLERS[cmd], cli._not_ready)

    def test_diff_without_runs_explains_what_is_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _, err = run("--cache", tmp, "diff", "1", "2")
        self.assertEqual(rc, 2)
        self.assertIn("dclwatch check", err)

    def test_malay_messages(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _, err = run("--cache", tmp, "--lang", "ms", "diff", "1", "2")
        self.assertEqual(rc, 2)
        self.assertIn("Tidak dapat membanding", err)

    def test_bad_run_number(self):
        rc, _, err = run("crawl", "--run", "0")
        self.assertEqual(rc, cli.EXIT_INPUT)

    def test_version(self):
        rc, out, _ = run("--version")
        self.assertEqual(rc, 0)
        self.assertIn("dclwatch", out)


if __name__ == "__main__":
    unittest.main()
