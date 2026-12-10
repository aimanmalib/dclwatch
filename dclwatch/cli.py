"""Command-line entry point: ``dclwatch crawl|fetch|check|report|diff``."""

from __future__ import annotations

import argparse
import signal
import sys
from typing import Callable, Sequence

from dclwatch import __version__, commands
from dclwatch.i18n import DEFAULT_LANG, Messages, available

EXIT_OK = 0
EXIT_INPUT = 2  # bad arguments (argparse uses 2 as well)
EXIT_NOT_READY = 3  # sub-command registered but not implemented in this build

COMMANDS = ("crawl", "fetch", "summary", "check", "report", "diff")
REPORT_FORMATS = ("json", "md")


def _pre_parse_lang(argv: Sequence[str]) -> str:
    """Read --lang before building the real parser so that help text is localised."""
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--lang", default=DEFAULT_LANG, choices=available())
    known, _ = pre.parse_known_args(argv)
    return known.lang


def build_parser(msg: Messages) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dclwatch", description=msg("cli.description"))
    parser.add_argument("--lang", default=DEFAULT_LANG, choices=available(), help=msg("cli.lang_help"))
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}", help=msg("cli.version_help"))
    parser.add_argument("--cache", help=msg("cli.cache_help"))
    sub = parser.add_subparsers(dest="command", required=True, metavar="{" + ",".join(COMMANDS) + "}")

    crawl = sub.add_parser("crawl", help=msg("cli.crawl_help"), description=msg("cli.crawl_help"))
    crawl.add_argument("--run", type=int, required=True, help=msg("cli.run_help"))
    crawl.add_argument("--limit", type=int, help=msg("cli.limit_help"))
    crawl.add_argument("--kering", "--dry-run", dest="dry_run", action="store_true", help=msg("cli.dry_run_help"))

    fetch = sub.add_parser("fetch", help=msg("cli.fetch_help"), description=msg("cli.fetch_help"))
    fetch.add_argument("--run", type=int, required=True, help=msg("cli.run_help"))
    fetch.add_argument("--limit", type=int, help=msg("cli.limit_help"))

    summary = sub.add_parser("summary", help=msg("cli.summary_help"), description=msg("cli.summary_help"))
    summary.add_argument("--run", type=int, required=True, help=msg("cli.run_help"))
    summary.add_argument("-o", "--output", default="results", help=msg("cli.summary_output_help"))

    check = sub.add_parser("check", help=msg("cli.check_help"), description=msg("cli.check_help"))
    check.add_argument("--run", type=int, required=True, help=msg("cli.run_help"))
    check.add_argument("-o", "--output", help=msg("cli.output_help"))
    check.add_argument("--payload-output", help=msg("cli.payload_output_help"))

    report = sub.add_parser("report", help=msg("cli.report_help"), description=msg("cli.report_help"))
    report.add_argument("input", help=msg("cli.report_input_help"))
    report.add_argument("--format", choices=REPORT_FORMATS, default="md", help=msg("cli.report_format_help"))
    report.add_argument("-o", "--output", help=msg("cli.output_help"))

    diff = sub.add_parser("diff", help=msg("cli.diff_help"), description=msg("cli.diff_help"))
    diff.add_argument("old", type=int, help=msg("cli.diff_old_help"))
    diff.add_argument("new", type=int, help=msg("cli.diff_new_help"))
    diff.add_argument("-o", "--output", help=msg("cli.output_help"))
    return parser


def _not_ready(args: argparse.Namespace, msg: Messages) -> int:
    print(msg("cli.not_ready", command=args.command), file=sys.stderr)
    return EXIT_NOT_READY


# Sub-commands are wired here as their modules land; until then they report "not ready".
HANDLERS: dict[str, Callable[[argparse.Namespace, Messages], int]] = {name: _not_ready for name in COMMANDS}
HANDLERS.update(crawl=commands.crawl, fetch=commands.fetch, summary=commands.summary, check=commands.check,
                report=commands.report, diff=commands.diff)


def _stop(signum: int, frame: object) -> None:
    """``timeout`` sends SIGTERM; turn it into KeyboardInterrupt so partial counters are still recorded."""
    raise KeyboardInterrupt


def main(argv: Sequence[str] | None = None) -> int:
    if signal.getsignal(signal.SIGTERM) is signal.SIG_DFL:
        signal.signal(signal.SIGTERM, _stop)
    argv = list(sys.argv[1:] if argv is None else argv)
    msg = Messages(_pre_parse_lang(argv))
    args = build_parser(msg).parse_args(argv)
    if getattr(args, "run", 1) < 1:
        print(msg("cli.bad_run", run=args.run), file=sys.stderr)
        return EXIT_INPUT
    return HANDLERS[args.command](args, msg)


if __name__ == "__main__":
    raise SystemExit(main())
