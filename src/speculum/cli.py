# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import re
import sys
from pathlib import Path
from typing import Pattern
from urllib.parse import urlsplit

from . import __version__
from .discover import SpeculumError, parse_page
from .fetch import build_client, fetch_text
from .report import render_json, render_terminal
from .scan import ScanResult, _dedupe, scan_content


def _headers(values: list[str], parser: argparse.ArgumentParser) -> dict[str, str]:
    headers = {}
    for raw in values:
        name, sep, value = raw.partition(":")
        if not sep or not name.strip():
            parser.error(f"invalid header {raw!r}, expected NAME:VALUE")
        headers[name.strip()] = value.strip()
    return headers


def _endpoint_filter(
    value: str | None, parser: argparse.ArgumentParser
) -> Pattern[str] | None:
    if not value:
        return None
    try:
        return re.compile(value)
    except re.error as exc:
        parser.error(f"invalid --filter regex: {exc}")


def _is_javascript(url: str, content_type: str) -> bool:
    return (
        urlsplit(url).path.lower().endswith(".js")
        or "javascript" in content_type.lower()
    )


def scan_path(
    target: str,
    *,
    show_all: bool,
    entropy: bool,
    threshold: float,
    endpoint_filter: Pattern[str] | None,
) -> ScanResult:
    path = Path(target)
    if not path.exists():
        raise SpeculumError(f"no such file or directory: {target}")
    if path.is_dir():
        files = sorted(path.rglob("*.js"))
    else:
        files = [path]

    findings = []
    for file in files:
        try:
            content = file.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise SpeculumError(f"failed to read {file}: {exc}") from exc
        findings.extend(
            scan_content(
                content,
                str(file),
                show_all=show_all,
                entropy=entropy,
                entropy_threshold=threshold,
                endpoint_filter=endpoint_filter,
            )
        )

    return ScanResult(
        target=target,
        files=[str(file) for file in files],
        skipped=[],
        findings=_dedupe(findings),
        errors=[],
    )


def scan_url(
    target: str,
    *,
    headers: dict[str, str],
    cookie: str | None,
    timeout: float,
    show_all: bool,
    entropy: bool,
    threshold: float,
    endpoint_filter: Pattern[str] | None,
) -> ScanResult:
    files: list[str] = []
    skipped: list[str] = []
    errors: list[str] = []
    findings = []

    with build_client(headers, cookie, timeout) as client:
        page, content_type = fetch_text(client, target)
        if _is_javascript(target, content_type):
            files.append(target)
            findings.extend(
                scan_content(
                    page,
                    target,
                    show_all=show_all,
                    entropy=entropy,
                    entropy_threshold=threshold,
                    endpoint_filter=endpoint_filter,
                )
            )
        else:
            discovery = parse_page(page, target)
            skipped = discovery.skipped
            for label, inline in discovery.inline:
                files.append(label)
                findings.extend(
                    scan_content(
                        inline,
                        label,
                        show_all=show_all,
                        entropy=entropy,
                        entropy_threshold=threshold,
                        endpoint_filter=endpoint_filter,
                    )
                )
            for script in discovery.scripts:
                try:
                    content, _ = fetch_text(client, script)
                except SpeculumError as exc:
                    errors.append(str(exc))
                    continue
                files.append(script)
                findings.extend(
                    scan_content(
                        content,
                        script,
                        show_all=show_all,
                        entropy=entropy,
                        entropy_threshold=threshold,
                        endpoint_filter=endpoint_filter,
                    )
                )

    return ScanResult(
        target=target,
        files=files,
        skipped=skipped,
        findings=_dedupe(findings),
        errors=errors,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="speculum",
        description="Passive scanner for secrets and endpoints in JavaScript.",
    )
    parser.add_argument("target", help="page URL, JavaScript file, or directory")
    parser.add_argument(
        "-H", "--header", action="append", default=[], metavar="NAME:VALUE"
    )
    parser.add_argument(
        "--cookie", help="cookie header, for example 'session=abc; theme=dark'"
    )
    parser.add_argument("-t", "--timeout", type=float, default=10.0, metavar="SECONDS")
    parser.add_argument("--json", action="store_true", help="print JSON to stdout")
    parser.add_argument(
        "--all", action="store_true", help="include LOW secret patterns"
    )
    parser.add_argument(
        "--entropy", action="store_true", help="detect high-entropy tokens"
    )
    parser.add_argument("--entropy-threshold", type=float, default=3.5, metavar="BITS")
    parser.add_argument(
        "--filter", metavar="REGEX", help="only keep endpoints matching REGEX"
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    args = parser.parse_args(argv)

    headers = _headers(args.header, parser)
    endpoint_filter = _endpoint_filter(args.filter, parser)
    common = {
        "show_all": args.all,
        "entropy": args.entropy,
        "threshold": args.entropy_threshold,
        "endpoint_filter": endpoint_filter,
    }

    try:
        if args.target.startswith(("http://", "https://")):
            result = scan_url(
                args.target,
                headers=headers,
                cookie=args.cookie,
                timeout=args.timeout,
                **common,
            )
        else:
            result = scan_path(args.target, **common)
    except SpeculumError as exc:
        print(f"speculum: {exc}", file=sys.stderr)
        return 1

    print(render_json(result) if args.json else render_terminal(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
