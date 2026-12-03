# SPDX-License-Identifier: GPL-3.0-or-later
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Pattern

import jsbeautifier

from .patterns import ENDPOINT_PATTERN, SECRET_PATTERNS, endpoint_host, is_asset

TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
_SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


@dataclass(slots=True)
class Finding:
    type: str
    name: str
    severity: str
    value: str
    source: str
    line: int
    context: str
    host: str = ""


@dataclass(slots=True)
class ScanResult:
    target: str
    files: list[str]
    skipped: list[str]
    findings: list[Finding]
    errors: list[str]


def _line_number(content: str, start: int) -> int:
    return content.count("\n", 0, start) + 1


def _line_bounds(content: str, start: int, end: int) -> tuple[int, int]:
    line_start = content.rfind("\n", 0, start) + 1
    line_end = content.find("\n", end)
    return line_start, len(content) if line_end == -1 else line_end


def _context(content: str, start: int, end: int, value: str) -> str:
    line_start, line_end = _line_bounds(content, start, end)
    line = content[line_start:line_end].strip()
    if len(line) <= 180:
        return line
    original = line
    pretty = jsbeautifier.beautify(line)
    index = pretty.find(value)
    if index != -1:
        p_start = pretty.rfind("\n", 0, index) + 1
        p_end = pretty.find("\n", index)
        line = pretty[p_start : len(pretty) if p_end == -1 else p_end].strip()
    if len(line) <= 180:
        return line
    line = original
    local = start - line_start
    left = max(0, local - 70)
    right = min(len(line), local + len(value) + 70)
    prefix = "..." if left else ""
    suffix = "..." if right < len(line) else ""
    return f"{prefix}{line[left:right].strip()}{suffix}"


def _finding(
    content: str,
    source: str,
    kind: str,
    name: str,
    severity: str,
    value: str,
    start: int,
    end: int,
    host: str = "",
) -> Finding:
    return Finding(
        type=kind,
        name=name,
        severity=severity,
        value=value,
        source=source,
        line=_line_number(content, start),
        context=_context(content, start, end, value),
        host=host,
    )


def _entropy(value: str) -> float:
    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def _in_data_uri(content: str, start: int) -> bool:
    return content[max(0, start - 5) : start].lower().endswith("data:")


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str, str]] = set()
    result = []
    for item in findings:
        key = (item.type, item.name, item.value, item.host)
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result


def scan_content(
    content: str,
    source: str,
    *,
    show_all: bool = False,
    entropy: bool = False,
    entropy_threshold: float = 3.5,
    endpoint_filter: Pattern[str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    secret_values: set[str] = set()

    for name, pattern, severity in SECRET_PATTERNS:
        if severity == "LOW" and not show_all:
            continue
        for match in pattern.finditer(content):
            value = (
                match.group(1) if match.groups() and match.group(1) else match.group(0)
            )
            if not value:
                continue
            secret_values.add(value)
            findings.append(
                _finding(
                    content,
                    source,
                    "secret",
                    name,
                    severity,
                    value,
                    match.start(),
                    match.end(),
                )
            )

    for match in ENDPOINT_PATTERN.finditer(content):
        value = match.group(1)
        if not value or is_asset(value):
            continue
        if endpoint_filter and not endpoint_filter.search(value):
            continue
        findings.append(
            _finding(
                content,
                source,
                "endpoint",
                "endpoint",
                "LOW",
                value,
                match.start(1),
                match.end(1),
                endpoint_host(value),
            )
        )

    if entropy:
        for match in TOKEN_RE.finditer(content):
            value = match.group(0)
            if (
                value in secret_values
                or value.isalpha()
                or _in_data_uri(content, match.start())
            ):
                continue
            if _entropy(value) < entropy_threshold:
                continue
            findings.append(
                _finding(
                    content,
                    source,
                    "entropy",
                    "high_entropy",
                    "MEDIUM",
                    value,
                    match.start(),
                    match.end(),
                )
            )

    return _dedupe(findings)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda item: (
            item.source,
            item.line,
            _SEVERITY_ORDER[item.severity],
            item.name,
        ),
    )
