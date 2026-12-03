# SPDX-License-Identifier: GPL-3.0-or-later
import json
from collections import Counter
from dataclasses import asdict

from . import __version__
from .scan import Finding, ScanResult, sort_findings

_SEVERITIES = ("HIGH", "MEDIUM", "LOW")


def _counts(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(item.severity for item in findings)
    return {severity: counts.get(severity, 0) for severity in _SEVERITIES}


def _short(value: str, limit: int = 120) -> str:
    value = value.strip()
    return value if len(value) <= limit else value[: limit - 3] + "..."


def render_json(result: ScanResult) -> str:
    payload = asdict(result)
    payload["version"] = __version__
    payload["summary"] = _counts(result.findings)
    return json.dumps(payload, ensure_ascii=False, indent=2)


def render_terminal(result: ScanResult) -> str:
    lines = [
        f"target: {result.target}",
        f"files: {len(result.files)}; third-party scripts skipped: {len(result.skipped)}",
    ]
    if result.errors:
        lines.extend(f"warning: {error}" for error in result.errors)
    if not result.findings:
        lines.append("no findings")
        return "\n".join(lines)

    current = None
    for item in sort_findings(result.findings):
        if item.source != current:
            lines.append("")
            lines.append(item.source)
            current = item.source
        host = f" [{item.host}]" if item.host else ""
        if item.type == "endpoint":
            lines.append(
                f"  {item.severity:<6} {item.name}{host} line {item.line}  {_short(item.value)}"
            )
            continue
        lines.append(f"  {item.severity:<6} {item.name}{host} line {item.line}")
        lines.append(f"         {_short(item.value)}")
        if item.context and item.context != item.value:
            lines.append(f"         {_short(item.context, 160)}")

    counts = _counts(result.findings)
    lines.append("")
    lines.append(
        "summary: "
        + ", ".join(f"{severity} {counts[severity]}" for severity in _SEVERITIES)
    )
    return "\n".join(lines)
