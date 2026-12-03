from speculum.report import render_terminal
from speculum.scan import Finding, ScanResult


def _result(*findings):
    return ScanResult(
        target="app.js",
        files=["app.js"],
        skipped=[],
        findings=list(findings),
        errors=[],
    )


def test_endpoint_printed_on_one_line_without_context():
    endpoint = Finding(
        type="endpoint",
        name="endpoint",
        severity="LOW",
        value="/api/v1/users",
        source="app.js",
        line=7,
        context='fetch("/api/v1/users")',
    )
    output = render_terminal(_result(endpoint))
    assert "  LOW    endpoint line 7  /api/v1/users" in output
    assert 'fetch("/api/v1/users")' not in output


def test_secret_keeps_context():
    secret = Finding(
        type="secret",
        name="google_api",
        severity="HIGH",
        value="AIza" + "A" * 35,
        source="app.js",
        line=2,
        context='const key = "AIza' + "A" * 35 + '";',
    )
    output = render_terminal(_result(secret))
    assert "const key" in output
