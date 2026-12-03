import re

from speculum.scan import scan_content


def endpoints(content: str, **kwargs):
    return [
        item
        for item in scan_content(content, "app.js", **kwargs)
        if item.type == "endpoint"
    ]


def test_endpoint_filters_assets_and_mime():
    content = (
        'fetch("/api/v1/users");\n'
        'const image = "/static/logo.png";\n'
        'const mime = "application/json";\n'
        'const ns = "http://www.w3.org/2000/svg";\n'
        'const remote = "https://api.example.com/v2/items?limit=10";\n'
    )
    values = {item.value for item in endpoints(content)}
    assert "/api/v1/users" in values
    assert "https://api.example.com/v2/items?limit=10" in values
    assert "/static/logo.png" not in values
    assert "application/json" not in values
    assert not any("w3.org" in value for value in values)


def test_cross_host_endpoint_keeps_host():
    content = 'const url = "https://api.example.com/v2/items";\n'
    finding = endpoints(content)[0]
    assert finding.host == "api.example.com"


def test_endpoint_filter_allowlist():
    content = 'fetch("/api/v1/users");\nfetch("/health");\n'
    values = {
        item.value for item in endpoints(content, endpoint_filter=re.compile("^/api/"))
    }
    assert values == {"/api/v1/users"}
