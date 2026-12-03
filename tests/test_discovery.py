from speculum.discover import parse_page


def test_discovery_inline_same_host_and_third_party():
    html = """
    <script src="/app.js"></script>
    <script>const API = "/api/v1/ping";</script>
    <script src="https://cdn.other.com/lib.js"></script>
    <script src="https://sub.example.com/extra.js"></script>
    """
    discovery = parse_page(html, "https://example.com/page")

    assert discovery.scripts == [
        "https://example.com/app.js",
        "https://sub.example.com/extra.js",
    ]
    assert discovery.skipped == ["https://cdn.other.com/lib.js"]
    assert len(discovery.inline) == 1
    label, content = discovery.inline[0]
    assert label == "https://example.com/page#inline-1"
    assert "/api/v1/ping" in content
