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


def test_discovery_skips_non_javascript_inline():
    html = """
    <script type="application/ld+json">{"@context": "https://schema.org"}</script>
    <script type="application/json">{"url": "https://example.com/data"}</script>
    <script type="application/ld+json" src="/data.json"></script>
    <script>const API = "/api/v1/ping";</script>
    """
    discovery = parse_page(html, "https://example.com/page")

    assert discovery.scripts == []
    assert [label for label, _ in discovery.inline] == [
        "https://example.com/page#inline-1"
    ]
    assert "/api/v1/ping" in discovery.inline[0][1]


def test_discovery_accepts_javascript_types():
    html = """
    <script type="module">const a = "/a";</script>
    <script type="text/javascript">const b = "/b";</script>
    <script type="application/javascript; charset=utf-8">const c = "/c";</script>
    """
    discovery = parse_page(html, "https://example.com/page")
    assert len(discovery.inline) == 3
