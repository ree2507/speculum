from speculum.fetch import build_client, parse_cookie


def test_parse_cookie():
    assert parse_cookie("session=abc; theme=dark") == {
        "session": "abc",
        "theme": "dark",
    }
    assert parse_cookie("broken") == {}


def test_client_headers_and_user_agent():
    client = build_client({"X-Test": "1"}, "session=abc", 5)
    try:
        assert client.headers["X-Test"] == "1"
        assert client.cookies["session"] == "abc"
        assert client.headers["User-Agent"].startswith("speculum/")
    finally:
        client.close()
