import json
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from speculum.cli import main


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def test_cli_file_json(tmp_path, capsys):
    path = tmp_path / "app.js"
    path.write_text('const key = "AIza' + "A" * 35 + '";\nfetch("/api/v1/users");\n')

    assert main([str(path), "--json"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["target"] == str(path)
    assert any(item["name"] == "google_api" for item in payload["findings"])
    assert any(item["type"] == "endpoint" for item in payload["findings"])


def test_cli_all_shows_low(tmp_path, capsys):
    path = tmp_path / "app.js"
    path.write_text('const id = "123e4567-e89b-12d3-a456-426614174000";\n')

    assert main([str(path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []

    assert main([str(path), "--all", "--json"]) == 0
    assert any(
        item["name"] == "heroku_api_key"
        for item in json.loads(capsys.readouterr().out)["findings"]
    )


def test_cli_missing_path(capsys):
    assert main(["/does/not/exist"]) == 1
    assert "no such file" in capsys.readouterr().err


def test_cli_endpoint_filter(tmp_path, capsys):
    path = tmp_path / "app.js"
    path.write_text('fetch("/api/v1/users");\nfetch("/health");\n')

    assert main([str(path), "--filter", "^/api/", "--json"]) == 0

    payload = json.loads(capsys.readouterr().out)
    endpoints = [
        item["value"] for item in payload["findings"] if item["type"] == "endpoint"
    ]
    assert endpoints == ["/api/v1/users"]


def test_cli_url_page(tmp_path, capsys):
    (tmp_path / "index.html").write_text(
        '<script src="/app.js"></script>\n'
        '<script>const ping = "/api/v1/ping";</script>\n'
        '<script src="https://cdn.other.com/lib.js"></script>\n'
    )
    (tmp_path / "app.js").write_text('const key = "sk_live_' + "b" * 24 + '";\n')

    handler = partial(QuietHandler, directory=str(tmp_path))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/index.html"
        assert main([url, "--json"]) == 0
    finally:
        server.shutdown()
        server.server_close()

    payload = json.loads(capsys.readouterr().out)
    assert payload["skipped"] == ["https://cdn.other.com/lib.js"]
    assert any(item["name"] == "stripe_standard_api" for item in payload["findings"])
    assert any(item["value"] == "/api/v1/ping" for item in payload["findings"])
    assert any(item["source"].endswith("#inline-1") for item in payload["findings"])
