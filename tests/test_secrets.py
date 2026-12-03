from speculum.scan import scan_content


def test_high_and_medium_secrets():
    content = (
        'const google = "AIza' + "A" * 35 + '";\n'
        'const stripe = "sk_live_' + "b" * 24 + '";\n'
    )
    names = {item.name for item in scan_content(content, "app.js")}
    assert "google_api" in names
    assert "stripe_standard_api" in names


def test_low_findings_hidden_by_default():
    content = 'const id = "123e4567-e89b-12d3-a456-426614174000";\n'
    assert scan_content(content, "app.js") == []
    names = {item.name for item in scan_content(content, "app.js", show_all=True)}
    assert "heroku_api_key" in names


def test_line_and_context():
    content = 'const first = 1;\nconst key = "AIza' + "A" * 35 + '";\n'
    finding = next(
        item for item in scan_content(content, "app.js") if item.name == "google_api"
    )
    assert finding.line == 2
    assert "AIza" in finding.context


def test_possible_creds_low():
    content = 'const password = "hunter2";\n'
    assert scan_content(content, "app.js") == []
    assert any(
        item.name == "possible_creds"
        for item in scan_content(content, "app.js", show_all=True)
    )
