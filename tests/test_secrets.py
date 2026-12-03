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


def test_jwt_ignores_js_identifiers():
    content = (
        "this._cleanupKeydown=this._renderer.listen;\n"
        "this._keyManager.tabOut.subscribe(() => {});\n"
    )
    assert not any(
        item.name == "json_web_token" for item in scan_content(content, "app.js")
    )


def test_jwt_detection():
    tokens = [
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0In0.",
    ]
    for token in tokens:
        findings = [
            item
            for item in scan_content(f'const token = "{token}";\n', "app.js")
            if item.name == "json_web_token"
        ]
        assert [item.value for item in findings] == [token]


def test_authorization_api_requires_assignment():
    content = '"assets/ApiKeys-DDaUIDNx.js",'
    assert not any(
        item.name == "authorization_api" for item in scan_content(content, "app.js")
    )


def test_authorization_api_variants():
    content = (
        'api_key: "abc12345"\n'
        'apiKey = "def67890"\n'
        "api key: ghi09876\n"
    )
    values = [
        item.value
        for item in scan_content(content, "app.js")
        if item.name == "authorization_api"
    ]
    assert len(values) == 3
