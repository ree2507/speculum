from speculum.scan import scan_content


def test_entropy_detects_mixed_token():
    content = 'const key = "A1b2C3d4E5f6G7h8I9j0K1l2";\n'
    findings = scan_content(content, "app.js", entropy=True)
    assert any(
        item.type == "entropy" and item.name == "high_entropy" for item in findings
    )


def test_entropy_skips_plain_words_and_data_uri():
    content = (
        'const word = "aaaaaaaaaaaaaaaaaaaaaaaa";\n'
        'const data = "data:AAAAAAAAAAAAAAAAAAAAAAAA";\n'
    )
    assert scan_content(content, "app.js", entropy=True) == []
