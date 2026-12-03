# speculum

Passive scanner for secrets and endpoints in JavaScript.

`speculum` fetches a page, finds same-host scripts, and reports secrets and endpoints with source, line, and context. It does not validate findings or contact providers.

## Install

```sh
uv tool install git+https://github.com/ree2507/speculum
```

From a clone:

```sh
uv sync
uv run speculum --help
```

## Usage

```sh
speculum https://example.com
speculum ./dist --json
speculum page.html --all --entropy --filter '^/api/'
```

| Flag | Meaning |
|---|---|
| `-H, --header NAME:VALUE` | Add a request header. Repeatable. |
| `--cookie COOKIE` | Send a cookie header, for example `session=abc; theme=dark`. |
| `-t, --timeout SECONDS` | Request timeout. Default `10`. |
| `--json` | Print JSON instead of text. |
| `--all` | Include LOW secret patterns. |
| `--entropy` | Add high-entropy token detection. |
| `--entropy-threshold BITS` | Entropy threshold. Default `3.5`. |
| `--filter REGEX` | Keep only endpoints matching the regex. |

Input can be a page URL, a JavaScript file, or a directory. A directory is scanned recursively for `.js` files. A page URL is parsed for inline scripts and same-host `src` files. Third-party scripts are skipped and counted.

## Output

```text
target: tests/fixtures/sample.js
files: 1; third-party scripts skipped: 0

tests/fixtures/sample.js
  HIGH   google_api line 2
         AIza...
         google: "AIza...",
  HIGH   stripe_standard_api line 3
         sk_live_...
         stripe: "sk_live_...",
  LOW    endpoint [assets.s3.amazonaws.com] line 4
         https://assets.s3.amazonaws.com/file
  LOW    endpoint line 6
         /api/v1/users

summary: HIGH 2, MEDIUM 0, LOW 2
```

A single finding in the JSON output looks like this:

```json
{
  "type": "secret",
  "name": "google_api",
  "severity": "HIGH",
  "value": "AIza...",
  "source": "tests/fixtures/sample.js",
  "line": 2,
  "context": "google: \"AIza...\",",
  "host": ""
}
```

## Scope

Included in v1:

- Page URLs, JavaScript files, and local directories.
- Inline scripts and same-host `src` scripts.
- Secret patterns from SecretFinder, split into HIGH, MEDIUM, and LOW tiers.
- Endpoint regex from LinkFinder with a default asset and MIME denylist.
- Provenance for every finding: source, line, and context.
- Optional Shannon entropy detection.
- Text and JSON output.

Not included:

- mitmproxy addon.
- Source maps.
- HTML reports.
- Active validation of findings.
- PyPI publishing.

## Ethics

Scan only files, applications, and hosts you own or have permission to test.

## License

GPL-3.0. Secret patterns are adapted from [SecretFinder](https://github.com/m4ll0k/SecretFinder) (GPL-3.0). The endpoint regex is adapted from [LinkFinder](https://github.com/GerbenJavado/LinkFinder) (MIT). See `LICENSE`.

## Development

```sh
uv sync
uv run pytest
```

CI runs the tests on Python 3.12 and 3.14.
