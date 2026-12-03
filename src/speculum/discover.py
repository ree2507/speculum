# SPDX-License-Identifier: GPL-3.0-or-later
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit


class SpeculumError(Exception):
    pass


# JSON-LD and other data blocks are not JavaScript.
_JS_TYPES = {"text/javascript", "application/javascript", "module"}


@dataclass(slots=True)
class Discovery:
    inline: list[tuple[str, str]]
    scripts: list[str]
    skipped: list[str]


class _ScriptParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.inline: list[tuple[str, str]] = []
        self.scripts: list[str] = []
        self.skipped: list[str] = []
        self._in_script = False
        self._src: str | None = None
        self._type: str | None = None
        self._skip = False
        self._data: list[str] = []
        self._seen: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        self._in_script = True
        self._src = None
        self._type = None
        self._data = []
        for name, value in attrs:
            if name.lower() == "src" and value:
                self._src = value
            elif name.lower() == "type" and value:
                self._type = value
        script_type = (self._type or "").split(";")[0].strip().lower()
        self._skip = bool(script_type) and script_type not in _JS_TYPES

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() != "script" or not self._in_script:
            return
        self._in_script = False
        if not self._skip:
            if self._src:
                url = urljoin(self.base_url, self._src)
                self._add_script(url)
            else:
                text = "".join(self._data).strip()
                if text:
                    label = f"{self.base_url}#inline-{len(self.inline) + 1}"
                    self.inline.append((label, text))
        self._src = None
        self._type = None
        self._skip = False
        self._data = []

    def handle_data(self, data: str) -> None:
        if self._in_script and not self._src and not self._skip:
            self._data.append(data)

    def _add_script(self, url: str) -> None:
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            self.skipped.append(url)
            return
        if url in self._seen:
            return
        self._seen.add(url)
        base_host = urlsplit(self.base_url).hostname or ""
        host = parsed.hostname
        if host != base_host and not host.endswith("." + base_host):
            self.skipped.append(url)
            return
        self.scripts.append(url)


def parse_page(html: str, base_url: str) -> Discovery:
    parser = _ScriptParser(base_url)
    parser.feed(html)
    parser.close()
    return Discovery(parser.inline, parser.scripts, parser.skipped)
