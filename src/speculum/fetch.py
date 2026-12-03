# SPDX-License-Identifier: GPL-3.0-or-later
import httpx

from . import __version__
from .discover import SpeculumError


def parse_cookie(raw: str) -> dict[str, str]:
    cookies = {}
    for part in raw.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name.strip():
            cookies[name.strip()] = value.strip()
    return cookies


def build_client(
    headers: dict[str, str], cookie: str | None, timeout: float
) -> httpx.Client:
    request_headers = {"User-Agent": f"speculum/{__version__}"}
    request_headers.update(headers)
    return httpx.Client(
        headers=request_headers,
        cookies=parse_cookie(cookie) if cookie else None,
        timeout=timeout,
        follow_redirects=True,
    )


def fetch_text(client: httpx.Client, url: str) -> tuple[str, str]:
    try:
        response = client.get(url)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise SpeculumError(f"failed to fetch {url}: {exc}") from exc
    return response.text, response.headers.get("content-type", "")
