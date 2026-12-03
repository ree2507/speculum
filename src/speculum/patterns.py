# SPDX-License-Identifier: GPL-3.0-or-later
# Secret patterns adapted from SecretFinder (GPL-3.0):
# https://github.com/m4ll0k/SecretFinder
# Endpoint regex adapted from LinkFinder (MIT):
# https://github.com/GerbenJavado/LinkFinder

import re
from pathlib import Path
from urllib.parse import urlsplit

# (name, regex, severity). LOW secret patterns are hidden unless --all is passed.
_SECRETS = [
    ("google_api", r"AIza[0-9A-Za-z_-]{35}", "HIGH"),
    ("firebase", r"AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}", "HIGH"),
    ("google_captcha", r"6L[0-9A-Za-z_-]{38}|^6[0-9a-zA-Z_-]{39}$", "LOW"),
    ("google_oauth", r"ya29\.[0-9A-Za-z_-]+", "HIGH"),
    ("amazon_aws_access_key_id", r"A[SK]IA[0-9A-Z]{16}", "HIGH"),
    (
        "amazon_mws_auth_token",
        r"amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        "HIGH",
    ),
    (
        "amazon_aws_url",
        r"s3\.amazonaws\.com/?|[a-zA-Z0-9_-]*\.s3\.amazonaws\.com",
        "LOW",
    ),
    (
        "amazon_aws_url2",
        r"([a-zA-Z0-9-._]+\.s3\.amazonaws\.com|s3://[a-zA-Z0-9-._]+|"
        r"s3-[a-zA-Z0-9-._/]+|s3\.amazonaws\.com/[a-zA-Z0-9-._]+|"
        r"s3\.console\.aws\.amazon\.com/s3/buckets/[a-zA-Z0-9-._]+)",
        "LOW",
    ),
    ("facebook_access_token", r"EAACEdEose0cBA[0-9A-Za-z]+", "HIGH"),
    ("authorization_basic", r"basic [a-zA-Z0-9=:_+/-]{5,100}", "HIGH"),
    ("authorization_bearer", r"bearer [a-zA-Z0-9_\-.:=+/]{5,100}", "HIGH"),
    ("authorization_api", r"api[key|_key|\s+]+[=:]\s*[\"']?[a-zA-Z0-9_-]{5,100}", "MEDIUM"),
    ("mailgun_api_key", r"key-[0-9a-zA-Z]{32}", "HIGH"),
    ("twilio_api_key", r"SK[0-9a-fA-F]{32}", "HIGH"),
    ("twilio_account_sid", r"AC[a-zA-Z0-9_-]{32}", "LOW"),
    ("twilio_app_sid", r"AP[a-zA-Z0-9_-]{32}", "LOW"),
    (
        "paypal_braintree_access_token",
        r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}",
        "HIGH",
    ),
    (
        "square_oauth_secret",
        r"sq0csp-[ 0-9A-Za-z_-]{43}|sq0[a-z]{3}-[0-9A-Za-z_-]{22,43}",
        "HIGH",
    ),
    ("square_access_token", r"sqOatp-[0-9A-Za-z_-]{22}|EAAA[a-zA-Z0-9]{60}", "HIGH"),
    ("stripe_standard_api", r"sk_live_[0-9a-zA-Z]{24}", "HIGH"),
    ("stripe_restricted_api", r"rk_live_[0-9a-zA-Z]{24}", "HIGH"),
    ("github_access_token", r"[a-zA-Z0-9_-]*:[a-zA-Z0-9_-]+@github\.com", "MEDIUM"),
    ("rsa_private_key", r"-----BEGIN RSA PRIVATE KEY-----", "HIGH"),
    ("ssh_dsa_private_key", r"-----BEGIN DSA PRIVATE KEY-----", "HIGH"),
    ("ssh_ec_private_key", r"-----BEGIN EC PRIVATE KEY-----", "HIGH"),
    ("pgp_private_block", r"-----BEGIN PGP PRIVATE KEY BLOCK-----", "HIGH"),
    # Stricter than SecretFinder: its ey... pattern matches JS identifiers like _keydownEvents.next.
    (
        "json_web_token",
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*",
        "MEDIUM",
    ),
    ("slack_token", r'"api_token":"(xox[a-zA-Z]-[a-zA-Z0-9-]+)"', "HIGH"),
    (
        "ssh_private_key",
        r"[-]+BEGIN [^\s]+ PRIVATE KEY[-]+[\s]*[^-]*[-]+END [^\s]+ PRIVATE KEY[-]+",
        "HIGH",
    ),
    (
        "heroku_api_key",
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        "LOW",
    ),
    (
        "possible_creds",
        r'(?i)(password\s*[`=:"]+\s*[^\s]+|password is\s*[`=:"]*\s*[^\s]+|'
        r'pwd\s*[`=:"]*\s*[^\s]+|passwd\s*[`=:"]+\s*[^\s]+)',
        "LOW",
    ),
]

SECRET_PATTERNS = [
    (name, re.compile(regex, re.IGNORECASE), severity)
    for name, regex, severity in _SECRETS
]

# LinkFinder's endpoint regex, used with re.VERBOSE. Group 1 is the endpoint.
ENDPOINT_REGEX = r"""
  (?:["'])                               # Start delimiter
  (
    ((?:[a-zA-Z]{1,10}://|//)            # Absolute URL or protocol-relative
    [^"'/]{1,}\.                         # Domain
    [a-zA-Z]{2,}[^"']{0,})               # TLD and path

    |
    ((?:/|\.\./|\./)                     # Path starting with /, ../, ./
    [^"'><,;| *()(%$^/\\\[\]]            # First character
    [^"'><,;|()]{1,})                    # Rest of path

    |
    ([a-zA-Z0-9_\-/]{1,}/                # Relative path with /
    [a-zA-Z0-9_\-/.]{1,}                 # Resource name
    \.(?:[a-zA-Z]{1,4}|action)           # Extension or action
    (?:[\?|#][^"|']{0,}|))               # Query or fragment

    |
    ([a-zA-Z0-9_\-/]{1,}/                # REST path without extension
    [a-zA-Z0-9_\-/]{3,}                  # Three or more characters
    (?:[\?|#][^"|']{0,}|))               # Query or fragment

    |
    ([a-zA-Z0-9_\-]{1,}                  # Filename
    \.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)
    (?:[\?|#][^"|']{0,}|))               # Query or fragment
  )
  (?:["'])                               # End delimiter
"""
ENDPOINT_PATTERN = re.compile(ENDPOINT_REGEX, re.VERBOSE)

_ASSET_EXTENSIONS = {
    ".avif",
    ".bmp",
    ".br",
    ".css",
    ".eot",
    ".gif",
    ".gz",
    ".ico",
    ".jpeg",
    ".jpg",
    ".js",
    ".map",
    ".mp4",
    ".otf",
    ".pdf",
    ".png",
    ".svg",
    ".tif",
    ".tiff",
    ".ttf",
    ".webm",
    ".webp",
    ".woff",
    ".woff2",
    ".zip",
}
_MIME_TYPES = {
    "application/json",
    "application/javascript",
    "application/octet-stream",
    "application/x-www-form-urlencoded",
    "application/xml",
    "image/gif",
    "image/jpeg",
    "image/png",
    "image/svg+xml",
    "multipart/form-data",
    "text/css",
    "text/html",
    "text/javascript",
    "text/plain",
    "text/xml",
}
_NAMESPACES = ("w3.org", "schemas.xmlsoap.org", "purl.org", "ns.adobe.com")


def endpoint_host(value: str) -> str:
    if value.startswith("//"):
        value = "https:" + value
    return urlsplit(value).netloc


def is_asset(value: str) -> bool:
    low = value.lower()
    if low.startswith(("data:", "blob:", "javascript:", "mailto:", "tel:", "#")):
        return True
    if low.split(";")[0] in _MIME_TYPES:
        return True
    if any(name in low for name in _NAMESPACES):
        return True
    path = urlsplit(value).path if "//" in value else value.split("?")[0].split("#")[0]
    return Path(path).suffix.lower() in _ASSET_EXTENSIONS
