"""Structural leak scanner shared by the runtime guard and the tests.

Looks for shapes that must never survive a redacted run: ARNs, 12-digit account
IDs (bare, glued to text, or dashed), absolute paths, UUIDs and any role name
from the alias map. Decodes UTF-8 BOM and UTF-16 before scanning, and fails
closed on undecodable input.
"""

from __future__ import annotations

import re

_PATTERNS = {
    "arn": re.compile(r"arn:aws[\w-]*:"),
    # 123456789012 and 1234-5678-9012. A digit run glued into a long hex token is
    # treated as a digest by _matches, not as an account id.
    "account_id": re.compile(r"(?<!\d)\d{12}(?!\d)|\d{4}-\d{4}-\d{4}"),
    # C:\Users, C:\\Users, C:/Users and a bare \\Users share.
    "windows_path": re.compile(r"[A-Za-z]:[\\/]|\\\\Users"),
    "home_path": re.compile(r"/home/|/Users/"),
    "uuid": re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                       r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
}

# Structural kinds a redacted artefact must never contain.
STRUCTURAL = ("arn", "account_id", "windows_path", "home_path", "uuid")

_HEX_TOKEN = re.compile(r"[0-9a-fA-F]{32,}")


def decode(data: bytes) -> str:
    """Decode bytes the way a reader might. Fails closed on anything odd."""
    if b"\x00" in data[:4096] and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise ValueError("binary or UTF-16 without BOM")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    return data.decode("utf-8")


def _matches(kind: str, pattern, text: str) -> bool:
    """True when a real match exists. A digit run inside a digest is not an id."""
    for m in pattern.finditer(text):
        if kind != "account_id":
            return True
        start, end = m.span()
        while start > 0 and text[start - 1].isalnum():
            start -= 1
        while end < len(text) and text[end].isalnum():
            end += 1
        if _HEX_TOKEN.fullmatch(text[start:end]):
            continue
        return True
    return False


def scan_text(text: str, names=(), kinds=STRUCTURAL) -> list:
    """Return the kinds that matched. Never returns the matched string."""
    hits = []
    for kind in kinds:
        pattern = _PATTERNS.get(kind)
        if pattern is not None and _matches(kind, pattern, text):
            hits.append(kind)
    name_list = [str(n) for n in (names or ()) if n]
    if name_list:
        pat = re.compile(r"(?<![A-Za-z0-9_-])(?:"
                         + "|".join(re.escape(n) for n in sorted(set(name_list),
                                                                 key=len, reverse=True))
                         + r")(?![A-Za-z0-9_-])")
        if pat.search(text):
            hits.append("role_name")
    return sorted(set(hits))
