"""whodid - which AWS changes can be traced to a named AI agent.

Local only: no network, no credentials, no live AWS calls.
"""

import hashlib
from pathlib import Path

__version__ = "0.1.4"
SCHEMA = "whodid/0.1"


def _build_id() -> str:
    """Version plus a short hash of every source file in this package.

    The hash covers the relative path and line-ending-normalised bytes, so it
    does not change with checkout location or CRLF drift, and a missing file is
    an error rather than a silently different id.
    """
    h = hashlib.sha256()
    here = Path(__file__).resolve().parent
    files = sorted(here.glob("*.py"))
    if not files:
        raise RuntimeError("build_id: no source files found next to __init__.py")
    for p in files:
        rel = p.relative_to(here).as_posix().encode("utf-8")
        data = p.read_bytes().replace(b"\r\n", b"\n")
        h.update(rel)
        h.update(b"\x00")
        h.update(data)
        h.update(b"\x00")
    return f"{__version__}+{h.hexdigest()[:12]}"


BUILD_ID = _build_id()
