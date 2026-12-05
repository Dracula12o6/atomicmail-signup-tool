from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse


def normalize_proxy_url(raw: str) -> str:
    value = raw.strip()
    if not value or value.startswith("#"):
        raise ValueError("empty proxy")
    if "://" not in value:
        value = "http://" + value
    parsed = urlparse(value)
    if not parsed.hostname or not parsed.port:
        raise ValueError(f"invalid proxy: {raw!r}")
    return value


def load_proxy_list(path: Path) -> list[str]:
    if not path.is_file():
        return []
    proxies: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            proxies.append(normalize_proxy_url(line))
        except ValueError:
            continue
    # dedupe preserving order
    seen: set[str] = set()
    out: list[str] = []
    for p in proxies:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out
