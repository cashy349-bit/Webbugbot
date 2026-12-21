"""Load custom wordlist from file or URL."""
from __future__ import annotations
from pathlib import Path
import httpx

def load(path_or_url: str) -> list[str]:
    if path_or_url.startswith("http"):
        try:
            r = httpx.get(path_or_url, timeout=10)
            return [l.strip() for l in r.text.splitlines() if l.strip()]
        except Exception:
            return []
    p = Path(path_or_url)
    if p.exists():
        return [l.strip() for l in p.read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip()]
    return []
