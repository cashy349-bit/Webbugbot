"""Capture exposed sensitive-file content to loot/<host>/<host>-<name>.txt.
"""
from __future__ import annotations
import re
from pathlib import Path
from urllib.parse import urlparse

LOOT_MAP = {
    1: "sqli_bypass", 4: "sqli_dump", 11: "rce", 33: "ssrf", 39: "lfi",
    53: "idor", 56: "admin_takeover", 72: "default_cred", 90: "jwt",
    221: "env", 222: "git", 223: "svn", 224: "ds_store",
    225: "backup", 226: "db", 227: "config", 228: "phpinfo",
    229: "server_status", 232: "composer", 233: "composer_lock",
    234: "installed_json", 235: "package_json", 237: "swagger",
    238: "graphql_introspection", 239: "actuator", 240: "debug",
    256: "log",
}

MAX_BODY = 2_000_000

def _safe_host(host: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", host) or "unknown"

class Loot:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.captured: list[tuple[int, str, str, int]] = []

    def save(self, class_id: int, url: str, body: str) -> Path | None:
        name = LOOT_MAP.get(class_id, f"class_{class_id}")
        if not body:
            return None
        host = _safe_host(urlparse(url).netloc.split(":")[0] or "unknown")
        out_dir = self.root / host
        out_dir.mkdir(parents=True, exist_ok=True)
        p = out_dir / f"{host}-{name}.txt"
        payload = body[:MAX_BODY]
        if p.exists():
            with p.open("a", encoding="utf-8", errors="replace") as f:
                f.write(f"\n\n=== {url} ===\n{payload}")
        else:
            p.write_text(f"=== {url} ===\n{payload}", encoding="utf-8", errors="replace")
        self.captured.append((class_id, url, str(p), len(payload)))
        return p

    def summary(self) -> str:
        if not self.captured:
            return ""
        lines = [f"loot captured:   {len(self.captured)} file(s)"]
        for cid, url, path, size in self.captured[:20]:
            lines.append(f"  #{cid:<4} {size:>7}b  {path}")
        return "\n".join(lines)
