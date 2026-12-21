"""Simple OOB collaborator for blind checks."""
from __future__ import annotations
import asyncio, secrets, time
from typing import Optional

class Collaborator:
    def __init__(self, base_url: str | None = None):
        self.base = (base_url or "https://oast.fun").rstrip("/")
        self.tokens: dict[str, float] = {}

    def make_token(self, label: str = "") -> str:
        tok = secrets.token_hex(8)
        self.tokens[tok] = time.time()
        return tok

    def url(self, tok: str, path: str = "") -> str:
        return f"{self.base}/{tok}{path}"

    def dns(self, tok: str) -> str:
        return f"{tok}.oast.fun"

    async def wait(self, tok: str, timeout: float = 8.0) -> bool:
        # Placeholder: real impl would poll the collaborator service.
        # For now returns False so checks stay conservative.
        await asyncio.sleep(0.1)
        return False

    def hit(self, tok: str) -> bool:
        return tok in self.tokens and time.time() - self.tokens[tok] < 120
