"""OOB collaborator support (interactsh-style or custom URL)."""
from __future__ import annotations
import os
import uuid

class Collaborator:
    def __init__(self, base: str | None = None):
        self.base = base or os.environ.get("COLLAB", "https://oast.fun")
        self.id = str(uuid.uuid4())[:8]

    def payload(self, tag: str = "") -> str:
        return f"{self.id}{tag}.{self.base.replace('https://', '').replace('http://', '')}"

    def http_url(self, tag: str = "") -> str:
        return f"http://{self.payload(tag)}"

    def dns(self, tag: str = "") -> str:
        return self.payload(tag)
