"""Runtime configuration."""
from __future__ import annotations
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_UA = (
    "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
)

@dataclass(slots=True)
class Settings:
    url: str
    concurrency: int = 32
    rps: float = 50.0
    timeout: float = 10.0
    max_targets: int = 200
    categories: tuple[str, ...] = ()
    only: tuple[int, ...] = ()
    out_dir: Path = Path("reports")
    user_agent: str = DEFAULT_UA
    verify_tls: bool = False
    follow_redirects: bool = False
    proxy: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    collab: str | None = None
    verbose: bool = False
    min_severity: str = "info"
    quiet: bool = False
    audit: bool = False
    audit_only: bool = False
    audit_verbose: bool = False
    no_recon: bool = False
    no_fuzz: bool = False
    fuzz_endpoints: int = 100
    fuzz_params: int = 500
