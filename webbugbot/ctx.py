"""Scan context: discovery, params, finding sink."""
from __future__ import annotations

def _safe_urljoin(base, url):
    from urllib.parse import urljoin
    return urljoin(str(base), str(url))


import asyncio, re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse
from pathlib import Path
from pathlib import Path
from .config import Settings
from .loot import Loot
from .loot import Loot
import asyncio as _aio
import socket as _sock

_COMMON_SUBS = ("www", "saras", "portal", "admin", "api", "app", "dev", "staging",
                "test", "uat", "demo", "internal", "sso", "auth", "dashboard",
                "static", "assets", "cdn", "img", "images", "files", "docs",
                "mail", "webmail", "vpn", "git", "jenkins", "ci", "monitor")
from .http import Client, Exchange
from .models import RANK, Finding
from .registry import CATEGORY_OF, CLASSES

LINK_RE = re.compile(r"""href\s*=\s*["']([^"'#]+)["']""", re.I)
SCRIPT_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)
FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
INPUT_RE = re.compile(r"<(input|textarea|select)\b([^>]*)>", re.I)
ATTR_RE = re.compile(r"""([\w:-]+)\s*=\s*["']([^"']*)["']""")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

@dataclass(slots=True)
class Form:
    action: str
    method: str
    inputs: list[tuple[str, str]]
    page: str
    @property
    def names(self) -> list[str]:
        return [n for n, _ in self.inputs if n]

class Context:
    def __init__(self, s: Settings, c: Client, url: str) -> None:
        self.s = s
        self.c = c
        self.url = url
        p = urlparse(url)
        self.scheme = p.scheme or "https"
        self.host = p.netloc.split(":")[0]
        self.port = p.port or (443 if self.scheme == "https" else 80)
        self.origin = f"{self.scheme}://{p.netloc}"
        self.base: Exchange | None = None
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[Form] = []
        self.js_text = ""
        self.html = ""
        self.cookies: dict[str, str] = {}
        self.title = ""
        self.notes: dict[str, object] = {}
        self.findings: list[Finding] = []
        self._seen: set[tuple[int, str]] = set()
        self.host_bases: dict[str, Exchange] = {}
        self.host_roots: list[str] = [self.origin]
        self.loot = Loot(Path("loot"))
        from .collab import Collaborator
        self.collab = Collaborator()

    def finding(self, class_id: int, severity: str, evidence: str, *, confidence="firm",
                url=None, request="", response="", remediation="") -> Finding | None:
        key = (class_id, evidence[:96])
        if key in self._seen:
            return None
        self._seen.add(key)
        f = Finding(class_id, CLASSES.get(class_id, f"class-{class_id}"),
                    CATEGORY_OF.get(class_id, "unknown"), severity, confidence,
                    url or self.url, evidence[:400], request[:400], response[:600], remediation)
        self.findings.append(f)
        return f

    def to_exchange(self, r, label: str = "probe") -> "Exchange":
        if r is None:
            return Exchange(label, "GET", "", status=599, body="", elapsed=0.0)
        return Exchange(
            label=label,
            method=getattr(r, "request", None) and r.request.method or "GET",
            url=str(getattr(r, "url", "")),
            status=getattr(r, "status_code", None),
            headers=dict(getattr(r, "headers", {})),
            body=getattr(r, "text", "") or "",
            elapsed=getattr(r, "elapsed", None).total_seconds() if getattr(r, "elapsed", None) else 0.0,
        )

    def differential_finding(self, class_id: int, severity: str, evidence: str,
                             baseline, probe, rule: str | None = None,
                             url=None, remediation="") -> Finding | None:
        from confidence import Differential, promote, Finding as ConfFinding, Confidence
        b = self.to_exchange(baseline, "baseline")
        p = self.to_exchange(probe, "probe")
        diff = Differential(baseline=b, probe=p)
        diff.compare()
        cf = ConfFinding(
            id=class_id,
            title=CLASSES.get(class_id, f"class-{class_id}"),
            url=url or (str(getattr(probe, "url", "")) if probe else self.url),
            detail=evidence,
            severity=severity,
            confidence=Confidence.OBSERVED,
        )
        promoted = promote(cf, diff, rule)
        conf_str = promoted.confidence.value
        if conf_str == "observed" and severity in ("high", "critical"):
            conf_str = "probable"
        return self.finding(class_id, severity, evidence, confidence=conf_str,
                            url=url, request=p.to_curl()[:400] if hasattr(p, "to_curl") else "",
                            response=p.body[:600], remediation=remediation)

    def save_loot(self, class_id: int, url: str, body: str) -> Path | None:
        return self.loot.save(class_id, url, body)

    def register_host(self, host: str, base: Exchange) -> None:
        if host not in self.host_bases:
            self.host_bases[host] = base
        parsed = urlparse(str(base.url))
        root = f"{parsed.scheme}://{parsed.netloc}"
        if root not in self.host_roots:
            self.host_roots.append(root)

    def save_loot(self, class_id: int, url: str, body: str) -> Path | None:
        return self.loot.save(class_id, url, body)

    def register_host(self, host: str, base: Exchange) -> None:
        if host not in self.host_bases:
            self.host_bases[host] = base
        parsed = urlparse(str(base.url))
        root = f"{parsed.scheme}://{parsed.netloc}"
        if root not in self.host_roots:
            self.host_roots.append(root)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (RANK.get(f.severity, 9), f.class_id))

    async def prepare(self) -> None:
        self.base = await self.c.get(self.url, follow=True)
        if self.base is None:
            self.base = await self.c.get(self.origin + "/", follow=True)
        if self.base is not None:
            self.html = self.base.text
            try:
                self.cookies = dict(self.c._c.cookies)
            except Exception:
                self.cookies = {}
            m = TITLE_RE.search(self.html)
            self.title = (m.group(1).strip() if m else "")[:160]
            self._parse(self.url, self.html)
        await asyncio.gather(self._robots(), self._sitemap(), self._scripts_fetch())
        if self.base is not None:
            self.register_host(self.host, self.base)
    def _parse(self, page: str, html: str) -> None:
        for raw in LINK_RE.findall(html):
            full = _safe_urljoin(str(page), str(raw).strip())
            if urlparse(full).netloc == self.host and full not in self.links:
                self.links.append(full)
            if len(self.links) >= 200:
                break
        for raw in SCRIPT_RE.findall(html):
            full = _safe_urljoin(str(page), str(raw).strip())
            if full not in self.scripts:
                self.scripts.append(full)
        for attrs, body in FORM_RE.findall(html):
            amap = {k.lower(): v for k, v in ATTR_RE.findall(attrs)}
            action = _safe_urljoin(page, amap.get("action", page))
            method = amap.get("method", "get").lower()
            inputs: list[tuple[str, str]] = []
            for tag, iattrs in INPUT_RE.findall(body):
                imap = {k.lower(): v for k, v in ATTR_RE.findall(iattrs)}
                if imap.get("name"):
                    inputs.append((imap["name"], imap.get("type", tag.lower())))
            self.forms.append(Form(action, method, inputs, page))

    async def _robots(self) -> None:
        r = await self.c.get(self.origin + "/robots.txt")
        if r and r.status_code == 200 and "user-agent" in r.text.lower():
            self.notes["robots"] = r.text[:4000]
            for line in r.text.splitlines():
                if line.lower().startswith(("disallow:", "allow:")):
                    path = line.split(":", 1)[1].strip()
                    if path and path != "/":
                        full = _safe_urljoin(self.origin + "/", path.lstrip("/"))
                        if full not in self.links and len(self.links) < 300:
                            self.links.append(full)

    async def _sitemap(self) -> None:
        r = await self.c.get(self.origin + "/sitemap.xml")
        if r and r.status_code == 200 and "<urlset" in r.text:
            self.notes["sitemap"] = r.text[:2000]
            for loc in re.findall(r"<loc>(.*?)</loc>", r.text)[:50]:
                if urlparse(loc).netloc == self.host and loc not in self.links:
                    self.links.append(loc)

    async def _scripts_fetch(self) -> None:
        budget = 200
        blobs: list[str] = []
        for src in self.scripts:
            if budget <= 0 or urlparse(src).netloc != self.host:
                continue
            budget -= 1
            r = await self.c.get(src)
            if r and r.status_code == 200:
                blobs.append(r.text[:60_000])
        inline = "\n".join(re.findall(r"<script\b[^>]*>(.*?)</script>", self.html, re.I | re.S))
        self.js_text = ("\n".join(blobs) + "\n" + inline)[:600_000]

    def param_targets(self) -> list[tuple[str, str, str]]:
        out: list[tuple[str, str, str]] = []
        seen: set[tuple[str, str]] = set()
        urls = [self.url] + [u for u in self.links if "?" in u][:20]
        for u in urls:
            for key, value in parse_qsl(urlparse(u).query, keep_blank_values=True)[:8]:
                if (u, key) in seen:
                    continue
                seen.add((u, key))
                out.append((u, key, value or "1"))
            if len(out) >= 48:
                break
        return out

    @staticmethod
    def qs(url: str, param: str, value: str) -> str:
        p = urlparse(url)
        pairs = list(parse_qsl(p.query, keep_blank_values=True))
        new, done = [], False
        for k, v in pairs:
            if k == param:
                new.append((k, value)); done = True
            else:
                new.append((k, v))
        if not done:
            new.append((param, value))
        return urlunparse(p._replace(query=urlencode(new)))

    async def _subdomain_fanout(self) -> None:
        """Probe common subdomains and fold live ones into self.links."""
        apex = self.host.lstrip("www.") if self.host.startswith("www.") else self.host
        candidates: set[str] = set()
        for prefix in _COMMON_SUBS:
            candidates.add(f"{prefix}.{apex}")
        for url in self.links:
            h = urlparse(url).netloc.split(":")[0]
            if h.endswith("." + apex) and h not in candidates:
                candidates.add(h)
        live: list[str] = []
        async def _probe(host: str) -> None:
            try:
                await _aio.to_thread(_sock.gethostbyname, host)
            except (_sock.gaierror, OSError):
                return
            for scheme in ("https", "http"):
                probe = f"{scheme}://{host}/"
                r = await self.c.get(probe, follow=True)
                if r and r.status_code < 500 and len(r.text) > 50:
                    if probe not in self.links:
                        live.append(probe)
                        self.links.append(probe)
                    self.notes.setdefault("subdomains", []).append(host)
                    for raw in LINK_RE.findall(r.text):
                        full = _safe_urljoin(probe, raw.strip())
                        if full not in self.links and urlparse(full).netloc == host:
                            self.links.append(full)
                            if len(self.links) >= 400:
                                break
                    return
        await _aio.gather(*[_probe(h) for h in candidates])
        if live:
            self.notes["subdomains_live"] = live

    def absolute(self, path: str) -> str:
        return _safe_urljoin(self.origin + "/", path.lstrip("/"))