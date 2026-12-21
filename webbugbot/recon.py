"""Discovery: subdomain brute, directory brute, admin hunt, JS endpoint extraction.

Folds everything found into ctx.links before checks run.
"""
from __future__ import annotations

import asyncio
import re
import socket
from urllib.parse import urljoin, urlparse

from .ctx import Context, Form

# ── wordlists ─────────────────────────────────────────────────────

SUBDOMAIN_WORDLIST = (
    "www", "saras", "portal", "admin", "api", "app", "dev", "staging", "stage",
    "test", "uat", "qa", "demo", "sandbox", "internal", "intranet", "vpn",
    "remote", "sso", "auth", "login", "identity", "idp", "dashboard", "panel",
    "console", "manage", "management", "cms", "static", "assets", "cdn",
    "img", "images", "media", "files", "docs", "doc", "download", "downloads",
    "mail", "webmail", "smtp", "imap", "pop", "mx", "ns1", "ns2",
    "git", "gitlab", "github", "jenkins", "ci", "cd", "build", "deploy",
    "monitor", "metrics", "grafana", "prometheus", "status", "health",
    "beta", "alpha", "release", "prod", "production", "web", "www2", "www3",
    "api2", "api3", "apis", "rest", "graphql", "grpc", "socket", "ws",
    "backup", "backups", "bak", "old", "legacy", "archive", "files2",
    "vpn2", "proxy", "gateway", "edge", "pop3", "m", "mobile", "wap",
)

ADMIN_PATH_WORDLIST = (
    "admin", "administrator", "admin/login", "admin/dashboard", "admin/panel",
    "wp-admin", "wp-admin/", "wp-login.php", "phpmyadmin", "phpmyadmin/",
    "pma", "adminer.php", "adminer", "panel", "cpanel", "whm", "webmail",
    "console", "manage", "management", "dashboard", "portal", "backend",
    "staff", "employee", "internal", "private", "secure", "protected",
    "control", "operator", "moderator", "superuser", "root", "sysadmin",
    "login", "signin", "auth/login", "authenticate", "session/new",
    "actuator", "actuator/env", "actuator/health", "actuator/mappings",
    "jolokia", "jolokia/list", "metrics", "debug", "debug/pprof",
    "swagger", "swagger-ui", "swagger-ui.html", "swagger.json",
    "openapi.json", "api-docs", "v2/api-docs", "v3/api-docs", "docs",
    "graphiql", "graphql", "graphql/console", "altair",
    "jenkins", "jenkins/", "gitlab", "gitlab/", "git", ".git/HEAD",
    ".git/config", ".env", ".env.local", ".env.production",
    ".svn/entries", ".svn/wc.db", ".DS_Store", "server-status",
    "server-info", "status", "health", "healthz", "health/check",
    "info", "version", "config", "config.json", "web.config",
)

API_PATH_WORDLIST = (
    "api", "api/", "api/v1", "api/v2", "api/v3", "api/v4",
    "api/users", "api/user", "api/auth", "api/login", "api/register",
    "api/search", "api/query", "api/list", "api/get", "api/fetch",
    "api/admin", "api/internal", "api/private", "api/config",
    "api/status", "api/health", "api/docs", "api/schema",
    "rest", "rest/", "rest/v1", "rest/users", "rest/auth",
    "graphql", "graphql/", "graphql/query", "graphql/playground",
    "rpc", "rpc/", "jsonrpc", "soap", "soap/", "wsdl",
    "ws", "socket", "socket.io", "events", "stream",
    "oauth", "oauth/token", "oauth/authorize", "oidc", "saml",
    "sso", "sso/login", "sso/callback", "auth/callback",
)

DIR_PATH_WORDLIST = (
    "backup", "backups", "backup/", "bak", "old", "archive", "archives",
    "files", "files/", "uploads", "uploads/", "upload", "download", "downloads",
    "images", "images/", "img", "img/", "assets", "assets/", "static", "static/",
    "media", "media/", "css", "css/", "js", "js/", "fonts", "fonts/",
    "tmp", "temp", "cache", "log", "logs", "log/", "log/access.log",
    "log/error.log", "debug", "trace", "test", "tests", "dev", "staging",
    "vendor", "vendor/", "node_modules", "node_modules/", "bower_components",
    "src", "src/", "lib", "lib/", "include", "includes", "conf", "config",
    "conf/", "config/", "config.php", "config.json", "config.yaml", "config.yml",
    "db", "db/", "database", "dump.sql", "db.sql", "backup.sql",
    "robots.txt", "sitemap.xml", "humans.txt", "security.txt",
    ".well-known/security.txt", "favicon.ico", "crossdomain.xml",
    "README.md", "readme.txt", "CHANGELOG.md", "package.json", "composer.json",
    "composer.lock", "yarn.lock", "Gemfile", "Gemfile.lock", "requirements.txt",
    "Dockerfile", "docker-compose.yml", "docker-compose.yaml", ".dockerignore",
)

# ── regex ─────────────────────────────────────────────────────────

JS_ENDPOINT_PATTERNS = (
    re.compile(r"""fetch\s*\(\s*['"`]([^'"`]{2,200})['"`]"""),
    re.compile(r"""axios\s*\.\s*(?:get|post|put|delete|patch|request)\s*\(\s*['"`]([^'"`]{2,200})['"`]"""),
    re.compile(r"""\$\.(?:get|post|ajax|getJSON)\s*\(\s*['"`]([^'"`]{2,200})['"`]"""),
    re.compile(r"""xhr\.open\s*\(\s*['"][A-Z]+['"]\s*,\s*['"`]([^'"`]{2,200})['"`]"""),
    re.compile(r"""XMLHttpRequest.*?\.open\s*\(\s*['"][A-Z]+['"]\s*,\s*['"`]([^'"`]{2,200})['"`]"""),
    re.compile(r"""url\s*:\s*['"`]([^'"`]{2,200})['"`]"""),
    re.compile(r"""endpoint\s*[:=]\s*['"`]([^'"`]{2,200})['"`]"""),
    re.compile(r"""baseURL\s*[:=]\s*['"`]([^'"`]{2,200})['"`]"""),
    re.compile(r"""['"`](/api/[^'"`]{1,150})['"`]"""),
    re.compile(r"""['"`](/v\d+/[^'"`]{1,150})['"`]"""),
    re.compile(r"""['"`](/rest/[^'"`]{1,150})['"`]"""),
)

# ── discovery ─────────────────────────────────────────────────────

class Recon:
    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx
        self.found_subdomains: list[str] = []
        self.found_admins: list[str] = []
        self.found_apis: list[str] = []
        self.found_dirs: list[str] = []
        self.found_js_endpoints: list[str] = []
        self._seen: set[str] = set()

    def _record(self, url: str, bucket: str) -> None:
        if url in self._seen:
            return
        self._seen.add(url)
        if url not in self.ctx.links:
            self.ctx.links.append(url)
        if bucket == "admin":
            self.found_admins.append(url)
        elif bucket == "api":
            self.found_apis.append(url)
        elif bucket == "dir":
            self.found_dirs.append(url)
        elif bucket == "sub":
            self.found_subdomains.append(url)
        elif bucket == "js":
            self.found_js_endpoints.append(url)

    # ── subdomain brute ─────────────────────────────────────────

    async def _subdomain(self, host: str) -> None:
        apex = self.ctx.host[4:] if self.ctx.host.startswith("www.") else self.ctx.host

        async def _one(prefix: str) -> None:
            sub = f"{prefix}.{apex}"
            try:
                await asyncio.to_thread(socket.gethostbyname, sub)
            except (socket.gaierror, OSError):
                return
            for scheme in ("https", "http"):
                probe = f"{scheme}://{sub}/"
                r = await self.ctx.c.get(probe, follow=True)
                if r and r.status_code < 500 and len(r.text) > 50:
                    self._record(probe, "sub")
                    self.ctx.register_host(sub, r)
                    self.ctx.notes.setdefault("subdomains", []).append(sub)
                    SENSITIVE = ("internal", "intranet", "admin", "dev", "test",
                                 "staging", "stage", "uat", "qa", "demo", "sandbox",
                                 "private", "backup", "old", "legacy", "vpn")
                    if prefix in SENSITIVE:
                        self.ctx.finding(355, "medium",
                                        f"sensitive subdomain publicly resolvable: {sub}",
                                        url=probe, confidence="firm",
                                        remediation="restrict internal subdomains to VPN/IP allowlist; remove public DNS")
                    from .ctx import LINK_RE
                    for raw in LINK_RE.findall(r.text)[:50]:
                        full = urljoin(probe, raw.strip())
                        if urlparse(full).netloc == sub and full not in self.ctx.links:
                            self.ctx.links.append(full)
                    return

        await asyncio.gather(*[_one(p) for p in SUBDOMAIN_WORDLIST])

    # ── path brute (admin + api + dir) ──────────────────────────

    async def _path_brute(self, base: str, wordlist: tuple[str, ...], bucket: str) -> None:
        async def _one(path: str) -> None:
            url = urljoin(base.rstrip("/") + "/", path)
            r = await self.ctx.c.get(url, follow=False)
            if not r:
                return
            if r.status_code in (200, 201, 302, 401, 403):
                # positive if: 200 with body, 401/403 (auth required = surface exists), 302 (redirect = handler exists)
                body_ok = r.status_code in (401, 403) or (r.status_code in (200, 201) and len(r.text) > 20)
                redirect_ok = r.status_code == 302 and "location" in r.headers
                if body_ok or redirect_ok:
                    self._record(str(r.url), bucket)

        # bounded concurrency to not melt the target
        sem = asyncio.Semaphore(8)

        async def _bounded(p: str) -> None:
            async with sem:
                await _one(p)

        await asyncio.gather(*[_bounded(p) for p in wordlist])

    # ── JS endpoint extraction ──────────────────────────────────

    async def _js_endpoints(self) -> None:
        budget = 500
        seen_scripts: set[str] = set()
        for script_url in self.ctx.scripts[:budget]:
            if script_url in seen_scripts:
                continue
            seen_scripts.add(script_url)
            r = await self.ctx.c.get(script_url)
            if not r or r.status_code != 200:
                continue
            self._extract_from_text(r.text, script_url)

        # also scan inline scripts
        inline = "\n".join(re.findall(
            r"<script\b[^>]*>(.*?)</script>", self.ctx.html, re.I | re.S
        ))
        self._extract_from_text(inline, self.ctx.url)

    def _extract_from_text(self, text: str, base: str) -> None:
        for pat in JS_ENDPOINT_PATTERNS:
            for m in pat.finditer(text):
                raw = m.group(1).strip()
                if not raw or raw.startswith("data:") or raw.startswith("javascript:"):
                    continue
                if raw.startswith(("http://", "https://", "//")):
                    full = raw if "://" in raw else "https:" + raw
                    self._record(full, "js")
                elif raw.startswith("/"):
                    full = urljoin(self.ctx.origin + "/", raw.lstrip("/"))
                    self._record(full, "js")

    # ── full run ────────────────────────────────────────────────

    async def run(self, wordlists: bool = True) -> None:
        tasks: list = [self._js_endpoints()]

        if wordlists:
            for prefix in ("",):
                base = f"{self.ctx.scheme}://{self.ctx.host}/"
                tasks.append(self._path_brute(base, ADMIN_PATH_WORDLIST, "admin"))
                tasks.append(self._path_brute(base, API_PATH_WORDLIST, "api"))
                tasks.append(self._path_brute(base, DIR_PATH_WORDLIST, "dir"))
            tasks.append(self._subdomain(self.ctx.host))

        await asyncio.gather(*tasks)

        # deep-crawl every discovered URL — subdomains, admin, api, dir
        await self._deep_crawl(max_depth=2, per_pass=40)

        self.ctx.notes["recon"] = {
            "subdomains": self.found_subdomains,
            "admins": self.found_admins,
            "apis": self.found_apis,
            "dirs": self.found_dirs,
            "js_endpoints": self.found_js_endpoints,
        }

    async def _deep_crawl(self, max_depth: int = 2, per_pass: int = 40) -> None:
        """Crawl every discovered URL, extract links + forms, enqueue new urls."""
        processed: set[str] = set()
        for depth in range(max_depth):
            frontier = [u for u in self.ctx.links if u not in processed][:per_pass]
            if not frontier:
                break
            async def _one(u: str) -> None:
                if u in processed:
                    return
                processed.add(u)
                r = await self.ctx.c.get(u, follow=True)
                if r and r.status_code == 200 and r.text:
                    self.ctx._parse(r.url, r.text)
            await asyncio.gather(*[_one(u) for u in frontier])
            self.ctx.notes.setdefault("crawl_stats", []).append(
                f"depth {depth + 1}: fetched {len(frontier)}, links now {len(self.ctx.links)}")

        # for every subdomain found, probe common admin/api/login paths
        subdomains = [u for u in self.found_subdomains]
        async def _sub_brute(sub_root: str) -> None:
            extra_paths = ("login", "admin", "dashboard", "api", "auth/login",
                           "auth", "portal", "console", "manage", "user",
                           "users", "account", "profile", "search", "query",
                           "report", "reports", "export", "download", "upload")
            sem = asyncio.Semaphore(6)
            async def _one(path: str) -> None:
                async with sem:
                    url = urljoin(sub_root.rstrip("/") + "/", path)
                    r = await self.ctx.c.get(url, follow=False)
                    if not r:
                        return
                    if r.status_code in (200, 201, 302, 401, 403):
                        body_ok = r.status_code in (401, 403) or (r.status_code in (200, 201) and len(r.text) > 20)
                        redirect_ok = r.status_code == 302 and "location" in r.headers
                        if body_ok or redirect_ok:
                            self._record(str(r.url), "admin")
            await asyncio.gather(*[_one(pth) for pth in extra_paths])
        if subdomains:
            await asyncio.gather(*[_sub_brute(s) for s in subdomains])

        # one more deep-crawl pass over the newly discovered sub-paths
        new_frontier = [u for u in self.ctx.links if u not in processed][:60]
        async def _once_more(u: str) -> None:
            r = await self.ctx.c.get(u, follow=True)
            if r and r.status_code == 200 and r.text:
                self.ctx._parse(r.url, r.text)
        await asyncio.gather(*[_once_more(u) for u in new_frontier])

    def summary(self) -> str:
        lines = []
        if self.found_subdomains:
            lines.append(f"  subdomains:      {len(self.found_subdomains)}  ({', '.join(u.split('//')[1].rstrip('/') for u in self.found_subdomains[:5])})")
        if self.found_admins:
            lines.append(f"  admin portals:   {len(self.found_admins)}  ({', '.join(u.split(self.ctx.host)[-1] or '/' for u in self.found_admins[:5])})")
        if self.found_apis:
            lines.append(f"  api endpoints:   {len(self.found_apis)}  ({', '.join(u.split(self.ctx.host)[-1] or '/' for u in self.found_apis[:5])})")
        if self.found_dirs:
            lines.append(f"  directory hits:  {len(self.found_dirs)}  ({', '.join(u.split(self.ctx.host)[-1] or '/' for u in self.found_dirs[:5])})")
        if self.found_js_endpoints:
            lines.append(f"  js endpoints:    {len(self.found_js_endpoints)}  ({', '.join(u.split(self.ctx.host)[-1] or '/' for u in self.found_js_endpoints[:5])})")
        return "\n".join(lines)
