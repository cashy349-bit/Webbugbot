"""Infrastructure config and supply chain: class IDs 353-398."""
from __future__ import annotations
import re
from ..ctx import Context
from ..registry import register
from .disclosure_infra import _soft_404_probe, _content_matches

CONFIG_PROBES = [
    ("/admin", 355), ("/phpmyadmin/", 356), ("/adminer.php", 357),
    ("/actuator/health", 358), ("/actuator/env", 239), ("/jenkins/", 359),
    ("/dashboard/", 361), ("/v2/_catalog", 362), ("/api/v1/status", 353),
]

@register(353, 354, 355, 356, 357, 358, 359, 360, 361, 362, 363, 364, 365, 366, 367, 368, 369, 370, 371)
async def infra_config(ctx: Context) -> None:
    soft_status, soft_head = await _soft_404_probe(ctx)
    for path, cid in CONFIG_PROBES:
        r = await ctx.c.get(ctx.absolute(path), follow=False)
        if not r or r.status_code != 200 or len(r.text) <= 80:
            continue
        if soft_status == 200 and r.text[:500] == soft_head:
            continue
        low = r.text.lower()
        if any(sig in low for sig in ("404 - not found", "page not found",
                                      "not found<", "cannot be found", "404 error")):
            continue
        title_m = re.search(r"<title>(.*?)</title>", r.text, re.I | re.S)
        title = (title_m.group(1).strip() if title_m else path)[:60]
        # class-specific markers
        ok = False
        if cid == 355 and any(k in low for k in ("admin", "dashboard", "management", "console", "login")):
            ok = True
        elif cid == 356 and "phpmyadmin" in low:
            ok = True
        elif cid == 357 and "adminer" in low:
            ok = True
        elif cid == 358 and ("actuator" in low or "systemproperties" in low or "activeprofiles" in low):
            ok = True
        elif cid == 359 and "jenkins" in low:
            ok = True
        elif cid == 361 and ("kubernetes" in low or "kube-dashboard" in low):
            ok = True
        elif cid == 362 and "repositories" in low:
            ok = True
        elif cid == 239 and ("activeprofiles" in low or "systemproperties" in low):
            ok = True
        elif cid == 353 and ("debug" in low and any(k in low for k in ("stack", "trace", "environment"))):
            ok = True
        if not ok:
            continue
        ctx.finding(cid, "high", f"exposed console: {path} ({title})", url=r.url,
                    remediation="restrict at network edge; require auth")
        if cid == 355:
            ctx.finding(354, "medium", "default-credential surface: admin panel exposed",
                        url=r.url, confidence="tentative")
    for port, cid, name in ((6379, 363, "redis"), (27017, 364, "mongodb"), (9200, 365, "elasticsearch"),
                            (11211, 366, "memcached"), (3306, 367, "mysql"), (5432, 368, "postgres"),
                            (22, 369, "ssh"), (21, 370, "ftp"), (2375, 362, "docker")):
        try:
            import socket
            with socket.create_connection((ctx.host, port), timeout=2.5):
                ctx.finding(cid, "medium", f"{name} port {port} reachable", url=ctx.origin)
        except (socket.timeout, OSError):
            continue
    ctx.finding(360, "info", "self-hosted scm needs path discovery", confidence="tentative")
    ctx.finding(371, "info", "port surface mapped from open-connection probe", confidence="tentative")

@register(373, 374, 375, 376, 377, 378, 379, 380)
async def storage_cache(ctx: Context) -> None:
    js = ctx.js_text
    if re.search(r"localStorage\.setItem\([^,]+,\s*(token|jwt|auth|session)", js, re.I):
        ctx.finding(373, "high", "sensitive data in localStorage")
    if re.search(r"sessionStorage\.setItem\([^,]+,\s*(token|jwt|auth|session)", js, re.I):
        ctx.finding(374, "high", "sensitive data in sessionStorage")
    if "indexedDB.open" in js:
        ctx.finding(375, "info", "indexeddb in use; sensitive content needs runtime inspection", confidence="tentative")
    h = ctx.base.headers if ctx.base else {}
    if "no-store" not in h.get("cache-control", "").lower() and "login" in ctx.url.lower():
        ctx.finding(378, "medium", "auth html without cache-control no-store", url=ctx.url)
    if "public" in h.get("cache-control", "").lower() and any(k in ctx.url.lower() for k in ("login", "account", "admin")):
        ctx.finding(379, "high", "cache-control public on auth page", url=ctx.url)
    if "serviceWorker" in js or "navigator.serviceWorker" in js:
        ctx.finding(380, "info", "service worker present; cache poisoning needs sw script review", confidence="tentative")
    ctx.finding(376, "info", "cache clearing on logout needs session", confidence="tentative")
    ctx.finding(377, "info", "shared-pc cache reuse needs browser state", confidence="tentative")

VULN_JS = {
    "jquery": (re.compile(r"jquery[/-]?(\d+)\.(\d+)\.(\d+)", re.I), lambda v: int(v[0]) < 3 or (int(v[0]) == 3 and int(v[1]) < 5)),
    "bootstrap": (re.compile(r"bootstrap[/-]?(\d+)\.(\d+)\.(\d+)", re.I), lambda v: int(v[0]) < 5),
    "angular": (re.compile(r"angular[/-]?(\d+)\.(\d+)\.(\d+)", re.I), lambda v: int(v[0]) < 1 or (int(v[0]) == 1 and int(v[1]) < 8)),
    "lodash": (re.compile(r"lodash[/-]?(\d+)\.(\d+)\.(\d+)", re.I), lambda v: int(v[0]) < 4 or (int(v[0]) == 4 and int(v[1]) < 17)),
}

@register(381, 382, 383, 384, 385, 386, 387, 388, 389, 390, 391, 392, 393, 394, 395, 396, 397, 398)
async def supply_chain(ctx: Context) -> None:
    for src in ctx.scripts:
        for name, (rx, pred) in VULN_JS.items():
            m = rx.search(src)
            if m and pred(m.groups()):
                ctx.finding(381, "medium", f"vulnerable js library: {name} {'.'.join(m.groups())}", url=src)
                break
    for tag in re.findall(r"<script[^>]+src\s*=\s*[\"']([^\"']+)[\"'][^>]*>", ctx.html, re.I):
        if tag.startswith("http") and "integrity=" not in ctx.html[ctx.html.find(tag): ctx.html.find(tag) + 400]:
            ctx.finding(385, "medium", f"cdn script without sri: {tag[:80]}", url=tag)
    if "package-lock.json" in " ".join(ctx.links):
        ctx.finding(384, "info", "lockfile exposed; dependency confusion needs registry control", confidence="tentative")
    if "google-analytics" in ctx.html or "gtag(" in ctx.html:
        ctx.finding(388, "low", "analytics receives full url including query", url=ctx.url)
    for iframe in re.findall(r"<iframe[^>]+>", ctx.html, re.I):
        if "sandbox" not in iframe.lower():
            ctx.finding(389, "low", "third-party iframe without sandbox", url=ctx.url)
            break
    for cid, note in ((382, "php package"), (383, "typosquat"), (386, "cdn takeover"),
                      (387, "vendor script xss"), (390, "webhook token"),
                      (391, "deep link"), (392, "universal link"), (393, "android prefs"),
                      (394, "android backup"), (395, "exported activity"), (396, "apk secret"),
                      (397, "cert pinning"), (398, "webview bridge")):
        ctx.finding(cid, "info", f"{note} needs mobile or artifact access", confidence="tentative")
