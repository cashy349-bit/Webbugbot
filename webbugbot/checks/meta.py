"""Redirects and meta posture: class IDs 399-415."""
from __future__ import annotations
from ..ctx import Context
from ..payloads import REDIRECT_PARAM_HINTS
from ..registry import register

PROBES = [
    ("//example.org", 404), ("https://example.org", 402), ("https://example.org@evil.test", 405),
    ("http://example.org", 402), (r"\example.org", 402), ("//example.org/..", 403),
]

@register(401, 402, 403, 404, 405, 406, 408, 414, 409, 410, 411, 412, 413, 415)
async def redirects_meta(ctx: Context) -> None:
    for url, param, value in ctx.param_targets():
        if param.lower() not in REDIRECT_PARAM_HINTS:
            continue
        for probe, cid in PROBES:
            r = await ctx.c.get(ctx.qs(url, param, probe), follow=False)
            if not r or r.status_code not in (301, 302, 303, 307, 308):
                continue
            loc = r.headers.get("location", "")
            if "example.org" in loc and "evil" not in loc:
                ctx.finding(cid, "high", f"open redirect via {param} -> {loc[:80]}", url=r.url,
                            remediation="allowlist redirect destinations")
                ctx.finding(402, "high", f"open redirect on {param}", url=r.url)
                if r.status_code in (301, 302):
                    ctx.finding(403, "info", f"redirect chain candidate via {param}", url=r.url, confidence="tentative")
                break
        r = await ctx.c.get(ctx.qs(url, param, ctx.url), follow=False)
        if r and r.status_code in (301, 302) and r.headers.get("location", "").rstrip("/") == ctx.url.rstrip("/"):
            ctx.finding(408, "low", f"self-referencing redirect on {param}", url=r.url)
    chain = [u for u in ctx.links if u.count("://") == 1][:5]
    if chain:
        ctx.finding(401, "info", "circular redirect needs hop trace", confidence="tentative")
    r = await ctx.c.get(ctx.absolute("robots.txt"))
    if r and r.status_code == 200:
        dis = [l.split(":", 1)[1].strip() for l in r.text.splitlines() if l.lower().startswith("disallow:")]
        sensitive = [d for d in dis if any(k in d.lower() for k in ("admin", "backup", "config", "internal", ".git"))]
        if sensitive:
            ctx.finding(412, "medium", f"robots.txt discloses sensitive paths: {', '.join(sensitive[:5])}", url=r.url)
    else:
        ctx.finding(412, "info", "robots.txt absent", url=ctx.absolute("robots.txt"), confidence="tentative")
    r = await ctx.c.get(ctx.absolute(".well-known/security.txt"))
    if not r or r.status_code != 200:
        ctx.finding(413, "low", "security.txt absent", url=ctx.absolute(".well-known/security.txt"))
    canon = 'rel="canonical"' in ctx.html.lower()
    if not canon:
        ctx.finding(411, "low", "canonical link absent", url=ctx.url)
    sm = ctx.notes.get("sitemap")
    if isinstance(sm, str):
        for loc in __import__("re").findall(r"<loc>(.*?)</loc>", sm)[:10]:
            if ctx.host not in loc:
                ctx.finding(410, "low", f"sitemap references foreign host: {loc[:80]}", url=ctx.url)
                break
    dead = 0
    for link in ctx.links[:15]:
        r = await ctx.c.get(link, follow=False)
        if r and r.status_code in (301, 302):
            tgt = await ctx.c.get(link)
            if tgt and tgt.status_code == 404:
                dead += 1
    if dead:
        ctx.finding(414, "low", f"{dead} redirects terminate at 404", url=ctx.url)
    ctx.finding(409, "info", "duplicate content needs crawl comparison", confidence="tentative")
    ctx.finding(406, "info", "unicode redirect bypass needs a redirect-accepting endpoint", confidence="tentative")
