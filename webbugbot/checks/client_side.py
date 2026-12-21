"""Cookies, CSRF, CORS, headers: class IDs 106-154."""
from __future__ import annotations
import re
from ..ctx import Context
from ..registry import register

@register(106, 107, 108, 109)
async def cookie_flags(ctx: Context) -> None:
    raw = ctx.base.headers.get("set-cookie", "") if ctx.base else ""
    if not raw:
        return
    for chunk in re.split(r",(?=[^;]+=)", raw):
        name = chunk.split("=", 1)[0].strip()
        low = chunk.lower()
        if "secure" not in low:
            ctx.finding(106, "medium", f"cookie {name!r} without Secure", url=ctx.url)
        if "httponly" not in low:
            ctx.finding(107, "medium", f"cookie {name!r} without HttpOnly", url=ctx.url)
        if "samesite" not in low:
            ctx.finding(108, "medium", f"cookie {name!r} without SameSite", url=ctx.url)
        if "domain=." in low:
            ctx.finding(109, "low", f"cookie {name!r} scoped to parent domain", url=ctx.url)

@register(115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 129, 130, 131, 132, 133)
async def csrf_client(ctx: Context) -> None:
    toks = ("csrf", "xsrf", "_token", "authenticity_token", "nonce")
    for form in ctx.forms:
        names = " ".join(form.names).lower()
        if form.method == "post" and not any(t in names for t in toks):
            ctx.finding(115, "medium", f"state-changing form without csrf token at {form.action}",
                        url=form.action, confidence="tentative",
                        remediation="per-request csrf token validated server-side")
        if any(t in names for t in toks):
            for cid in (116, 117, 118):
                ctx.finding(cid, "info", f"csrf token present at {form.action}; validation needs replay",
                            url=form.action, confidence="tentative")
    ctx.finding(119, "info", "json csrf needs content-type probes", confidence="tentative")
    h = ctx.base.headers if ctx.base else {}
    xfo = h.get("x-frame-options", "")
    csp = h.get("content-security-policy", "")
    if not xfo and "frame-ancestors" not in csp:
        ctx.finding(120, "medium", "framing permitted; clickjacking surface", url=ctx.url)
        if any(k in u for u in ctx.links for k in ("facebook", "twitter", "like")):
            ctx.finding(121, "low", "social widget alongside framing surface", confidence="tentative")
        ctx.finding(122, "info", "cursorjacking needs cursor overlay", confidence="tentative")
        ctx.finding(123, "info", "drag-and-drop hijack needs drag surface", confidence="tentative")
    if 'target="_blank"' in ctx.html and "noopener" not in ctx.html:
        ctx.finding(124, "medium", "target=_blank without rel=noopener", url=ctx.url)
    js = ctx.js_text
    if "postMessage" in js:
        if re.search(r"postMessage\([^,]+,\s*['\"]\*['\"]", js):
            ctx.finding(126, "medium", "postMessage broadcast to wildcard origin")
        if not re.search(r"addEventListener\(\s*['\"]message['\"]", js):
            ctx.finding(125, "medium", "postMessage send without visible origin check", confidence="tentative")
    if re.search(r"getElementById\(['\"][\w-]+['\"]\)\.(innerHTML|outerHTML)", js):
        ctx.finding(127, "low", "dom clobbering surface: id-based lookup", confidence="tentative")
    if re.search(r"localStorage\.setItem\([^,]+,\s*(token|jwt|session|auth)", js, re.I):
        ctx.finding(129, "high", "auth material written to localStorage")
    if "callback=" in ctx.html and "jsonp" in ctx.html.lower():
        ctx.finding(130, "medium", "jsonp endpoint referenced")
    if re.search(r"\.json['\"]", ctx.html) and "<script" in ctx.html:
        ctx.finding(131, "low", "json referenced from script context", confidence="tentative")
    if "@import" in js or "document.styleSheets" in js:
        ctx.finding(132, "info", "css surface present; exfil needs selector control", confidence="tentative")
    if "window.opener" in js:
        ctx.finding(133, "low", "window.opener referenced in client code", confidence="tentative")

@register(134, 135, 136, 137, 138, 139, 372)
async def cors(ctx: Context) -> None:
    h = ctx.base.headers if ctx.base else {}
    if h.get("access-control-allow-origin") == "*" and h.get("access-control-allow-credentials", "").lower() == "true":
        ctx.finding(134, "high", "cors wildcard with credentials", url=ctx.url)
        ctx.finding(372, "high", "wildcard cors on api surface", url=ctx.url)
    for origin in ("https://example.org", "null", f"https://{ctx.host}.example.org", f"https://example.org.{ctx.host}"):
        r = await ctx.c.get(ctx.url, headers={"Origin": origin})
        if not r:
            continue
        got = r.headers.get("access-control-allow-origin", "")
        if got == origin:
            cid = 136 if origin == "null" else 138 if "example.org." in origin else 137 if origin.endswith("." + ctx.host) else 135
            ctx.finding(cid, "high", f"cors reflects untrusted origin {origin}", url=r.url)
        if got == "*":
            ctx.finding(135, "medium", "cors wildcard with origin request", url=r.url, confidence="tentative")
    r = await ctx.c.get(ctx.url, headers={"Origin": f"https://{ctx.host}."})
    if r and r.headers.get("access-control-allow-origin", "").endswith("."):
        ctx.finding(139, "medium", "cors accepts trailing-dot origin", url=r.url)

@register(140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 161, 162, 163, 164, 165)
async def security_headers(ctx: Context) -> None:
    h = ctx.base.headers if ctx.base else {}
    hsts = h.get("strict-transport-security", "")
    csp = h.get("content-security-policy", "")
    if not hsts:
        ctx.finding(140, "medium", "missing HSTS", url=ctx.url,
                    remediation="Strict-Transport-Security: max-age=31536000; includeSubDomains; preload")
        ctx.finding(161, "medium", "ssl strip surface: http upgrade not enforced", url=ctx.url)
        ctx.finding(165, "low", "no preload directive", url=ctx.url)
    else:
        m = re.search(r"max-age=(\d+)", hsts)
        if m and int(m.group(1)) < 15_552_000:
            ctx.finding(141, "low", f"hsts max-age short: {m.group(1)}", url=ctx.url)
        if "preload" not in hsts:
            ctx.finding(165, "low", "hsts preload not declared", url=ctx.url)
    if not csp:
        ctx.finding(142, "medium", "missing CSP", url=ctx.url)
    else:
        low = csp.lower()
        if "upgrade-insecure-requests" in low and "script-src" not in low and "default-src" not in low:
            ctx.finding(143, "low", "csp only upgrades insecure requests", url=ctx.url)
        if "unsafe-inline" in low:
            ctx.finding(144, "medium", "csp allows unsafe-inline", url=ctx.url)
        if "unsafe-eval" in low:
            ctx.finding(145, "medium", "csp allows unsafe-eval", url=ctx.url)
        if re.search(r"script-src[^;]*\*", low):
            ctx.finding(146, "high", "csp script-src wildcard", url=ctx.url)
        if "base-uri" not in low:
            ctx.finding(148, "low", "csp without base-uri", url=ctx.url)
    if "jsonp" in ctx.html.lower():
        ctx.finding(147, "low", "jsonp present under csp; bypass candidate", confidence="tentative")
    if not h.get("x-frame-options") and "frame-ancestors" not in csp.lower():
        ctx.finding(149, "medium", "missing X-Frame-Options and frame-ancestors", url=ctx.url)
    if h.get("x-content-type-options", "").lower() != "nosniff":
        ctx.finding(150, "medium", "missing X-Content-Type-Options", url=ctx.url)
    if not h.get("referrer-policy"):
        ctx.finding(151, "low", "missing Referrer-Policy", url=ctx.url)
    if not h.get("permissions-policy"):
        ctx.finding(152, "low", "missing Permissions-Policy", url=ctx.url)
    if not h.get("cross-origin-opener-policy"):
        ctx.finding(153, "low", "missing COOP", url=ctx.url)
    if not h.get("cross-origin-resource-policy"):
        ctx.finding(154, "low", "missing CORP", url=ctx.url)
    if "upgrade-insecure-requests" not in csp.lower() and "http://" in ctx.html:
        ctx.finding(164, "low", "no upgrade-insecure-requests directive", url=ctx.url)
    if "http://" in ctx.html:
        _body = re.sub(r"<!DOCTYPE[^>]*>", "", ctx.html, flags=re.I | re.S)
        _body = re.sub(r"<!--.*?-->", "", _body, flags=re.S)
        for m in re.finditer(r"http://[^\"\'\s>]+", _body):
            ref = m.group(0)
            cid = 162 if any(ref.endswith(e) for e in (".js", ".css")) else 163
            ctx.finding(cid, "medium", f"mixed content reference: {ref[:80]}", url=ctx.url)
            break