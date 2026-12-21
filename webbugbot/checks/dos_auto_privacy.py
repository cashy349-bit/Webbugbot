"""DoS, automation, privacy: class IDs 326-352."""
from __future__ import annotations
import re
from ..ctx import Context
from ..registry import register

@register(326, 327, 328, 330, 331, 332)
async def dos(ctx: Context) -> None:
    base = ctx.base
    if base is None:
        return
    big = await ctx.c.post(ctx.url, content=b"A" * 2_000_000, headers={"Content-Type": "application/octet-stream"})
    if big and big.status_code >= 500:
        ctx.finding(331, "medium", "large payload triggered 5xx", url=ctx.url)
    slow = (f"GET / HTTP/1.1\r\nHost: {ctx.host}\r\nX-Slow: " + "a" * 8000 + "\r\n")
    text, el = await ctx.c.raw(ctx.host, ctx.port, slow.encode(), ctx.scheme == "https", timeout=12)
    if el > 9 and not text:
        ctx.finding(330, "medium", "slow header handling: no timeout response in 12s", url=ctx.origin)
    ctx.finding(327, "info", "billion laughs needs xml endpoint", confidence="tentative")
    ctx.finding(328, "info", "zip bomb needs archive upload", confidence="tentative")
    ctx.finding(332, "info", "hash collision needs hash-table surface", confidence="tentative")

@register(333, 334, 335, 336, 337, 338, 339, 340)
async def automation(ctx: Context) -> None:
    codes = []
    for _ in range(10):
        r = await ctx.c.get(ctx.url)
        codes.append(r.status_code if r else 0)
    if codes.count(200) >= 9:
        ctx.finding(335, "medium", "no rate limit on repeated identical requests", url=ctx.url)
        ctx.finding(333, "low", "scrape-friendly: no anti-automation response", url=ctx.url)
    bypass = 0
    for hdr in ({"X-Forwarded-For": "10.0.0.1"}, {"X-Real-IP": "10.0.0.2"}):
        r = await ctx.c.get(ctx.url, headers=hdr)
        if r and r.status_code == 200:
            bypass += 1
    if bypass == 2:
        ctx.finding(336, "info", "forwarded-ip headers accepted; limit bypass needs throttle observation", confidence="tentative")
    r = await ctx.c.get(ctx.absolute("/API"))
    if r and r.status_code == 200:
        ctx.finding(337, "low", "case-variant path resolves; limit keying bypass candidate", url=r.url, confidence="tentative")
    if "captcha" in ctx.html.lower() or "recaptcha" in ctx.html.lower():
        ctx.finding(334, "low", "captcha present; bypass requires solving service", confidence="tentative")
    ctx.finding(338, "info", "unicode limit bypass needs normalization test", confidence="tentative")
    ctx.finding(340, "info", "pagination scraping needs bounded page walk", confidence="tentative")

@register(341, 342, 343, 344, 345, 346, 347, 348, 349, 350, 351)
async def privacy(ctx: Context) -> None:
    email_re = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
    if email_re.search(ctx.html):
        ctx.finding(342, "low", "email address in html", url=ctx.url)
    if re.search(r"\b\d{3}-\d{2}-\d{4}\b", ctx.html):
        ctx.finding(341, "high", "ssn-shaped value in response", url=ctx.url, confidence="tentative")
    for url, param, value in ctx.param_targets():
        if email_re.fullmatch(value) or re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            ctx.finding(344, "medium", f"pii-shaped value in url param {param}", url=url, confidence="tentative")
    if "fonts.googleapis.com" in ctx.html or "fonts.gstatic.com" in ctx.html:
        ctx.finding(348, "low", "third-party font cdn leaks visitor ip", url=ctx.url)
    trackers = ("google-analytics", "googletagmanager", "facebook.net", "hotjar", "fullstory", "mixpanel")
    for t in trackers:
        if t in ctx.html:
            ctx.finding(347, "medium", f"tracker loaded without gating: {t}", url=ctx.url)
            if t in ("hotjar", "fullstory"):
                ctx.finding(351, "medium", f"session recording vendor present: {t}", url=ctx.url)
            break
    if "cookie" not in ctx.html.lower() and re.search(r"(analytics|gtag|track)", ctx.html, re.I):
        ctx.finding(349, "medium", "tracking present without consent surface", url=ctx.url)
    for path in ("/account/delete", "/api/account/delete", "/gdpr/delete"):
        r = await ctx.c.request("DELETE", ctx.absolute(path))
        if r and r.status_code < 500 and r.status_code != 404:
            ctx.finding(345, "info", f"deletion endpoint responds at {path}", url=r.url, confidence="tentative")
            break
    ctx.finding(343, "info", "log pii needs log surface", confidence="tentative")
    ctx.finding(346, "info", "retention policy needs policy document", confidence="tentative")
    ctx.finding(350, "info", "geolocation needs permission prompt", confidence="tentative")
