"""Lightweight stored XSS / DOM confirmation via response markers.
Full headless (Playwright) can be swapped in later; this keeps the dep surface small.
"""
from __future__ import annotations

async def confirm_xss(ctx, url: str, marker: str) -> bool:
    r = await ctx.c.get(url)
    if r and marker in (r.text or ""):
        ctx.finding(109, "high", f"stored XSS reflected on re-fetch: {marker}", url=url)
        return True
    return False
