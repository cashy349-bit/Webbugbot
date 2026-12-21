"""GraphQL introspection + mutation fuzzer and JWT none-alg / key-confusion probes."""
from __future__ import annotations
import json
import base64
from ..registry import register
from ..ctx import Context

@register(500)
async def graphql_introspection(ctx: Context) -> None:
    gql_urls = [u for u in ctx.links if "graphql" in u.lower()] or [ctx.url.rstrip("/") + "/graphql", ctx.url.rstrip("/") + "/api/graphql"]
    intro = {"query": "{__schema{types{name}}}"}
    for url in gql_urls[:5]:
        r = await ctx.c.post(url, json=intro)
        if r and r.status_code == 200 and "__schema" in (r.text or ""):
            ctx.finding(500, "high", "GraphQL introspection enabled", url=url, response=r.text[:500])
            # Light mutation fuzz
            mut = {"query": "mutation { __typename }"}
            rm = await ctx.c.post(url, json=mut)
            if rm and rm.status_code == 200:
                ctx.finding(501, "medium", "GraphQL mutation accepted", url=url)

@register(510)
async def jwt_none_alg(ctx: Context) -> None:
    # Probe common JWT locations
    for cookie in ctx.cookies or {}:
        if "." in cookie and cookie.count(".") == 2:
            parts = cookie.split(".")
            try:
                header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
                if header.get("alg", "").lower() in ("none", "nones"):
                    ctx.finding(510, "critical", "JWT none algorithm accepted", url=ctx.url)
            except Exception:
                pass
    # Key confusion stub
    ctx.finding(511, "info", "JWT key-confusion probe available (needs token)", confidence="tentative")
