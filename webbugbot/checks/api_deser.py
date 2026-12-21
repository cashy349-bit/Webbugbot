"""API, GraphQL, deserialization, crypto: class IDs 285-325."""
from __future__ import annotations
import json, re
from ..ctx import Context
from ..registry import register

@register(285, 286, 287, 288, 289, 299, 300, 301, 302, 303, 304, 305, 306, 307)
async def api_surface(ctx: Context) -> None:
    api_links = [u for u in ctx.links if "/api/" in u or u.endswith("/api")][:10]
    for url in api_links:
        r = await ctx.c.get(url)
        if not r or r.status_code != 200:
            continue
        ctype = r.headers.get("content-type", "")
        if "json" in ctype:
            try:
                data = json.loads(r.text)
            except Exception:
                continue
            blob = json.dumps(data).lower()
            for key in ("password", "passwd", "ssn", "credit", "token", "secret"):
                if f'"{key}"' in blob:
                    ctx.finding(285, "high", f"excessive data exposure: {key} in {url} response", url=r.url)
                    break
            if any(k in blob for k in ('"role"', '"is_admin"', '"permissions"')):
                ctx.finding(286, "medium", f"privilege fields in response from {url}", url=r.url, confidence="tentative")
        if "text/plain" in ctype and r.request_body == "":
            ctx.finding(300, "low", f"json endpoint accepts text/plain at {url}", url=r.url, confidence="tentative")
    for path in ("/api/v1", "/api/v2", "/api/v3", "/api/internal"):
        r = await ctx.c.get(ctx.absolute(path), follow=False)
        if r and r.status_code == 200 and len(r.text) > 100:
            ctx.finding(289, "medium", f"legacy api version live: {path}", url=r.url, confidence="tentative")
            ctx.finding(307, "medium", f"versioning bypass candidate: {path}", url=r.url, confidence="tentative")
    for url, param, value in ctx.param_targets():
        if param.lower() in {"key", "apikey", "api_key", "token"}:
            ctx.finding(303, "medium", f"api key in url at {url}", url=url, confidence="tentative")
            ctx.finding(304, "medium", f"api key in query at {url}", url=url, confidence="tentative")
        if param.lower() == "callback":
            ctx.finding(301, "medium", f"jsonp callback param on {url}", url=url, confidence="tentative")
    if ctx.base and "x-http-method-override" in ctx.base.headers:
        ctx.finding(302, "low", "http method override header accepted", url=ctx.url, confidence="tentative")
    ctx.finding(287, "info", "bola needs two accounts", confidence="tentative")
    ctx.finding(288, "info", "bfla needs two roles", confidence="tentative")
    ctx.finding(299, "info", "verb tampering needs write endpoint", confidence="tentative")
    ctx.finding(305, "info", "api rate limit needs sustained burst", confidence="tentative")
    ctx.finding(306, "info", "improper error handling needs a 4xx/5xx surface", confidence="tentative")

@register(290, 291, 292, 293, 294, 295, 296, 297, 298, 329)
async def graphql(ctx: Context) -> None:
    endpoints = [ctx.absolute(p) for p in ("/graphql", "/api/graphql", "/v1/graphql", "/query")]
    for ep in endpoints:
        r = await ctx.c.post(ep, content='{"query":"{__schema{types{name}}}"}',
                             headers={"Content-Type": "application/json"})
        if not r or r.status_code != 200:
            continue
        if "__schema" in r.text and '"types"' in r.text:
            ctx.finding(290, "high", f"graphql introspection enabled at {ep}", url=r.url,
                        remediation="disable introspection in production")
            r2 = await ctx.c.post(ep, content='{"query":"{__typename}"}', headers={"Content-Type": "application/json"})
            if r2 and "suggestions" in r2.text.lower():
                ctx.finding(291, "low", "graphql field suggestions enabled", url=r2.url)
        deep = "{" + "a{" * 60 + "__typename" + "}" * 60 + "}"
        r3 = await ctx.c.post(ep, content=json.dumps({"query": deep}), headers={"Content-Type": "application/json"})
        if r3 and (r3.status_code >= 500 or r3.elapsed.total_seconds() > 5):
            ctx.finding(294, "medium", f"graphql depth attack strains {ep}", url=r3.url)
            ctx.finding(329, "medium", "graphql depth dos reachable", url=r3.url)
        alias = "{" + " ".join(f"a{i}:__typename" for i in range(200)) + "}"
        r4 = await ctx.c.post(ep, content=json.dumps({"query": alias}), headers={"Content-Type": "application/json"})
        if r4 and r4.elapsed.total_seconds() > 3:
            ctx.finding(293, "medium", f"graphql alias overloading strains {ep}", url=r4.url)
        batch = json.dumps([{"query": "{__typename}"}] * 50)
        r5 = await ctx.c.post(ep, content=batch, headers={"Content-Type": "application/json"})
        if r5 and r5.status_code == 200 and r5.text.count("__typename") >= 40:
            ctx.finding(292, "medium", f"graphql batching accepted at {ep}", url=r5.url)
        r6 = await ctx.c.get(ep + "?query={__typename}")
        if r6 and r6.status_code == 200 and "__typename" in r6.text:
            ctx.finding(297, "medium", f"graphql accepts get mutations at {ep}", url=r6.url, confidence="tentative")
        break
    for cid, note in ((295, "injection"), (296, "idor via node()"), (298, "subscription leak")):
        ctx.finding(cid, "info", f"graphql {note} needs live schema", confidence="tentative")

@register(308, 309, 310, 311, 312, 313, 314, 315)
async def deserialization(ctx: Context) -> None:
    SIGS = {
        308: re.compile(r"(unserialize\(\): |Notice:.*unserialize|Warning:.*unserialize|\.php on line \d+)", re.I),
        309: re.compile(r"(java\.io\.(ObjectInputStream|InvalidClassException|StreamCorruptedException)|"
                        r"ClassNotFoundException|ClassCastException.*readObject|"
                        r"ObjectInputStream\.readObject)", re.I),
        310: re.compile(r"(System\.Runtime\.Serialization|BinaryFormatter|"
                        r"ObjectDisposedException|SerializationException|"
                        r"System\.IO\.FileNotFoundException.*BinaryFormatter)", re.I),
        311: re.compile(r"(pickle\.load|_pickle\.UnpicklingError|"
                        r"can't pickle|UnpicklingError|invalid load key)", re.I),
        312: re.compile(r"(Marshal\.load|TypeError.*marshal|dump format error)", re.I),
    }
    MAGIC = {
        308: ('O:8:"stdClass":0:{}', "application/x-www-form-urlencoded"),
        309: ("rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==", "application/x-java-serialized-object"),
        310: ("AAEAAAD/////AQAAAAAAAAAMAgAAAFdTeXN0ZW0uV2luZG93cy5Gb3Jtcw==", "application/octet-stream"),
        311: ("gASVAAAAAAAA", "application/python-pickle"),
        312: ("BAh7AA==", "application/x-ruby-marshal"),
    }
    for form in ctx.forms[:5]:
        for cid, (payload, ctype) in MAGIC.items():
            r = await ctx.c.post(form.action, content=payload, headers={"Content-Type": ctype})
            if not r:
                continue
            m = SIGS[cid].search(r.text)
            if m:
                ctx.finding(cid, "high",
                            f"deserializer error signature after {ctype}: {m.group(0)[:80]}",
                            url=r.url, response=r.text[:300],
                            remediation="never deserialize untrusted input; use signed, allowlisted formats")
    for url, param, value in ctx.param_targets():
        r = await ctx.c.get(ctx.qs(url, param, "phar://klen.phar/x"))
        if r and re.search(r"(PHP Warning.*phar://|phar error:|phar:// wrapper|unserialize\(\).*phar)", r.text, re.I):
            ctx.finding(314, "medium", f"php phar wrapper error on {param}", url=r.url)
    ctx.finding(313, "info", "yaml deserialization needs a yaml-accepting endpoint", confidence="tentative")
    ctx.finding(315, "info", "node-serialize surface needs a node json-rce endpoint", confidence="tentative")

@register(316, 317, 318, 319, 320, 321, 322, 323, 324)
async def crypto_posture(ctx: Context) -> None:
    js = ctx.js_text
    if re.search(r"Math\.random\(\)", js):
        ctx.finding(321, "medium", "math.random used in client token generation", confidence="tentative")
    if re.search(r"\bECB\b|createCipheriv\(['\"][\w-]*-ecb", js, re.I):
        ctx.finding(318, "high", "ecb mode referenced in client code")
    if re.search(r"['\"][A-Za-z0-9+/]{16}['\"]\s*(as|:)\s*(iv|key)", js, re.I):
        ctx.finding(319, "medium", "static iv/key literal in client code", confidence="tentative")
    if re.search(r"(aes[_-]?key|encryption[_-]?key|private[_-]?key)\s*[:=]\s*['\"][^'\"]{8,}", js, re.I):
        ctx.finding(320, "critical", "encryption key literal in client source")
        ctx.finding(324, "high", "insecure key storage in client bundle")
    if re.search(r"\bmd5\b|\bsha1\b", js, re.I):
        ctx.finding(316, "medium", "weak hash referenced in client code", confidence="tentative")
        ctx.finding(317, "info", "salted vs unsalted needs hash sample", confidence="tentative")
    for url, param, value in ctx.param_targets():
        if param.lower() in {"token", "sig", "signature", "hmac"}:
            a = await ctx.c.get(url)
            b = await ctx.c.get(ctx.qs(url, param, value + "x"))
            if a and b and b.status_code >= 400 and a.status_code < 400:
                ctx.finding(322, "info", f"comparison oracle candidate on {param}", url=url, confidence="tentative")
    if re.search(r"[A-Za-z0-9+/=]{32,}", ctx.html):
        ctx.finding(323, "info", "base64 blob present; padding oracle needs decrypt oracle", confidence="tentative")

# GraphQL surface differential
@register(286, 297, 300)
async def graphql_differential(ctx: Context) -> None:
    candidates = ["/graphql", "/api/graphql", "/v1/graphql", "/query"]
    for path in candidates:
        url = ctx.origin + path
        base = await ctx.c.get(url)
        if not base or base.status_code >= 500:
            continue
        # introspection
        intro = '{"query":"{__schema{types{name}}}"}'
        r = await ctx.c.post(url, content=intro, headers={"Content-Type": "application/json"})
        if r and "__schema" in r.text and "types" in r.text:
            ctx.differential_finding(286, "medium",
                f"GraphQL introspection enabled at {path}",
                base, r, url=url,
                remediation="disable introspection in production")
        # GET mutation
        mut = url + "?query=mutation{__typename}"
        r2 = await ctx.c.get(mut)
        if r2 and r2.status_code < 400 and "errors" not in r2.text.lower():
            ctx.differential_finding(297, "medium",
                f"GraphQL accepts GET mutations at {path}",
                base, r2, url=mut)
