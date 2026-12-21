from __future__ import annotations

"""TLS and request handling: class IDs 155-183."""
import socket, ssl
from ..ctx import Context
from ..registry import register

@register(155, 156, 157, 158, 159, 160, 352)
async def tls_posture(ctx: Context) -> None:
    if ctx.port not in (443, 8443) and ctx.scheme != "https":
        return
    try:
        ctx_ssl = ssl.create_default_context()
        ctx_ssl.check_hostname = True
        ctx_ssl.verify_mode = ssl.CERT_REQUIRED
        with socket.create_connection((ctx.host, ctx.port), timeout=8) as s:
            with ctx_ssl.wrap_socket(s, server_hostname=ctx.host) as ss:
                cert = ss.getpeercert()
                proto = ss.version()
                cipher = ss.cipher()
        if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
            ctx.finding(155, "high", f"weak protocol negotiated: {proto}", url=ctx.origin)
        if cipher and any(w in cipher[0] for w in ("RC4", "DES", "3DES", "NULL", "MD5")):
            ctx.finding(156, "high", f"weak cipher suite: {cipher[0]}", url=ctx.origin)
        sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        if len(sans) > 4:
            ctx.finding(352, "info", f"cert san inventory: {', '.join(sans[:8])}", url=ctx.origin)
    except ssl.SSLCertVerificationError as exc:
        msg = str(exc).lower()
        if "expired" in msg:
            ctx.finding(157, "high", "tls certificate expired", url=ctx.origin)
        elif "hostname" in msg or "match" in msg:
            ctx.finding(158, "high", "tls certificate host mismatch", url=ctx.origin)
        elif "self" in msg or "unable to get local issuer" in msg:
            ctx.finding(159, "high", "self-signed or untrusted certificate", url=ctx.origin)
        elif "chain" in msg:
            ctx.finding(160, "medium", "incomplete certificate chain", url=ctx.origin)
    except (ssl.SSLError, socket.timeout, OSError):
        pass

@register(166, 167, 168, 169, 178, 179, 180, 181)
async def smuggling(ctx: Context) -> None:
    tls = ctx.scheme == "https"
    host = ctx.host
    base = f"GET / HTTP/1.1\r\nHost: {host}\r\n"
    clte = (base + "Content-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nX")
    tecl = (base + "Transfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n5c\r\nGPOST / HTTP/1.1\r\n\r\n0\r\n\r\n")
    tete = (base + "Transfer-Encoding: chunked\r\nTransfer-Encoding: x\r\n\r\n0\r\n\r\n")
    for payload, cid in ((clte, 166), (tecl, 167), (tete, 168)):
        text, _ = await ctx.c.raw(host, ctx.port, payload.encode(), tls)
        if text.count("HTTP/1.") > 1:
            ctx.finding(cid, "high", "duplicate response indicates desync surface", url=ctx.origin, response=text[:400])
            break
    split = f"GET / HTTP/1.1\r\nHost: {host}\r\nX-A: b\r\n\r\nGET /admin HTTP/1.1\r\nHost: {host}\r\n\r\n"
    text, _ = await ctx.c.raw(host, ctx.port, split.encode(), tls)
    if text.count("HTTP/1.") > 1:
        ctx.finding(169, "medium", "request splitting: two responses from one stream", url=ctx.origin)
    h2 = (f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade, HTTP2-Settings\r\n"
          f"Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n")
    text, _ = await ctx.c.raw(host, ctx.port, h2.encode(), tls)
    if "HTTP/1.1 101" in text:
        ctx.finding(181, "medium", "h2c upgrade accepted", url=ctx.origin)
    ctx.finding(178, "info", "http/2 smuggling needs h2 framing", confidence="tentative")
    ctx.finding(179, "info", "hpack bomb needs h2 framing", confidence="tentative")
    ctx.finding(180, "info", "http/2 downgrade needs h2 origin", confidence="tentative")

@register(170, 171, 172, 173, 174, 175, 176, 177, 182, 183)
async def host_cache(ctx: Context) -> None:
    for hdr in ("Host", "X-Forwarded-Host", "X-Host", "X-Forwarded-Server"):
        token = "klen-" + hdr.lower().replace("-", "")
        r = await ctx.c.get(ctx.url, headers={hdr: f"{token}.example.org"})
        if r and token in r.text:
            cid = 173 if hdr != "Host" else 170
            ctx.finding(cid, "high", f"{hdr} reflected in response body", url=r.url, confidence="tentative")
            ctx.finding(172 if hdr != "Host" else 171, "info",
                        f"{hdr} influence on cached or reset responses needs confirmation", url=r.url, confidence="tentative")
    r = await ctx.c.get(ctx.url, headers={"X-Forwarded-For": "127.0.0.1"})
    if r and r.status_code == 200:
        ctx.finding(174, "info", "X-Forwarded-For accepted without observable trust boundary", confidence="tentative")
    for suffix in (".css", ".js", ".jpg"):
        dec = ctx.url.rstrip("/") + "/account" + suffix
        r = await ctx.c.get(dec, follow=False)
        if not r or r.status_code != 200 or "text/html" not in r.headers.get("content-type", ""):
            continue
        cache_sig = any(r.headers.get(k) for k in (
            "cf-cache-status", "x-cache", "x-cache-hit", "age", "x-varnish", "x-fastly-request-id"))
        cache_control = r.headers.get("cache-control", "").lower()
        cacheable = "public" in cache_control or "max-age" in cache_control
        r2 = await ctx.c.get(dec, follow=False)
        hit = r2 and r2.headers.get("cf-cache-status", "").upper() == "HIT"
        if cache_sig and cacheable:
            ctx.finding(177, "high",
                        f"web cache deception: html served at {suffix}, cached"
                        + (" (HIT on second request)" if hit else ""),
                        url=dec, response=r.text[:300],
                        remediation="cache key must include full path or deny non-canonical suffixes")
        break
    ctx.finding(175, "info", "unkeyed header caching needs cache observation", confidence="tentative")
    ctx.finding(176, "info", "cookie-key cache poison needs cache observation", confidence="tentative")
    ws_scheme = "wss" if ctx.scheme == "https" else "ws"
    payload = (f"GET / HTTP/1.1\r\nHost: {ctx.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: a2xlbmtleQ==\r\nSec-WebSocket-Version: 13\r\n"
               f"Origin: https://example.org\r\n\r\n")
    text, _ = await ctx.c.raw(ctx.host, ctx.port, payload.encode(), ctx.scheme == "https")
    if "101" in text:
        ctx.finding(182, "medium", f"websocket upgrade accepted with foreign origin ({ws_scheme})", url=ctx.origin)
        ctx.finding(183, "info", "websocket smuggling needs tunnel framing", confidence="tentative")

def _safe_decode(x, *args, **kwargs):
    return x.decode(*args, **kwargs) if isinstance(x, bytes) else str(x)

# Host-header / cache differential
@register(174, 175, 176)
async def host_header_differential(ctx: Context) -> None:
    base = await ctx.c.get(ctx.url)
    if not base:
        return
    spoofed = "evil.example"
    for hdr in ("X-Forwarded-Host", "X-Original-URL", "X-Rewrite-URL", "Host"):
        r = await ctx.c.get(ctx.url, headers={hdr: spoofed})
        if not r:
            continue
        if spoofed in r.text or (r.headers.get("location") or "").find(spoofed) != -1:
            ctx.differential_finding(174, "high",
                f"{hdr} reflected or influenced redirect",
                base, r, url=ctx.url,
                remediation="ignore client-supplied host headers for routing")
