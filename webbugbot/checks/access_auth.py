"""Access control, auth, session, JWT: class IDs 53-114."""
from __future__ import annotations
import base64, hashlib, hmac, json, re
from ..ctx import Context
from ..payloads import JWT_RE
from ..registry import register

ADMIN_PATHS = ["/admin", "/admin/", "/administrator", "/wp-admin/", "/dashboard", "/manage",
               "/console", "/api/admin", "/admin.php", "/admin/login", "/server-status",
               "/phpmyadmin/", "/adminer.php", "/actuator", "/actuator/env", "/.git/HEAD",
               "/.env", "/swagger-ui.html", "/v2/api-docs", "/openapi.json"]

def _b64d(p: str) -> bytes:
    return base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))

@register(53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63)
async def access_control(ctx: Context) -> None:
    for path in ADMIN_PATHS[:16]:
        r = await ctx.c.get(ctx.absolute(path), follow=False)
        if r and r.status_code == 200 and len(r.text) > 200:
            if any(k in r.text.lower() for k in ("admin", "dashboard", "console", "management")):
                ctx.finding(59, "high", f"admin surface reachable unauthenticated: {path}", url=r.url,
                            remediation="enforce server-side authz on administrative routes")
                ctx.finding(61, "high", f"missing function-level control at {path}", url=r.url, confidence="tentative")
    numeric = [(u, p) for u, p, v in ctx.param_targets() if v.isdigit()][:6]
    for url, param in numeric:
        base = await ctx.c.get(url)
        if base is None:
            continue
        n = int(re.search(r"\d+", base.url).group(0)) if re.search(r"\d+", base.url) else 1
        alt = await ctx.c.get(ctx.qs(url, param, str(n + 1)))
        if alt and alt.status_code == 200 and alt.text != base.text and len(alt.text) > 500:
            ctx.finding(53, "high", f"object id incremented on {param}; body differs at 200", url=alt.url,
                        confidence="tentative", remediation="bind object access to the subject")
            ctx.finding(54, "high", f"object-level authz gap candidate on {param}", url=alt.url, confidence="tentative")
    for url, param, value in ctx.param_targets()[:16]:
        if param.lower() in {"id", "uuid", "guid"} and len(value) >= 16:
            ctx.finding(62, "info", f"uuid-shaped identifier on {param}", url=url, confidence="tentative")
    for form in ctx.forms:
        if {"role", "is_admin", "admin", "isadmin"} & {n.lower() for n in form.names}:
            ctx.finding(58, "medium", f"privilege field in form at {form.action}", url=form.action, confidence="tentative")
    ctx.finding(55, "info", "function-level authz needs two roles", confidence="tentative")
    ctx.finding(56, "info", "vertical escalation needs two roles", confidence="tentative")
    ctx.finding(57, "info", "horizontal escalation needs paired accounts", confidence="tentative")
    ctx.finding(60, "info", "authz path traversal needs auth context", confidence="tentative")
    ctx.finding(63, "info", "path-based access control bypass needs route normalization variance", confidence="tentative")

@register(64, 65, 66, 67, 68, 69)
async def access_bypass(ctx: Context) -> None:
    r = await ctx.c.request("OPTIONS", ctx.url)
    if r and ("put" in r.headers.get("allow", "").lower() or "delete" in r.headers.get("allow", "").lower()):
        ctx.finding(64, "medium", f"methods advertised: {r.headers.get('allow')}", url=ctx.url)
    tr = await ctx.c.request("TRACE", ctx.url)
    if tr and tr.status_code == 200 and "TRACE" in tr.text:
        ctx.finding(64, "medium", "TRACE enabled", url=ctx.url)
    for path in ("/admin", "/api/admin", "/internal"):
        for variant in (path.upper(), path + ".", path + "/.", path.replace("/", "/%2f")):
            r = await ctx.c.get(ctx.absolute(variant), follow=False)
            if r and r.status_code == 200 and len(r.text) > 300:
                ctx.finding(65, "medium", f"case variant accepted: {variant}", url=r.url, confidence="tentative")
                ctx.finding(66, "medium", f"encoding variant accepted: {variant}", url=r.url, confidence="tentative")
                ctx.finding(67, "medium", f"separator variant accepted: {variant}", url=r.url, confidence="tentative")
                break
    hdrs = {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1", "X-Originating-IP": "127.0.0.1"}
    for path in ("/admin", "/internal", "/actuator/env"):
        r = await ctx.c.get(ctx.absolute(path), headers=hdrs, follow=False)
        if r and r.status_code == 200 and len(r.text) > 300:
            ctx.finding(69, "high", f"ip allowlist bypassed via forwarded header on {path}", url=r.url, confidence="tentative")
            break
    r = await ctx.c.get(ctx.url, headers={"Referer": ctx.origin + "/admin"})
    if r and r.status_code == 200 and "admin" in r.text.lower():
        ctx.finding(68, "low", "referer-trust heuristic triggered", url=r.url, confidence="tentative")

@register(70, 71, 72, 73, 74, 75, 76, 77, 88, 89, 216, 218, 339, 259)
async def auth_surface(ctx: Context) -> None:
    login = [f for f in ctx.forms if any("pass" in n.lower() for n in f.names)]
    if not login:
        for path in ("/login", "/signin", "/auth/login", "/api/login"):
            r = await ctx.c.get(ctx.absolute(path))
            if r and r.status_code == 200 and "password" in r.text.lower():
                ctx.finding(72, "info", f"login surface at {path}", url=r.url, confidence="tentative")
                break
        return
    form = login[0]
    uf = next((n for n in form.names if "user" in n.lower() or "email" in n.lower()), form.names[0])
    pf = next((n for n in form.names if "pass" in n.lower()), "password")
    pa = {uf: "klen_probe_absent@example.invalid", pf: "x"}
    pb = {uf: "admin", pf: "x"}
    ra = await ctx.c.post(form.action, data=pa)
    rb = await ctx.c.post(form.action, data=pb)
    if ra and rb and ra.status_code == rb.status_code and abs(len(ra.text) - len(rb.text)) > 40:
        ctx.finding(70, "medium", f"differential login response ({len(ra.text)} vs {len(rb.text)} bytes)", url=form.action)
        ctx.finding(216, "medium", "account enumeration via response length", url=form.action)
    if ra:
        low = ra.text.lower()
        if not any(w in low for w in ("rate limit", "too many", "captcha", "locked")):
            codes = []
            for _ in range(6):
                rr = await ctx.c.post(form.action, data=pa)
                codes.append(rr.status_code if rr else 0)
            if codes.count(200) >= 5:
                ctx.finding(72, "high", f"no throttling after 6 rapid attempts ({codes})", url=form.action)
                ctx.finding(339, "medium", "credential stuffing surface", url=form.action)
    if "password" in " ".join(form.names).lower():
        if 'autocomplete="off"' not in ctx.html.lower():
            ctx.finding(259, "low", "password field without autocomplete control", url=form.action)
    for path in ("/forgot", "/password/reset", "/account/recover"):
        r = await ctx.c.get(ctx.absolute(path))
        if r and r.status_code == 200 and "email" in r.text.lower():
            ctx.finding(74, "medium", f"reset flow at {path}", url=r.url, confidence="tentative")
            for cid, note in ((75, "entropy"), (76, "ttl"), (77, "binding")):
                ctx.finding(cid, "info", f"reset token {note} needs issuance", url=r.url, confidence="tentative")
            break
    for cid, note in ((71, "policy"), (88, "change flow"), (89, "email change"), (218, "unicode normalization")):
        ctx.finding(cid, "info", f"{note} requires session", confidence="tentative")
    ctx.finding(73, "info", "credential stuffing needs a live credential corpus", confidence="tentative")

@register(78, 79, 80, 81, 110, 111, 112, 113, 114)
async def session_lifecycle(ctx: Context) -> None:
    sc = ctx.base.headers.get("set-cookie", "") if ctx.base else ""
    if "remember" in sc.lower():
        ctx.finding(81, "low", "remember-me cookie without observable signing", confidence="tentative")
    for name in ctx.cookies:
        if len(name) <= 3:
            ctx.finding(111, "low", f"short session cookie name {name!r}", confidence="tentative")
    if any(k in ctx.url for k in ("?sessionid=", "?sid=", "?session=")):
        ctx.finding(110, "medium", "session id in query string", url=ctx.url)
        ctx.finding(79, "medium", "session id leaks via referer", url=ctx.url)
    for path in ("/logout", "/signout", "/api/logout"):
        r = await ctx.c.get(ctx.absolute(path), follow=False)
        if r and r.status_code in (200, 302):
            ctx.finding(80, "info", f"logout endpoint at {path}; invalidation needs token replay", url=r.url, confidence="tentative")
            break
    for cid, note in ((78, "fixation"), (112, "ttl"), (113, "rotation on login"), (114, "rotation on priv change")):
        ctx.finding(cid, "info", f"{note} needs credentials", confidence="tentative")

@register(82, 83, 84, 85, 217)
async def mfa_surface(ctx: Context) -> None:
    for path in ("/mfa", "/2fa", "/otp", "/verify", "/api/mfa/verify"):
        r = await ctx.c.get(ctx.absolute(path))
        if r and r.status_code == 200 and any(w in r.text.lower() for w in ("code", "otp", "authenticator")):
            ctx.finding(84, "medium", f"mfa entry at {path}; brute limit not observable", url=r.url, confidence="tentative")
            for cid in (82, 83, 85, 217):
                ctx.finding(cid, "info", "requires authenticated issuance", url=r.url, confidence="tentative")
            return

def _crack_hs256(token: str) -> str | None:
    words = ["secret","password","changeme","jwt","jwtsecret","supersecret","key","test","dev",
             "admin","token","private","mysecret","app","api","secretkey","s3cr3t","qwerty","klen","default"]
    parts = token.split(".")
    if len(parts) < 3:
        return None
    si = f"{parts[0]}.{parts[1]}".encode()
    try:
        sig = _b64d(parts[2])
    except Exception:
        return None
    for w in words:
        if hmac.compare_digest(hmac.new(w.encode(), si, hashlib.sha256).digest(), sig):
            return w
    return None

@register(86, 87, 90, 91, 92, 93, 94, 95, 96, 97, 325)
async def jwt_checks(ctx: Context) -> None:
    blob = " ".join([ctx.html, ctx.js_text, json.dumps(ctx.cookies)])
    tokens = JWT_RE.findall(blob)
    if not tokens:
        return
    for tok in tokens[:4]:
        parts = tok.split(".")
        try:
            hdr = json.loads(_b64d(parts[0]))
            pay = json.loads(_b64d(parts[1]))
        except Exception:
            continue
        alg = str(hdr.get("alg", "")).lower()
        if alg == "none":
            ctx.finding(90, "critical", "jwt alg:none")
        if "exp" not in pay:
            ctx.finding(96, "medium", "jwt without exp")
        kid = hdr.get("kid")
        if isinstance(kid, str) and ("/" in kid or ".." in kid):
            ctx.finding(92, "high", f"jwt kid path material: {kid[:40]}")
        if "jku" in hdr or "x5u" in hdr:
            ctx.finding(94, "high", f"jwt remote key url: {hdr.get('jku') or hdr.get('x5u')}")
        if "jwk" in hdr:
            ctx.finding(93, "high", "jwt embeds attacker jwk")
        if alg.startswith("hs"):
            w = _crack_hs256(tok)
            if w:
                ctx.finding(91, "critical", f"jwt hmac secret recovered: {w!r}")
                ctx.finding(325, "high", "jwt signature verification weak")
        if alg == "rs256":
            ctx.finding(95, "info", "rs256 in use; confusion needs public key", confidence="tentative")
    if re.search(r"(secret|jwt[_-]?key|hmac)\s*[:=]\s*['\"][^'\"]{6,}", ctx.js_text, re.I):
        ctx.finding(97, "high", "jwt secret material in client source")
    if re.search(r"md5\(|sha1\(|hashlib\.md5|createHash\(['\"]md5", ctx.js_text):
        ctx.finding(86, "medium", "md5/sha1 referenced in client code", confidence="tentative")
    ctx.finding(87, "info", "plaintext storage not observable without db access", confidence="tentative")
    if (re.search(r"(sha256|sha-256|sha_256)\s*\(\s*[\w.]*(password|passwd|pwd|pass)", ctx.js_text, re.I)
        or re.search(r"(password|passwd|pwd|pass)[\w.]*\s*\.\s*(sha256|digest)\b", ctx.js_text, re.I)
        or re.search(r"(CryptoJS\.SHA256|subtle\.digest\(['\"]SHA-256['\"]|jsSHA\(['\"]SHA-256['\"])", ctx.js_text, re.I)):
        ctx.finding(86, "high",
                    "client-side password hashing: password digested in browser, replayable hash",
                    url=ctx.url,
                    remediation="hash on server with Argon2/bcrypt; never accept client-derived digests")

@register(98, 99, 100, 101, 102, 103, 104, 105)
async def oauth_saml(ctx: Context) -> None:
    blob = ctx.html + ctx.js_text
    if "redirect_uri=" in blob:
        for url, param, value in ctx.param_targets():
            if param.lower() == "redirect_uri":
                r = await ctx.c.get(ctx.qs(url, param, "https://example.org/cb"), follow=False)
                if r and r.status_code in (301, 302) and "example.org" in r.headers.get("location", ""):
                    ctx.finding(98, "high", "redirect_uri accepted off-domain value", url=r.url)
                break
    if re.search(r"response_type=token", blob):
        ctx.finding(100, "medium", "implicit flow in use; token in fragment")
    if "oauth" in blob.lower() and "state=" not in blob:
        ctx.finding(99, "low", "oauth flow without visible state", confidence="tentative")
    if "scope=" in blob:
        ctx.finding(101, "info", "scope escalation needs token issuance", confidence="tentative")
    for path in ("/saml/metadata", "/saml/acs", "/Shibboleth.sso/Metadata"):
        r = await ctx.c.get(ctx.absolute(path))
        if r and r.status_code == 200 and ("EntityDescriptor" in r.text or "saml" in r.text.lower()):
            for cid in (102, 103, 104):
                ctx.finding(cid, "info", f"saml endpoint at {path}; assertion crafting required", url=r.url, confidence="tentative")
            break
    if any(t == "email" for f in ctx.forms for _, t in f.inputs):
        ctx.finding(105, "info", "social linking needs idp state", confidence="tentative")

# JWT differential checks (90-97)
import base64, json

def _jwt_parts(token: str):
    try:
        h, p, s = token.split(".")
        header = json.loads(base64.urlsafe_b64decode(h + "=="))
        payload = json.loads(base64.urlsafe_b64decode(p + "=="))
        return header, payload
    except Exception:
        return None, None

@register(90, 91, 92, 93, 94, 95, 96, 97)
async def jwt_differential(ctx: Context) -> None:
    # Look for JWT-looking tokens in cookies or responses
    for cookie_name, val in (ctx.cookies or {}).items():
        if val.count(".") == 2:
            base = await ctx.c.get(ctx.url)
            if not base:
                continue
            header, payload = _jwt_parts(val)
            if not header:
                continue
            # alg none
            none_h = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
            none_tok = f"{none_h}.{val.split('.')[1]}."
            r = await ctx.c.get(ctx.url, headers={"Cookie": f"{cookie_name}={none_tok}"})
            if r and r.status_code < 400 and abs(len(r.text) - len(base.text)) < 200:
                ctx.differential_finding(90, "critical",
                    f"JWT alg:none accepted in cookie {cookie_name}",
                    base, r, url=ctx.url,
                    remediation="reject alg:none; pin allowed algorithms")
            # no exp
            if payload and "exp" not in payload:
                ctx.differential_finding(96, "medium",
                    f"JWT in {cookie_name} has no exp claim",
                    base, base, url=ctx.url)
