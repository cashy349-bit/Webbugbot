"""File handling and business logic: class IDs 184-220."""
from __future__ import annotations
import re
from ..ctx import Context
from ..registry import register

@register(184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 198)
async def file_upload(ctx: Context) -> None:
    upload = [f for f in ctx.forms if "multipart" in ctx.html.lower() and any("file" in n.lower() for n in f.names)]
    if not upload:
        for path in ("/upload", "/api/upload", "/files"):
            r = await ctx.c.request("OPTIONS", ctx.absolute(path))
            if r and ("put" in r.headers.get("allow", "").lower() or "post" in r.headers.get("allow", "").lower()):
                ctx.finding(184, "info", f"upload-capable endpoint at {path}", url=r.url, confidence="tentative")
                break
        return
    form = upload[0]
    probe = b"<?php echo 'kln'; ?>"
    for name, ext in (("shell.php", 184), ("shell.php.jpg", 185), ("shell.pHp", 185), ("shell.svg", 191), ("shell.html", 192)):
        files = {"file": (name, probe, "image/jpeg" if ext in (185, 186, 187) else "application/octet-stream")}
        data = {n: "x" for n in form.names if n != "file"}
        r = await ctx.c.post(form.action, files=files, data=data)
        if r and r.status_code in (200, 201) and ("kln" in r.text or name in r.text):
            ctx.finding(ext, "high", f"upload accepted {name}", url=r.url, response=r.text[:300])
            if ext == 184:
                ctx.finding(198, "high", "server-side write primitive on upload path", url=r.url)
    ctx.finding(186, "info", "mime enforcement needs response inspection", confidence="tentative")
    ctx.finding(187, "info", "magic byte enforcement needs polyglot run", confidence="tentative")
    for param in ("filename", "name", "path"):
        for url, p, v in ctx.param_targets():
            if p == param:
                r = await ctx.c.get(ctx.qs(url, p, "../../../../tmp/klen.txt"))
                if r and r.status_code == 200:
                    ctx.finding(188, "high", f"path traversal in upload param {p}", url=r.url, confidence="tentative")
                    ctx.finding(189, "medium", "filename injection candidate", url=r.url, confidence="tentative")
                break
    ctx.finding(190, "info", "null byte upload needs php <5.3.4 target", confidence="tentative")
    ctx.finding(193, "info", "zip slip needs archive upload acceptance", confidence="tentative")
    ctx.finding(194, "info", "zip bomb needs archive upload acceptance", confidence="tentative")
    ctx.finding(195, "info", "imagetragick needs image pipeline confirmation", confidence="tentative")
    ctx.finding(196, "info", "pdf.js surface needs pdf render endpoint", confidence="tentative")

@register(200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 219, 220, 399, 400)
async def logic(ctx: Context) -> None:
    for url, param, value in ctx.param_targets()[:16]:
        low = param.lower()
        if low in {"price", "amount", "cost", "total", "qty", "quantity", "count"}:
            base = await ctx.c.get(url)
            if value.isdigit():
                r = await ctx.c.get(ctx.qs(url, param, "-1"))
                if r and r.status_code == 200 and base and r.text != base.text:
                    cid = 204 if "price" in low or "amount" in low else 205
                    ctx.finding(cid, "high", f"negative {param} accepted with body change", url=r.url, confidence="tentative")
            if "." in value or low in {"price", "amount"}:
                r = await ctx.c.get(ctx.qs(url, param, "0.01"))
                if r and r.status_code == 200:
                    ctx.finding(206, "medium", f"decimal precision on {param}; currency confusion", url=r.url, confidence="tentative")
        if low in {"coupon", "promo", "discount", "voucher"}:
            ctx.finding(207, "info", f"promo param {param}; stacking needs redemption flow", url=url, confidence="tentative")
            ctx.finding(201, "info", "coupon race needs concurrent redemption", url=url, confidence="tentative")
        if low in {"status", "state", "paid", "confirmed"}:
            ctx.finding(209, "info", f"state param {param} exposed", url=url, confidence="tentative")
        if low in {"ref", "referral", "invite"}:
            ctx.finding(213, "info", f"referral param {param}; self-credit needs account", url=url, confidence="tentative")
    ctx.finding(202, "info", "withdraw race needs transactional flow", confidence="tentative")
    ctx.finding(203, "info", "registration race needs account creation", confidence="tentative")
    ctx.finding(208, "info", "payment bypass needs checkout flow", confidence="tentative")
    ctx.finding(210, "info", "refund abuse needs order state", confidence="tentative")
    ctx.finding(211, "info", "workflow bypass needs multi-step state", confidence="tentative")
    ctx.finding(212, "info", "trial reset needs account lifecycle", confidence="tentative")
    ctx.finding(214, "info", "rating manipulation needs voting endpoint", confidence="tentative")
    ctx.finding(215, "info", "inventory bypass needs stock state", confidence="tentative")
    ctx.finding(219, "info", "toctou needs concurrent state change", confidence="tentative")
    ctx.finding(399, "info", "generic race needs concurrency harness", confidence="tentative")
    ctx.finding(400, "info", "toctou check-use gap needs timed mutation", confidence="tentative")
    ctx.finding(220, "info", "anti-automation posture needs interaction test", confidence="tentative")
    ctx.finding(200, "info", "file download idor needs an id-param download endpoint", confidence="tentative")
