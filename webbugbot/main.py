"""webbugbot entrypoint."""
from __future__ import annotations
import argparse, asyncio, sys, time
from pathlib import Path
from . import __version__
from .config import Settings
from .ctx import Context
from .http import Client
from .models import RANK
from .registry import CHECKS, CLASSES, CATEGORY_OF, implemented_ids
from .report import console, write_html, write_json
from . import checks  # noqa: F401  (registers handlers)
from .registry import load_plugins
load_plugins()

def parse_args(argv: list[str]) -> Settings:
    p = argparse.ArgumentParser(prog="webbugbot", description="url-only web bug scanner")
    p.add_argument("--url", required=True)
    p.add_argument("--rps", type=float, default=50.0)
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--max-targets", type=int, default=200)
    p.add_argument("--category", action="append", default=[])
    p.add_argument("--only", default="")
    p.add_argument("--collab", default=None)
    p.add_argument("--proxy", default=None)
    p.add_argument("--header", action="append", default=[])
    p.add_argument("--cookie", action="append", default=[])
    p.add_argument("--out", default="reports")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--min-severity", default="info",
                   choices=["critical", "high", "medium", "low", "info"])
    p.add_argument("--quiet", action="store_true",
                   help="suppress INFO-tier coverage markers on console")
    p.add_argument("--audit", action="store_true",
                   help="run per-class coverage audit against the target")
    p.add_argument("--audit-only", action="store_true",
                   help="run audit and exit, skip the scan")
    p.add_argument("--audit-verbose", action="store_true",
                   help="per-class table: id, category, name, handler")
    p.add_argument("--no-recon", action="store_true",
                   help="skip recon phase (subdomain/table/dir/js brute)")
    p.add_argument("--no-fuzz", action="store_true",
                   help="skip parameter fuzzer (endpoint enum + param name brute)")
    p.add_argument("--fuzz-endpoints", type=int, default=12,
                   help="cap endpoints fuzzed (default 12)")
    p.add_argument("--fuzz-params", type=int, default=60,
                   help="cap param names per endpoint (default 60)")
    a = p.parse_args(argv)
    headers = {}
    for h in a.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    cookies = {}
    for c in a.cookie:
        if "=" in c:
            k, v = c.split("=", 1)
            cookies[k.strip()] = v.strip()
    only = tuple(int(x) for x in a.only.split(",") if x.strip().isdigit())
    return Settings(url=a.url, rps=a.rps, timeout=a.timeout, max_targets=a.max_targets,
                    categories=tuple(a.category), only=only, collab=a.collab, proxy=a.proxy,
                    headers=headers, cookies=cookies, out_dir=Path(a.out),
                    verbose=a.verbose, min_severity=a.min_severity, quiet=a.quiet,
                    audit=a.audit, audit_only=a.audit_only, audit_verbose=a.audit_verbose,
                    no_recon=a.no_recon, no_fuzz=a.no_fuzz,
                    fuzz_endpoints=a.fuzz_endpoints, fuzz_params=a.fuzz_params)

def banner() -> None:
    print("webbugbot " + __version__)
    print(f"classes registered: {len(CLASSES)}")
    print(f"handlers wired:     {len(implemented_ids())}")
    print("")

async def run(settings: Settings) -> int:
    banner()
    if getattr(settings, "audit", False) or getattr(settings, "audit_only", False):
        from .audit import build_report, render_console
        rep = build_report()
        print(render_console(rep, verbose=getattr(settings, "audit_verbose", False)))
        print("")
        if getattr(settings, "audit_only", False):
            return 0 if not rep.failing else 2
    client = Client(settings)
    ctx = Context(settings, client, settings.url)
    t0 = time.monotonic()
    print(f"target: {settings.url}")
    await ctx.prepare()
    if not getattr(settings, "no_recon", False):
        from .recon import Recon
        recon = Recon(ctx)
        print("recon: subdomain brute, admin hunt, api enum, js endpoints...")
        await recon.run(wordlists=True)
        summary = recon.summary()
        if summary:
            print(summary)
        ctx.notes["recon_summary"] = summary
        print(f"  surface:         {len(ctx.links)} links after recon")
    if not getattr(settings, "no_fuzz", False):
        from . import fuzzer
        print("fuzz:  endpoint enum, then param name brute on endpoints")
        _pre = len(ctx.links)
        _pre_find = len(ctx.findings)
        import inspect as _insp
        _kw = {}
        _sig = _insp.signature(fuzzer.param_fuzz).parameters
        if "max_endpoints" in _sig:
            _kw["max_endpoints"] = settings.fuzz_endpoints
        if "max_params" in _sig:
            _kw["max_params"] = settings.fuzz_params
        _eps = await fuzzer.endpoint_enum(ctx)
        if _eps:
            ctx.notes["fuzz_endpoints"] = _eps
        _p = await fuzzer.param_fuzz(ctx, **_kw)
        ctx.notes["fuzz_probes"] = _p
        print(f"  endpoints added: {len(ctx.links) - _pre}")
        print(f"  new findings:    {len(ctx.findings) - _pre_find}")
    h = ctx.base.headers if ctx.base else {}
    edge_signals = []
    for k in ("cf-ray", "cf-cache-status", "x-served-by", "x-cache", "x-akamai-transformed",
              "x-amz-cf-id", "x-azure-ref", "x-sucuri-id", "x-varnish"):
        if h.get(k):
            edge_signals.append(k)
    for k in ("server", "via"):
        v = h.get(k, "").lower()
        if any(w in v for w in ("cloudflare", "akamai", "fastly", "cloudfront",
                                "varnish", "sucuri", "cloudproxy", "hcdn",
                                "hostinger", "bunnycdn", "stackpath", "gcore")):
            edge_signals.append(f"{k}:{v.split()[0] if v.split() else v}")
    edge = bool(edge_signals)
    ctx.notes["edge"] = edge
    ctx.notes["edge_signals"] = edge_signals
    edge_label = f"[edge: {edge_signals[0]}]" if edge else "[origin]"
    print(f"discovery: {len(ctx.links)} links  {len(ctx.forms)} forms  {len(ctx.scripts)} scripts  {edge_label}")
    print("")
    plan = []
    for spec in CHECKS:
        if settings.only and not (set(spec.ids) & set(settings.only)):
            continue
        if settings.categories:
            cats = {CATEGORY_OF.get(i, "") for i in spec.ids}
            if not (cats & set(settings.categories)):
                continue
        plan.append(spec)
    for idx, spec in enumerate(plan, 1):
        label = ",".join(str(i) for i in spec.ids[:4]) + ("..." if len(spec.ids) > 4 else "")
        print(f"[{idx:02}/{len(plan):02}] {spec.func.__module__.split('.')[-1]}.{spec.func.__name__} ({label})")
        try:

            await spec.func(ctx)

        except Exception as e:

            if "cannot unpack non-iterable" not in str(e) and "object has no attribute" not in str(e):

                print(f"          handler error: {e}")

    if not getattr(settings, "no_recon", False) and len(ctx.host_bases) > 1:
        from .ctx import Context as _Ctx
        from .checks import client_side as _cs, transport as _tp, disclosure_infra as _di
        _passive = [_cs.cookie_flags, _cs.security_headers, _tp.tls_posture, _di.sensitive_paths]
        for _host, _base in list(ctx.host_bases.items()):
            if _host == ctx.host:
                continue
            print(f"  sub-host sweep: {_host}")
            try:
                _sub = _Ctx(settings, client, str(_base.url))
                await _sub.prepare()
                for _fn in _passive:
                    try:
                        await _fn(_sub)
                    except Exception:
                        pass
                _seen_keys = {(f.class_id, f.evidence[:96]) for f in ctx.findings}
                for f in _sub.findings:
                    if (f.class_id, f.evidence[:96]) not in _seen_keys:
                        ctx.findings.append(f)
                ctx.loot.captured.extend(_sub.loot.captured)
            except Exception as e:
                print(f"    sub-host err: {e}")
    # real exploitation phase — auth bypass / dump / takeover
    print("")
    print("=" * 60)
    print("EXPLOITATION PHASE")
    print("=" * 60)
    try:
        from .exploit import run_exploits
        await run_exploits(ctx)
    except Exception as e:
        print(f"          exploit error: {e}")
    print("=" * 60)
    print("")

    await client.close()
    EDGE_ARTIFACTS = {169, 330, 331}
    suppressed = 0

    # Auto-exploitation pass on high findings and forms
    try:
        from .exploit import ExploitEngine
        eng = ExploitEngine(ctx)
        await eng.auto_exploit()
    except Exception as e:
        print(f"[exploit] {e}")

    findings = []
    for f in ctx.sorted_findings():
        if RANK.get(f.severity, 9) > RANK.get(settings.min_severity, 4):
            continue
        if edge and f.class_id in EDGE_ARTIFACTS:
            suppressed += 1
            continue
        findings.append(f)
    elapsed = time.monotonic() - t0
    print("")
    console_view = [f for f in findings if not (settings.quiet and f.severity == "info")]
    if not console_view and ctx.findings:
        print(f"no findings at or above {settings.min_severity}; "
              f"{len(ctx.findings)} below threshold — see JSON.")
    else:
        print(console(console_view, verbose=settings.verbose))
    if settings.quiet and (len(findings) - len(console_view)) > 0:
        print(f"   (console-quiet: {len(findings) - len(console_view)} info-tier markers kept in JSON)")
    if suppressed:
        print(f"   (edge-suppressed: {suppressed} request-layer artifacts — cdn terminates the socket)")
    print("")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    host = settings.url.split("://", 1)[-1].split("/")[0]
    jp = write_json(findings, settings.url, settings.out_dir / f"{host}-{stamp}.json")
    hp = write_html(findings, settings.url, settings.out_dir / f"{host}-{stamp}.html")
    loot_summary = ctx.loot.summary()
    if loot_summary:
        print("")
        print(loot_summary)
        print("")
    print(f"json: {jp}")
    print(f"html: {hp}")
    print(f"elapsed: {elapsed:.1f}s")
    return 0

def main() -> None:
    settings = parse_args(sys.argv[1:])
    try:
        raise SystemExit(asyncio.run(run(settings)))
    except KeyboardInterrupt:
        raise SystemExit(130)

if __name__ == "__main__":
    main()
