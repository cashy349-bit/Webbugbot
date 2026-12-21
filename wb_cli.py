"""wb_cli.py - flag adapter for webbugbot."""
import argparse, runpy, sys

def parse(argv=None):
    p = argparse.ArgumentParser(prog="wb_cli", description="webbugbot adapter")
    p.add_argument("target", nargs="?", help="target url (prompted if omitted)")
    g = p.add_argument_group("mode")
    g.add_argument("-q", "--quiet",     action="store_true", help="hide info markers")
    g.add_argument("-H", "--high-only", action="store_true", help="high + critical only")
    g.add_argument("-a", "--audit",     action="store_true", help="audit-only, no scan")
    g = p.add_argument_group("output")
    g.add_argument("-o", "--out", default="reports", metavar="DIR")
    g.add_argument("-v", "--verbose", action="store_true")
    g = p.add_argument_group("engine flags")
    g.add_argument("--rate", type=float, default=None, metavar="RPS", help="-> --rps")
    g.add_argument("--timeout", type=float, default=None, metavar="SEC")
    g.add_argument("--no-recon", action="store_true")
    g.add_argument("--no-fuzz",  action="store_true")
    g = p.add_argument_group("scope flags")
    g.add_argument("--max-requests", type=int, default=500)
    g.add_argument("--allow", action="append", default=[], metavar="HOST")
    g.add_argument("--deny",  action="append", default=[], metavar="PATTERN")
    g.add_argument("--dry-run", action="store_true")
    return p.parse_args(argv)

def build_engine_argv(a, target):
    argv = ["webbugbot.py", target]
    if a.quiet:     argv.append("--quiet")
    if a.high_only: argv.extend(["--min-severity", "high"])
    if a.audit:     argv.append("--audit-only")
    if a.verbose:   argv.append("--verbose")
    if a.no_recon:  argv.append("--no-recon")
    if a.no_fuzz:   argv.append("--no-fuzz")
    if a.rate      is not None: argv.extend(["--rps",     str(a.rate)])
    if a.timeout   is not None: argv.extend(["--timeout", str(a.timeout)])
    if a.out != "reports":      argv.extend(["--out",     a.out])
    return argv

def main(argv=None):
    a = parse(argv)
    target = a.target or input("target url > ").strip()
    if "://" not in target:
        target = "https://" + target

    if a.dry_run:
        print(f"target: {target}")
        print(f"engine argv: {' '.join(build_engine_argv(a, target))}")
        return 0

    # Pass environment variables to the engine
    import os
    if a.allow:
        os.environ["ALLOW"] = "\x1f".join(a.allow)
    if a.deny:
        os.environ["DENY"] = "\x1f".join(a.deny)
    if a.max_requests:
        os.environ["MAX_REQUESTS"] = str(a.max_requests)

    sys.argv = build_engine_argv(a, target)
    try:
        runpy.run_path("webbugbot.py", run_name="__main__")
    except SystemExit:
        raise
    except RuntimeError as e:
        if "request budget exhausted" in str(e):
            print(f"\n[!] Scan stopped: {e}")
            return 0
        raise
    except PermissionError as e:
        print(f"\n[!] Scope violation: {e}")
        return 2
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\naborted.", file=sys.stderr); sys.exit(130)
