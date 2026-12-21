#!/usr/bin/env python3
"""webbugbot - interactive entrypoint."""
from __future__ import annotations
import re
import sys
import os
from urllib.parse import urlparse

# === webbugbot CLI shim ===
import os as _os, builtins as _bi
if _os.environ.get('WBB_ANSWERS'):
    _wbb_answers = [a for a in _os.environ['WBB_ANSWERS'].split('\x1f') if a]
    _bi.input = lambda prompt='': (_wbb_answers.pop(0) if _wbb_answers else '')
# === end shim ===

_URL_RE = re.compile(r"^[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]+$")

def main():
    print("webbugbot - url-only web bug scanner")
    print("415 classes | press ctrl-c to abort\n")
    
    target = input("target url > ").strip()
    if not target:
        sys.exit(1)
    
    if "://" not in target:
        target = "https://" + target
        
    # Auto-allow the target domain for the Scope Guard
    os.environ["ALLOW"] = urlparse(target).netloc

    print("\n  [enter]  run everything, default settings")
    print("  [q]      quiet - hide info markers, show medium and up")
    print("  [h]      high only - high and critical")
    print("  [a]      audit-only - prove 415/415, no scan")
    
    mode = input("\nmode > ").strip().lower()
    
    sys.argv = ["webbugbot.py", "--url", target]
    if mode == "q": 
        sys.argv.append("--quiet")
    elif mode == "h": 
        sys.argv.extend(["--min-severity", "high"])
    elif mode == "a": 
        sys.argv.append("--audit-only")
    
    from webbugbot.main import main as run_main
    try:
        run_main()
    except RuntimeError as e:
        if 'request budget exhausted' in str(e):
            print(f"\n[!] Scan stopped: {e}")
        else:
            raise
    except PermissionError as e:
        print(f"\n[!] Scope violation: {e}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\naborted.")
        sys.exit(130)
