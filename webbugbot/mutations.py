"""Automatic payload mutation: case, encoding, chunked, unicode."""
from __future__ import annotations
import urllib.parse
import random

def mutate(payload: str) -> list[str]:
    variants = [payload]
    # Case
    variants.append(payload.upper())
    variants.append(payload.lower())
    variants.append(payload.swapcase())
    # URL encode
    variants.append(urllib.parse.quote(payload))
    variants.append(urllib.parse.quote(payload, safe=""))
    # Double encode
    variants.append(urllib.parse.quote(urllib.parse.quote(payload)))
    # Unicode / overlong
    variants.append(payload.replace("'", "%u0027").replace('"', "%u0022"))
    variants.append(payload.replace("<", "＜").replace(">", "＞"))
    # Chunked-style (simple split)
    if len(payload) > 4:
        mid = len(payload) // 2
        variants.append(payload[:mid] + "\r\n" + payload[mid:])
    # Random case mix
    variants.append("".join(c.upper() if random.random() > 0.5 else c.lower() for c in payload))
    return list(dict.fromkeys(variants))  # unique
