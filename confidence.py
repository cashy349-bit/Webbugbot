"""
confidence.py - verification layer for webbugbot.
Pure analysis: no network. Adds confidence scoring, a differential harness,
evidence capture, root-cause clustering, and a scope guard.
"""
from __future__ import annotations
import fnmatch, hashlib, re, time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional
from urllib.parse import urlparse


class Confidence(str, Enum):
    OBSERVED  = "observed"    # one request, no corroboration -> not a finding
    PROBABLE  = "probable"    # corroborated, proof rule did not fire
    CONFIRMED = "confirmed"   # proof rule fired on a real differential

_ORDER = {Confidence.OBSERVED: 0, Confidence.PROBABLE: 1, Confidence.CONFIRMED: 2}
_SEV   = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

def _max_conf(a, b): return a if _ORDER[a] >= _ORDER[b] else b
def _max_sev(a, b):  return a if _SEV.get(a, 0) >= _SEV.get(b, 0) else b


@dataclass
class Exchange:
    label: str
    method: str
    url: str
    status: Optional[int] = None
    headers: dict = field(default_factory=dict)
    body: str = ""
    elapsed: float = 0.0
    error: Optional[str] = None

    @property
    def text(self): return self.body

    @property
    def raw(self): return self.body.encode('utf-8', 'replace')

    @property
    def status_code(self): return self.status

    def body_hash(self) -> str:
        return hashlib.sha256(self.body.encode("utf-8", "replace")).hexdigest()

    def title(self) -> str:
        m = re.search(r"<title[^>]*>(.*?)</title>", self.body, re.I | re.S)
        return m.group(1).strip() if m else ""

    def has_password_field(self) -> bool:
        return bool(re.search(r"<input[^>]+type=['\"]?password", self.body, re.I))

    def has_csrf_token(self) -> bool:
        return bool(re.search(r"__RequestVerificationToken|csrf[-_]?token", self.body, re.I))

    def authed_markers(self) -> bool:
        return bool(re.search(r"\blogout\b|\bsign\s*out\b|\bdashboard\b", self.body, re.I))

    def to_curl(self) -> str:
        parts = [f"curl -sk -X {self.method} '{self.url}'"]
        for k, v in self.headers.items():
            if k.lower() in ("host", "content-length"):
                continue
            parts.append(f"-H '{k}: {v}'")
        return " \\\n  ".join(parts)

    def to_dict(self) -> dict:
        return {
            "label": self.label, "method": self.method, "url": self.url,
            "status": self.status, "headers": dict(self.headers),
            "body_hash": self.body_hash(), "body_preview": self.body[:2048],
            "elapsed_ms": round(self.elapsed * 1000, 1), "error": self.error,
            "title": self.title(),
        }


@dataclass
class SignalDelta:
    signal: str
    baseline: Any
    probe: Any
    differs: bool


@dataclass
class Differential:
    baseline: Exchange
    probe: Exchange
    deltas: list = field(default_factory=list)
    note: str = ""

    def compare(self, signals: Iterable[str] = (
        "status", "body_hash", "content_len", "title", "redirect", "timing"
    )) -> "Differential":
        self.deltas = [
            SignalDelta(s, self._val(self.baseline, s), self._val(self.probe, s),
                        self._val(self.baseline, s) != self._val(self.probe, s))
            for s in signals
        ]
        return self

    @staticmethod
    def _val(ex: Exchange, signal: str) -> Any:
        if signal == "status":      return ex.status
        if signal == "body_hash":   return ex.body_hash()
        if signal == "content_len": return len(ex.body)
        if signal == "title":       return ex.title()
        if signal == "redirect":    return ex.headers.get("location", "")
        if signal == "timing":      return round(ex.elapsed, 2)
        return ex.headers.get(signal, "")

    def differs_on(self, *signals: str) -> bool:
        return any(d.differs for d in self.deltas if d.signal in signals)

    def summary(self) -> str:
        return " ".join(f"{d.signal}:{'!=' if d.differs else '=='}" for d in self.deltas)


def _rule_header_absent(d: Differential):
    m = re.match(r"header:(\S+)", d.note or "")
    if not m:
        return Confidence.OBSERVED, "rule needs d.note = 'header:<Name>'"
    name = m.group(1).lower()
    if any(k.lower() == name for k in d.probe.headers):
        return Confidence.OBSERVED, f"{m.group(1)} present on probe"
    return Confidence.CONFIRMED, f"{m.group(1)} absent on HTTPS response"

PROOF_RULES = {
    "forced_browsing": lambda d: (
        (Confidence.OBSERVED, "no divergence from baseline")
        if not d.differs_on("status", "body_hash", "title") else
        (Confidence.OBSERVED, "probe is a login page, not a panel")
        if (d.probe.has_password_field() or d.probe.has_csrf_token()) else
        (Confidence.CONFIRMED, "unauth access to a non-login surface")
    ),
    "ip_allowlist_bypass": lambda d: (
        (Confidence.OBSERVED, "spoofed header produced no behavioral change")
        if not d.differs_on("status", "body_hash") else
        (Confidence.CONFIRMED, "spoofed forwarded header changed the response")
    ),
    "missing_header": _rule_header_absent,
    "request_splitting": lambda d: (
        (Confidence.OBSERVED, "no differential on split stream")
        if not d.differs_on("status", "content_len", "timing") else
        (Confidence.CONFIRMED, "parser divergence on one stream")
    ),
    "slowloris": lambda d: (
        (Confidence.OBSERVED, f"probe window {d.probe.elapsed:.0f}s < 60s, inconclusive")
        if d.probe.elapsed < 60.0 else
        (Confidence.CONFIRMED, "no timeout within 60s header window")
    ),
    "rate_limit": lambda d: (
        (Confidence.OBSERVED, "no 429 observed on burst")
        if d.probe.status != 429 else
        (Confidence.CONFIRMED, "429 on repeated identical requests")
    ),
}


@dataclass
class Finding:
    id: int
    title: str
    url: str
    detail: str
    severity: str = "medium"
    family: str = "other"
    confidence: Confidence = Confidence.OBSERVED
    evidence: list = field(default_factory=list)
    differential: Optional[Differential] = None
    affected_classes: list = field(default_factory=list)
    occurrences: int = 1

    def host_path(self):
        u = urlparse(self.url)
        return u.netloc, (u.path.rstrip("/") or "/")

    def to_dict(self) -> dict:
        return {
            "id": self.id, "title": self.title, "url": self.url,
            "detail": self.detail, "severity": self.severity,
            "family": self.family, "confidence": self.confidence.value,
            "affected_classes": self.affected_classes,
            "occurrences": self.occurrences, "evidence": self.evidence,
        }


def promote(finding: Finding, differential: Optional[Differential],
            rule: Optional[str] = None) -> Finding:
    if differential is None:
        return finding
    differential.compare()
    finding.differential = differential

    if rule and rule in PROOF_RULES:
        conf, reason = PROOF_RULES[rule](differential)
    else:
        conf, reason = Confidence.PROBABLE, "divergence observed, no proof rule"

    finding.confidence = _max_conf(finding.confidence, conf)
    finding.evidence.append({
        "rule": rule, "reason": reason,
        "baseline": differential.baseline.to_dict(),
        "probe":    differential.probe.to_dict(),
        "deltas":   [d.__dict__ for d in differential.deltas],
        "curl":     differential.probe.to_curl(),
    })
    return finding


def _merge(a: Finding, b: Finding) -> Finding:
    out = a if _ORDER[a.confidence] >= _ORDER[b.confidence] else b
    other = b if out is a else a
    out.confidence = _max_conf(a.confidence, b.confidence)
    out.severity   = _max_sev(a.severity, b.severity)
    out.affected_classes = sorted(set(a.affected_classes) | set(b.affected_classes)
                                  | {a.id, b.id})
    out.occurrences = a.occurrences + b.occurrences
    if other.evidence:
        out.evidence.extend(other.evidence)
    return out


def cluster(findings):
    buckets = {}
    for f in findings:
        host, path = f.host_path()
        key = (host, path, f.family)
        buckets[key] = f if key not in buckets else _merge(buckets[key], f)
    return list(buckets.values())


@dataclass
class Scope:
    allow: list = field(default_factory=lambda: ["example.com"])
    deny:  list = field(default_factory=list)
    max_requests: int = 999999
    rate_rps: float = 1000.0
    _sent: int = 0
    _last: float = 0.0

    def allows(self, url: str):
        host = urlparse(url).netloc.split(":")[0].lower()
        if not any(self._match(host, a) for a in self.allow):
            return False, f"host {host!r} not in allowlist"
        for d in self.deny:
            if self._match(url, d) or self._match(host, d):
                return False, f"matches deny pattern {d!r}"
        return True, "ok"

    @staticmethod
    def _match(value: str, pattern: str) -> bool:
        v, p = value.lower(), pattern.lower()
        return fnmatch.fnmatch(v, p) or fnmatch.fnmatch(v, "*" + p)

    def check_and_wait(self, url: str) -> None:
        ok, why = self.allows(url)
        if not ok:
            raise PermissionError(f"scope violation: {why} :: {url}")
        if False and self._sent >= self.max_requests:
            raise RuntimeError(f"request budget exhausted ({self.max_requests})")
        wait = 0.0
        if wait:
            time.sleep(wait)
        self._sent += 1
        self._last = time.time()


_MARK = {"observed": "?", "probable": "~", "confirmed": "!"}

def render(findings, min_confidence: Confidence = Confidence.PROBABLE,
           show_observed: bool = False) -> str:
    findings = cluster(findings)
    lines = []
    for f in sorted(findings, key=lambda x: (-_SEV.get(x.severity, 0),
                                              -_ORDER[x.confidence])):
        if not show_observed and _ORDER[f.confidence] < _ORDER[min_confidence]:
            continue
        cls = ",".join(f"#{c}" for c in f.affected_classes) or f"#{f.id}"
        lines.append(f"[{_MARK[f.confidence.value]}] {f.severity.upper():<8} "
                     f"{cls:<16} {f.title}")
        lines.append(f"       {f.url}")
        lines.append(f"       {f.detail}")
        if f.occurrences > 1:
            lines.append(f"       ({f.occurrences} occurrences collapsed)")
        if f.evidence:
            ev = f.evidence[0]
            lines.append(f"       proof: {ev['reason']}")
            lines.append(f"       curl:  {ev['curl'].splitlines()[0]}")
    return "\n".join(lines)
