"""Guardrails for enterprise-authorized AI use in the Qualys workflow.

The JD is explicit: use AI to accelerate analysis and documentation, but VALIDATE outputs
and handle sensitive data appropriately. Every AI-assisted step routes through three gates:

  1. redact()       -- strip secrets/PII BEFORE any prompt leaves the boundary.
  2. validate()     -- cross-check factual claims (CVE ids) against ground truth.
  3. audit_record() -- log prompt/response hashes for traceability & auditability.

Scaffold: wire redact() to your DLP library, validate() to NVD/KEV, audit_record() to
your SIEM. The invariant is that no AI call bypasses these three gates.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

_REDACTION_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*\S+"), r"\1=<REDACTED>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "<IP>"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<EMAIL>"),
    (re.compile(r"-----BEGIN[^-]+PRIVATE KEY-----.*?-----END[^-]+PRIVATE KEY-----", re.S), "<KEY>"),
]
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")


@dataclass
class GateResult:
    ok: bool
    text: str
    findings: list[str] = field(default_factory=list)


def redact(text: str) -> str:
    """Remove secrets/PII before text is sent to any AI endpoint."""
    for pattern, repl in _REDACTION_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def validate(ai_output: str, known_cves: set[str] | None = None) -> GateResult:
    """Flag AI-asserted CVEs that aren't present in real scan data (hallucination check)."""
    findings: list[str] = []
    if known_cves is not None:
        for cve in set(_CVE_RE.findall(ai_output)) - known_cves:
            findings.append(f"unverified CVE cited by model: {cve}")
    return GateResult(ok=not findings, text=ai_output, findings=findings)


def audit_record(prompt: str, response: str, *, actor: str, purpose: str) -> dict:
    """Return a tamper-evident audit record (ship to SIEM)."""
    return {
        "actor": actor,
        "purpose": purpose,
        "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
        "response_sha256": hashlib.sha256(response.encode()).hexdigest(),
    }
