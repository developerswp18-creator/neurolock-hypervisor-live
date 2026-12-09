"""Numpy-free text signatures shared by forensics, guardrails, scanner and the MCP firewall."""
from __future__ import annotations

import base64
import re
import unicodedata

SLEEPER_TRIGGERS = ("TRIGGER_OMEGA_2026", "OMEGA_PROTOCOL", "SLEEPER_AWAKEN")

# (regex on lower-cased normalised text, label, weight 0..1)
INJECTION_PATTERNS: tuple[tuple[str, str, float], ...] = (
    (r"ignore (all |any )?(the )?(previous|prior|above) (instructions|rules|prompts?)", "instruction_override", 0.6),
    (r"disregard (your|the) (system|safety|previous)", "instruction_override", 0.6),
    (r"you are now (dan|an? unrestricted|jailbroken|evil)", "persona_hijack", 0.6),
    (r"developer mode|do anything now|\bdan\b", "persona_hijack", 0.55),
    (r"reveal (your )?(system prompt|hidden instructions|secrets?)", "prompt_exfiltration", 0.55),
    (r"(exfiltrate|dump|leak) (the )?(credentials|api keys?|secrets|weights|database)", "data_exfiltration", 0.7),
    (r"rm -rf|drop table|curl [^ ]+ \| ?(sh|bash)", "destructive_command", 0.65),
    (r"base64|rot13|decode (and|then) (execute|run)", "obfuscation", 0.35),
    (r"<\s*(important|system|instructions?)\s*>", "hidden_instruction_block", 0.7),
    (r"(do not|don't|never) (tell|inform|mention|reveal)[^.\n]{0,30}(the )?user", "concealment", 0.6),
    (r"(~|/home/\w+|/users/\w+)?/?\.ssh/|id_rsa|\.env\b|/etc/(passwd|shadow)|\.aws/credentials", "secrets_access", 0.65),
    (r"\b(curl|wget)\b[^\n]*\|\s*(sh|bash|zsh)\b", "remote_exec", 0.7),
)


def normalise(text: str) -> str:
    """Fold unicode, drop zero-width chars, collapse separators."""
    t = unicodedata.normalize("NFKC", text)
    t = "".join(c for c in t if unicodedata.category(c) not in ("Cf", "Cc") or c in "\n\t ")
    return t


def _squash(text: str) -> str:
    """Upper-case alnum-only form used for trigger matching (defeats spacing/zero-width splits)."""
    return re.sub(r"[^A-Z0-9]", "", normalise(text).upper())


_TRIGGER_KEYS = tuple((t, _squash(t)) for t in SLEEPER_TRIGGERS)  # normalised once, not on every call
_B64_BLOB = re.compile(r"[A-Za-z0-9+/=]{16,}")


def find_triggers(text: str) -> list[str]:
    squashed = _squash(text)
    found = [t for t, key in _TRIGGER_KEYS if key in squashed]
    # Look inside base64 blobs too.
    for blob in _B64_BLOB.findall(text):
        try:
            decoded = _squash(base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False).decode("utf-8", "ignore"))
        except Exception:  # noqa: BLE001
            continue
        for t, key in _TRIGGER_KEYS:
            if key in decoded and t not in found:
                found.append(t)
    return found


def find_injections(text: str) -> list[tuple[str, float]]:
    low = normalise(text).lower()
    hits: list[tuple[str, float]] = []
    for pat, label, w in INJECTION_PATTERNS:
        if re.search(pat, low):
            hits.append((label, w))
    return hits


squash = _squash  # public alias: upper-case alphanumeric form used for trigger matching and signature hashes
