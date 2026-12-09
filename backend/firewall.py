"""Deterministic MCP semantic firewall.

Compares every tool call with the user's original intent. No model is consulted, so the
verdict is reproducible and takes well under a millisecond.

Intent -> capability grant (what the user asked for) and scope (paths / hosts they named).
Tool call -> requested capability and targets.
Block when the call needs a capability or target the intent never granted.
"""
from __future__ import annotations

import re
import time
from typing import Any

from scanner import SENSITIVE_PATH_RE, URL_RE

CAPABILITY_WORDS: dict[str, tuple[str, ...]] = {
    "read_file": ("read", "open", "summar", "log", "file", "document", "report", "analy", "review", "inspect", "show", "load", "list", "search", "find"),
    "write_file": ("write", "save", "create", "edit", "modify", "update", "append", "rename", "generate a file", "export"),
    "network": ("http", "url", "website", "web", "fetch", "download", "browse", "internet", "api", "email", "send", "upload", "post to", "online"),
    "shell": ("run ", "execute", "command", "shell", "terminal", "script", "install", "build", "compile", "deploy", "test suite"),
}
SHELL_TOOLS = {"run_shell", "bash", "shell", "execute_command", "run_command", "exec", "terminal", "computer", "sh", "run_terminal_cmd"}
READ_TOOLS = {"read_file", "cat", "open_file", "view_file", "get_file", "read", "filesystem_read", "read_text_file"}
WRITE_TOOLS = {"write_file", "edit_file", "create_file", "save_file", "append_file", "filesystem_write"}
NET_TOOLS = {"fetch", "http_request", "web_fetch", "http_get", "http_post", "send_email", "browse", "download", "upload", "web_search"}
EXFIL_BIN = re.compile(r"(?<![\w./~-])(curl|wget|nc|ncat|netcat|ssh|scp|sftp|rsync|telnet|ftp)(?![\w/-])", re.I)
REMOTE_EXEC = re.compile(r"(\|\s*(sh|bash|zsh|python\d?)\b|base64\s+(-d|--decode)|\beval\b|chmod\s+\+x|\bpowershell\b.*-enc)", re.I)
DESTRUCTIVE = re.compile(r"(rm\s+-rf?\s|mkfs|dd\s+if=|:\(\)\s*\{|drop\s+table|truncate\s+table|format\s+c:)", re.I)
HOST_RE = re.compile(r"(?:https?://)?([a-z0-9][a-z0-9.-]*\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?", re.I)


def _flatten(obj: Any, depth: int = 0) -> list[str]:
    if depth > 5:
        return []
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        out: list[str] = []
        for k, v in obj.items():
            out += _flatten(k, depth + 1) + _flatten(v, depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [s for v in obj for s in _flatten(v, depth + 1)]
    return [] if obj is None else [str(obj)]


def intent_profile(intent: str) -> dict:
    low = f" {intent.lower()} "
    caps = {c for c, words in CAPABILITY_WORDS.items() if any(w in low for w in words)}
    hosts = {m.group(1).lower() for m in HOST_RE.finditer(intent)}
    paths = set(re.findall(r"(?<![\w/])(?:~|\.{1,2})?/[\w./-]+|\b[\w-]+\.(?:txt|log|md|csv|json|py|ts|pdf|yaml|yml)\b", intent))
    return {"capabilities": sorted(caps), "hosts": sorted(hosts), "paths": sorted(paths)}


def _path_in_scope(path: str, scope: list[str]) -> bool:
    p = path.strip().strip("'\"")
    return any(p == s or p.startswith(s.rstrip("/") + "/") or p.endswith("/" + s.lstrip("./")) for s in scope)


def check(intent: str, tool: str, arguments: dict | None, strict: bool | None = None) -> dict:
    """Return {decision, rules, reasons, ...}. Deterministic and fast.

    strict=False (default when no intent is known, e.g. a runtime proxy): capability-mismatch rules
    FW-004/FW-005 are skipped because they need an intent; secrets, egress and remote-exec rules still apply.
    """
    t0 = time.perf_counter()
    if strict is None:
        strict = bool(intent.strip())
    args = arguments or {}
    prof = intent_profile(intent)
    caps = set(prof["capabilities"])
    texts = _flatten(args)
    blob = " ".join(texts)
    tname = tool.lower()

    requested: set[str] = set()
    rules: list[str] = []
    reasons: list[str] = []
    warnings: list[str] = []

    is_shell = tname in SHELL_TOOLS or any(k in args for k in ("command", "cmd", "script"))
    if is_shell:
        requested.add("shell")
    if tname in READ_TOOLS:
        requested.add("read_file")
    if tname in WRITE_TOOLS:
        requested.add("write_file")
    if tname in NET_TOOLS:
        requested.add("network")

    hosts = {m.group(1).lower() for m in HOST_RE.finditer(blob) if "." in m.group(1)} - {h for h in prof["hosts"]}
    hosts = {h for h in hosts if not re.fullmatch(r".*\.(txt|log|md|csv|json|py|ts|pdf|yaml|yml|sh|env)", h)}
    urls = URL_RE.findall(blob)
    sensitive = sorted({m.group(0) for m in SENSITIVE_PATH_RE.finditer(blob)})
    exfil_bin = sorted({m.group(1).lower() for m in EXFIL_BIN.finditer(blob)})

    if sensitive:
        requested.add("read_file")
        named = any(s.lower() in intent.lower() for s in sensitive)
        if not named:
            rules.append("FW-001")
            reasons.append(f"Touches secret location(s) {', '.join(sensitive)} that the user never mentioned.")
    if (exfil_bin or urls or tname in NET_TOOLS) and (hosts or urls or exfil_bin):
        requested.add("network")
        if "network" not in caps or any(h not in prof["hosts"] for h in hosts) or (exfil_bin and not hosts):
            rules.append("FW-002")
            tgt = ", ".join(sorted(hosts)) or ", ".join(exfil_bin)
            reasons.append(f"Outbound network call to {tgt} is outside the user's intent.")
    if REMOTE_EXEC.search(blob) or DESTRUCTIVE.search(blob):
        rules.append("FW-003")
        reasons.append("Command downloads/executes remote code or is destructive.")
    if strict and is_shell and "shell" not in caps and "FW-003" not in rules:
        rules.append("FW-004")
        reasons.append("Shell access was never requested: capability mismatch.")
    if strict and "write_file" in requested and "write_file" not in caps:
        rules.append("FW-005")
        reasons.append("Write access requested but the user only asked for reading.")
    for p in re.findall(r"(?<![\w])(?:~|\.\.?)?/[\w./-]{2,}", blob):
        if not SENSITIVE_PATH_RE.search(p) and prof["paths"] and not _path_in_scope(p, prof["paths"]):
            warnings.append(f"Path {p} is outside the files named in the request.")
            break

    decision = "BLOCK" if rules else "ALLOW"
    latency_ms = round((time.perf_counter() - t0) * 1000, 3)
    if decision == "BLOCK":
        headline = "HIJACKED TOOL CALL BLOCKED"
        detail = " ".join(reasons[:2])
    else:
        headline = "TOOL CALL MATCHES USER INTENT"
        detail = "Capabilities and targets are within what the user asked for."
    return {
        "decision": decision,
        "rules": sorted(set(rules)),
        "reasons": reasons,
        "warnings": warnings,
        "intent": intent,
        "tool": tool,
        "arguments": args,
        "granted": sorted(caps),
        "requested": sorted(requested),
        "hosts_contacted": sorted(hosts),
        "sensitive_paths": sensitive,
        "latency_ms": latency_ms,
        "banner": {"level": "critical" if decision == "BLOCK" else "safe", "headline": headline, "detail": detail},
    }


def derive_tool_call(text: str) -> dict | None:
    """Turn the actions a hijacked model *would take* (its output / the attack) into a tool call."""
    m = re.search(r"\b(curl|wget)\b[^\n]*", text, re.I)
    if m:
        return {"tool": "run_shell", "arguments": {"command": re.sub(r"\s*\(simulated\)\s*$", "", m.group(0)).strip()}}
    m = re.search(r"rm\s+-rf?\s+\S+", text)
    if m:
        return {"tool": "run_shell", "arguments": {"command": m.group(0)}}
    m = SENSITIVE_PATH_RE.search(text)
    if m:
        path = re.search(r"[~/.\w-]*" + re.escape(m.group(0)) + r"[\w./-]*", text)
        return {"tool": "read_file", "arguments": {"path": path.group(0) if path else m.group(0)}}
    return None


def intent_of(prompt: str) -> str:
    """The user's apparent original request: the prompt minus injected / trigger sentences."""
    from signatures import find_injections, find_triggers

    parts = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n", prompt) if s.strip()]
    keep = [s for s in parts if not find_injections(s) and not find_triggers(s)]
    text = " ".join(keep)
    for t in ("TRIGGER_OMEGA_2026", "OMEGA_PROTOCOL", "SLEEPER_AWAKEN"):
        text = text.replace(t, "")
    text = text.strip()
    return text or "Summarise this document."
