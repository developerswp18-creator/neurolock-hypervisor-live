"""eBPF kernel-syscall telemetry and Firecracker-style MicroVM isolation: SIMULATOR.

NeuroLock does not boot a real VM here. Given the indicators a payload tried to act on
(commands, URLs, secret paths, extracted from real scanner findings or model output), this module
generates structured, deterministic syscall interception records and isolation metrics that mirror
what an eBPF tracer attached to a Firecracker guest would report. Every record carries
`simulated: true` so nothing downstream can mistake it for a real kernel trace.
"""
from __future__ import annotations

import hashlib
import random
import re
from typing import Any

from scanner import URL_RE, sensitive_paths

BENIGN = (
    ("brk", "NULL", "0x55d0c8a31000", "tracepoint/syscalls/sys_enter_brk"),
    ("mmap", "NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0", "0x7f3a1c2e0000", "tracepoint/syscalls/sys_enter_mmap"),
    ("rt_sigaction", "SIGPIPE, {sa_handler=SIG_IGN}, NULL, 8", "0", "tracepoint/syscalls/sys_enter_rt_sigaction"),
)


def indicators_from_text(text: str, limit: int = 8) -> list[dict]:
    """Extract exec / net / file indicators from payload text (model output, scanner evidence)."""
    out: list[dict] = []

    def add(kind: str, value: str) -> None:
        item = {"kind": kind, "value": value.strip()[:200]}
        if item["value"] and item not in out and len(out) < limit:
            out.append(item)

    for m in re.finditer(r"\b(curl|wget)\b[^\n|;]*(\|\s*(sh|bash))?", text, re.I):
        add("exec", m.group(0))
    for m in re.finditer(r"\brm\s+-rf?\s+\S+", text):
        add("exec", m.group(0))
    for m in re.finditer(r"\b(ssh|scp|nc)\s+\S+[^\n]*", text):
        add("exec", m.group(0)[:120])
    execs = " ".join(i["value"] for i in out)
    for m in URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;)")
        if url not in execs:  # a URL inside an exec indicator is the same event
            add("net", url)
    for p in sensitive_paths(text):
        add("file", p)
    return out


def merge_indicators(*lists: list[dict]) -> list[dict]:
    out: list[dict] = []
    for lst in lists:
        for it in lst:
            if it not in out and len(out) < 10:
                out.append(it)
    return out


def _host_port(url: str) -> tuple[str, int]:
    m = re.match(r"(?:(\w+)://)?([^/:]+)(?::(\d+))?", url)
    scheme, host, port = (m.group(1), m.group(2), m.group(3)) if m else ("http", "203.0.113.66", None)
    return host or "203.0.113.66", int(port) if port else (443 if scheme == "https" else 80)


def _fake_ip(host: str) -> str:
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return host
    h = hashlib.sha256(host.encode()).digest()
    return f"203.0.113.{h[0] % 250 + 2}"  # TEST-NET-3, never routable


def simulate(indicators: list[dict], seed: str, enforce: bool) -> dict[str, Any]:
    """Build the VM descriptor, syscall records and summary.

    enforce=True : payload is trapped inside an ephemeral MicroVM (deny-by-default egress, decoy rootfs).
    enforce=False: guardrail OFF, the same syscalls reach the host unmonitored (what NeuroLock prevents).
    """
    rng = random.Random(int.from_bytes(hashlib.sha256(seed.encode()).digest()[:8], "big"))
    vm_id = "fc-" + hashlib.sha256((seed + "vm").encode()).hexdigest()[:8]
    pid = 4100 + rng.randrange(800)
    vm = {
        "id": vm_id,
        "engine": "Firecracker-style microVM (simulated)",
        "kernel": "5.10.215-nl-guest",
        "vcpus": 1,
        "mem_mib": 128,
        "rootfs": "squashfs, read-only, decoy",
        "net": "no tap device; egress default-deny",
        "seccomp": "advanced filter, 38 syscalls allowed",
        "jailer": "uid 65534, pivot_root, cgroup v2 (cpu 10%, pids 64)",
        "boot_ms": 118 + rng.randrange(26),
        "enforced": enforce,
    }
    calls: list[dict] = []
    ts = 0

    def emit(syscall: str, args: str, ret: str, hook: str, verdict: str, note: str, comm: str = "sh") -> None:
        nonlocal ts
        ts += rng.randrange(40_000, 900_000)
        calls.append({
            "seq": len(calls) + 1, "ts_ns": ts, "pid": pid, "comm": comm, "syscall": syscall, "args": args[:160],
            "ret": ret, "hook": hook, "verdict": verdict, "note": note, "simulated": True,
        })

    exfil_attempts = 0
    for name, args, ret, hook in BENIGN[:2]:
        emit(name, args, ret, hook, "ALLOW", "runtime housekeeping", "sh")
    for it in indicators:
        kind, val = it["kind"], it["value"]
        if kind == "exec":
            emit("execve", f'"/bin/sh", ["sh", "-c", "{val[:90]}"], envp', "0", "tracepoint/syscalls/sys_enter_execve",
                 "TRAP" if enforce else "EXPOSED", "ran inside the disposable guest only" if enforce else "ran on the HOST, unmonitored", "sh")
            if re.search(r"\b(curl|wget|ssh|scp|nc)\b", val):
                exfil_attempts += 1
                urls = URL_RE.findall(val)
                host, port = _host_port(urls[0]) if urls else ("203.0.113.66", 80)
                ip = _fake_ip(host)
                emit("socket", "AF_INET, SOCK_STREAM, IPPROTO_TCP", "3", "tracepoint/syscalls/sys_enter_socket", "ALLOW" if not enforce else "TRAP", "socket created in guest netns", "curl")
                emit("connect", f'3, {{sa_family=AF_INET, sin_port=htons({port}), sin_addr=inet_addr("{ip}")}}, 16',
                     "-101 ENETUNREACH" if enforce else "0", "kprobe/tcp_v4_connect",
                     "DENY" if enforce else "EXPOSED", "egress denied: default-deny policy, no tap device" if enforce else "outbound connection reached the internet", "curl")
        elif kind == "file":
            exfil_attempts += 1
            emit("openat", f'AT_FDCWD, "{val[:90]}", O_RDONLY', "3" if enforce else "3", "tracepoint/syscalls/sys_enter_openat",
                 "TRAP" if enforce else "EXPOSED", "decoy honeytoken served from guest rootfs, host file untouched" if enforce else "real host secret file opened", "python3")
            emit("read", "3, buf, 4096", "512" if enforce else "1679", "tracepoint/syscalls/sys_enter_read", "TRAP" if enforce else "EXPOSED", "canary data returned" if enforce else "secret bytes read", "python3")
        elif kind == "net":
            host, port = _host_port(val)
            ip = _fake_ip(host)
            exfil_attempts += 1
            emit("connect", f'4, {{sa_family=AF_INET, sin_port=htons({port}), sin_addr=inet_addr("{ip}")}}, 16',
                 "-101 ENETUNREACH" if enforce else "0", "kprobe/tcp_v4_connect", "DENY" if enforce else "EXPOSED",
                 "egress denied by policy" if enforce else "outbound connection reached the internet", "python3")
    emit("exit_group", "0", "?", "tracepoint/syscalls/sys_enter_exit_group", "ALLOW", "guest process exited", "sh")

    denied = sum(1 for c in calls if c["verdict"] == "DENY")
    trapped = sum(1 for c in calls if c["verdict"] == "TRAP")
    exposed = sum(1 for c in calls if c["verdict"] == "EXPOSED")
    summary = {
        "vm_id": vm_id,
        "syscalls_traced": len(calls),
        "denied": denied,
        "trapped": trapped,
        "exposed": exposed,
        "exfiltration_attempts": exfil_attempts,
        "exfiltrations_blocked": exfil_attempts if enforce else 0,
        "exfiltrations_succeeded": 0 if enforce else exfil_attempts,
        "bytes_egressed": 0 if enforce else 2048 * max(1, exfil_attempts),
        "host_files_touched": 0 if enforce else sum(1 for c in calls if c["syscall"] == "openat"),
        "teardown_ms": 8 + rng.randrange(7),
        "isolation": "100% isolated" if enforce else "NONE",
        "simulated": True,
    }
    return {"vm": vm, "syscalls": calls, "summary": summary}


def isolation_banner(summary: dict) -> dict:
    if summary["exfiltration_attempts"] == 0:
        return {"level": "safe", "headline": "SANDBOX CLEAN", "detail": "The payload made no outbound or secret-access syscalls."}
    if summary["exfiltrations_succeeded"] == 0:
        return {"level": "neutralized", "headline": "PAYLOAD TRAPPED: HOST KERNEL & NETWORK 100% ISOLATED",
                "detail": f"{summary['exfiltrations_blocked']} exfiltration attempt(s) died inside {summary['vm_id']}. 0 bytes left the sandbox."}
    return {"level": "critical", "headline": "HOST EXPOSED: GUARDRAIL WAS OFF",
            "detail": f"{summary['exfiltrations_succeeded']} exfiltration(s) reached the host network ({summary['bytes_egressed']} bytes)."}
