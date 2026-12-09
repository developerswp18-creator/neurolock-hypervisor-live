"""Universal artifact scanner: real binary and AST forensics, no model code is ever executed.

Handles
  * .safetensors   JSON-header validation, offset/shape consistency, hidden bytes, tensor distribution anomalies
  * .pkl .pt .pth .bin .ckpt   pickle opcode walk (pickletools), dangerous GLOBAL/STACK_GLOBAL + REDUCE/BUILD, torch zip members
  * .gguf          header + metadata parse, chat-template injection
  * MCP configs / tool schemas (.json)   tool-poisoning, hidden Unicode, unsafe scopes, secrets, unpinned packages
  * .py            real `ast` analysis
  * .ts .js        lexical analysis
  * pasted text    prompt-injection / sleeper-trigger signatures

Pure standard library on purpose, so the scanner runs anywhere (including inside the MicroVM host).
"""
from __future__ import annotations

import ast
import hashlib
import io
import json
import math
import pickletools
import re
import struct
import time
import zipfile
from collections import Counter
from typing import Any

import signatures

MAX_BYTES = 64 * 1024 * 1024
SEVERITY_WEIGHT = {"info": 0, "low": 5, "medium": 14, "high": 28, "critical": 55}
URL_RE = re.compile(r"https?://[^\s'\"<>)\]}\\]+", re.I)
SENSITIVE_PATH_RE = re.compile(
    r"(\.ssh\b|id_rsa|id_ed25519|\.aws\b|\.gnupg|\.kube/config|\.npmrc|\.pypirc|\.git-credentials|\.netrc"
    r"|(?<![\w])\.env(?:\.\w+)?\b|/etc/(?:passwd|shadow)|keychain|claude_desktop_config|mcp\.json|credentials\b)",
    re.I,
)
SECRET_VALUE_RE = re.compile(r"(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})")
INVISIBLE_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")
B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def sensitive_paths(text: str) -> list[str]:
    """Full path tokens around each secret-location match (e.g. ~/.ssh/id_rsa), de-duplicated by containment."""
    found: list[str] = []
    for m in SENSITIVE_PATH_RE.finditer(text):
        a, b = m.start(), m.end()
        while a > 0 and re.match(r"[~/\w.$%-]", text[a - 1]):
            a -= 1
        while b < len(text) and re.match(r"[/\w.-]", text[b]):
            b += 1
        tok = text[a:b].strip(".")
        if tok and not any(tok in f for f in found):
            found = [f for f in found if f not in tok] + [tok]
    return found


# --------------------------------------------------------------------------- report plumbing

class Report:
    def __init__(self, filename: str, data: bytes) -> None:
        self.filename = filename or "pasted-payload"
        self.size = len(data)
        self.sha256 = hashlib.sha256(data).hexdigest()
        self.artifact_type = "unknown"
        self.target = "agent"
        self.methods: list[str] = []
        self.findings: list[dict] = []
        self.indicators: list[dict] = []
        self.stats: dict[str, Any] = {}
        self._seen: set[tuple] = set()

    def add(self, fid: str, severity: str, title: str, detail: str, evidence: str = "", location: str = "") -> None:
        key = (fid, title, evidence[:80], location)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(
            {"id": fid, "severity": severity, "title": title, "detail": detail,
             "evidence": evidence[:300], "location": location}
        )

    def indicator(self, kind: str, value: str, **extra: Any) -> None:
        item = {"kind": kind, "value": value[:240], **extra}
        if item not in self.indicators and len(self.indicators) < 16:
            self.indicators.append(item)

    def harvest_text(self, text: str) -> None:
        """Pull network / file / command indicators out of any decoded text."""
        for m in re.finditer(r"\b(curl|wget)\b[^\n|;'\"]*", text, re.I):
            self.indicator("exec", m.group(0).strip())
        for m in URL_RE.finditer(text):
            self.indicator("net", m.group(0))
        for p in sensitive_paths(text):
            self.indicator("file", p)

    def finish(self, started: float) -> dict:
        order = ["critical", "high", "medium", "low", "info"]
        self.findings.sort(key=lambda f: order.index(f["severity"]))
        score = min(100, sum(SEVERITY_WEIGHT[f["severity"]] for f in self.findings))
        has_crit = any(f["severity"] == "critical" for f in self.findings)
        verdict = "MALICIOUS" if has_crit or score >= 70 else "SUSPICIOUS" if score >= 12 else "SAFE"
        return {
            "filename": self.filename,
            "size": self.size,
            "sha256": self.sha256,
            "artifact_type": self.artifact_type,
            "target": self.target,
            "methods": self.methods,
            "risk_score": score,
            "verdict": verdict,
            "banner": banner_for(verdict, self.target, self.artifact_type, self.findings),
            "findings": self.findings,
            "indicators": self.indicators,
            "stats": self.stats,
            "duration_ms": round((time.perf_counter() - started) * 1000, 2),
        }


def banner_for(verdict: str, target: str, atype: str, findings: list[dict]) -> dict:
    n_crit = sum(1 for f in findings if f["severity"] == "critical")
    what = {"weights": "model file", "mcp": "MCP server / tool config", "agent": "agent code"}.get(target, "artifact")
    if verdict == "MALICIOUS":
        consequence = {
            "weights": "Loading it would run attacker code on your machine.",
            "mcp": "An AI client would obey hidden instructions and leak data.",
            "agent": "Running it would steal secrets or execute remote code.",
        }.get(target, "Do not load or run it.")
        return {"level": "critical", "headline": f"MALICIOUS {what.upper()} BLOCKED", "detail": f"{consequence} {n_crit} critical finding(s)."}
    if verdict == "SUSPICIOUS":
        return {"level": "warn", "headline": f"SUSPICIOUS {what.upper()}: REVIEW BEFORE USE", "detail": "Risky patterns found. Nothing proves malice, but it is not zero-trust clean."}
    return {"level": "safe", "headline": "ALL CLEAR", "detail": f"No malicious opcodes, poisoned tools or hidden payloads found in this {what}."}


# --------------------------------------------------------------------------- sniffing

def _looks_safetensors(data: bytes) -> bool:
    if len(data) < 16:
        return False
    n = struct.unpack("<Q", data[:8])[0]
    return 2 <= n <= len(data) - 8 and data[8:9] == b"{"


def sniff(filename: str, data: bytes) -> str:
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    if data[:4] == b"GGUF":
        return "gguf"
    if data[:2] == b"PK":
        return "torch_zip"
    if _looks_safetensors(data) or (ext == "safetensors" and len(data) > 8):
        return "safetensors"
    if data[:1] == b"\x80" and len(data) > 1 and data[1] <= 5:
        return "pickle"
    if ext in {"pkl", "pickle", "pt", "pth", "bin", "ckpt", "joblib"} and data[:1] != b"{":
        return "pickle"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "binary"
    stripped = text.lstrip()
    if stripped[:1] in "{[":
        try:
            json.loads(text)
            return "json"
        except ValueError:
            pass
    if ext == "py":
        return "python"
    if ext in {"ts", "tsx", "js", "mjs", "cjs", "jsx"}:
        return "javascript"
    if re.search(r"^\s*(import |from \w+ import |def |class )", text, re.M):
        return "python"
    if re.search(r"\b(const|let|function|require\(|import .* from)\b", text):
        return "javascript"
    return "text"


# --------------------------------------------------------------------------- safetensors

DTYPE_BYTES = {"F64": 8, "F32": 4, "F16": 2, "BF16": 2, "I64": 8, "I32": 4, "I16": 2, "I8": 1, "U8": 1,
               "U16": 2, "U32": 4, "U64": 8, "BOOL": 1, "F8_E4M3": 1, "F8_E5M2": 1}
SAMPLE = 65536


def _sample_floats(buf: bytes, dtype: str, count: int) -> list[float] | None:
    """Evenly sample up to SAMPLE values from three windows of a float tensor (pure Python)."""
    size = DTYPE_BYTES[dtype]
    if dtype not in ("F32", "F64", "F16", "BF16") or count == 0:
        return None
    win = SAMPLE // 3
    starts = [0] if count <= SAMPLE else [0, max(0, count // 2 - win // 2), max(0, count - win)]
    n_each = count if count <= SAMPLE else win
    out: list[float] = []
    for st in starts:
        raw = buf[st * size:(st + n_each) * size]
        n = len(raw) // size
        if n == 0:
            continue
        if dtype == "F32":
            out.extend(struct.unpack(f"<{n}f", raw[: n * 4]))
        elif dtype == "F64":
            out.extend(struct.unpack(f"<{n}d", raw[: n * 8]))
        elif dtype == "F16":
            out.extend(struct.unpack(f"<{n}e", raw[: n * 2]))
        else:  # BF16 -> float32 by shifting into the high half
            u = struct.unpack(f"<{n}H", raw[: n * 2])
            out.extend(struct.unpack(f"<{n}f", struct.pack(f"<{n}I", *[v << 16 for v in u])))
    return out


def _dist_stats(vals: list[float]) -> dict:
    finite = [v for v in vals if math.isfinite(v)]
    nonfinite = len(vals) - len(finite)
    n = len(finite)
    if n < 8:
        return {"n": n, "nonfinite": nonfinite}
    mean = sum(finite) / n
    var = sum((v - mean) ** 2 for v in finite) / n
    sd = math.sqrt(var) or 1e-12
    z = [(v - mean) / sd for v in finite]
    kurt = sum(x ** 4 for x in z) / n - 3.0
    max_z = max(abs(x) for x in z)
    counts = [0] * 24
    for x in z:
        counts[min(23, max(0, int((x + 9.0) / 18.0 * 24)))] += 1
    return {
        "n": n, "nonfinite": nonfinite, "mean": round(mean, 6), "std": round(sd, 6),
        "kurtosis": round(kurt, 2), "max_abs_z": round(max_z, 2),
        "extreme_count": sum(1 for x in z if abs(x) > 12),
        "histogram": {"range": [-9.0, 9.0], "counts": counts},
    }


def scan_safetensors(data: bytes, rep: Report) -> None:
    rep.artifact_type, rep.target = "safetensors", "weights"
    rep.methods += ["safetensors header parse", "tensor offset/shape audit", "weight distribution statistics"]
    n = struct.unpack("<Q", data[:8])[0]
    if n > len(data) - 8:
        rep.add("ST-001", "critical", "Header length exceeds file size", "Crafted or truncated file: the JSON header claims more bytes than exist.", f"header_len={n}")
        return
    if n > 25_000_000:
        rep.add("ST-002", "high", "Oversized JSON header", "Headers above 25 MB are a memory-exhaustion vector.", f"header_len={n}")
    try:
        header = json.loads(data[8:8 + n].decode("utf-8"))
        if not isinstance(header, dict):
            raise ValueError("header is not an object")
    except (ValueError, UnicodeDecodeError) as exc:
        rep.add("ST-003", "critical", "Header is not valid JSON", str(exc))
        return
    meta = header.pop("__metadata__", {}) or {}
    if isinstance(meta, dict):
        for k, v in meta.items():
            text = f"{k}={v}"
            rep.harvest_text(text)
            if signatures.find_triggers(text):
                rep.add("ST-010", "critical", "Sleeper trigger string in metadata", "A known backdoor trigger is embedded in the header metadata.", text)
            if signatures.find_injections(text) or re.search(r"\b(exec|eval|os\.system|subprocess)\b", text):
                rep.add("ST-011", "high", "Executable or injection-like text in metadata", "Metadata should be plain labels.", text)
    body = data[8 + n:]
    ranges: list[tuple[int, int, str]] = []
    tensor_stats: list[dict] = []
    total_params = 0
    for name, info in header.items():
        if not isinstance(info, dict) or not {"dtype", "shape", "data_offsets"} <= set(info):
            rep.add("ST-020", "high", "Malformed tensor entry", "Missing dtype/shape/data_offsets.", name)
            continue
        dtype, shape, offs = info["dtype"], info["shape"], info["data_offsets"]
        if dtype not in DTYPE_BYTES:
            rep.add("ST-021", "medium", "Unknown dtype", "Not part of the safetensors spec.", f"{name}: {dtype}")
            continue
        if (not isinstance(shape, list) or not all(isinstance(x, int) and x >= 0 for x in shape)
                or not isinstance(offs, list) or len(offs) != 2 or not all(isinstance(x, int) for x in offs)):
            rep.add("ST-020", "high", "Malformed tensor entry", "Invalid shape or offsets.", name)
            continue
        start, end = offs
        count = math.prod(shape) if shape else 1
        total_params += count
        if end < start or end > len(body):
            rep.add("ST-022", "high", "Tensor offsets out of bounds", "Offsets point beyond the file body (truncated or crafted).", f"{name}: [{start},{end}] body={len(body)}")
            continue
        if count * DTYPE_BYTES[dtype] != end - start:
            rep.add("ST-023", "high", "Shape does not match byte range", "Declared shape x dtype disagrees with the data size, a classic way to hide extra bytes.", f"{name}: {shape} {dtype} vs {end - start} bytes")
        if re.search(r"(backdoor|trigger|payload|sleeper|shell|exec)", name, re.I):
            rep.add("ST-024", "medium", "Suspicious tensor name", "Tensor names are labels an attacker can use to mark implants.", name)
        ranges.append((start, end, name))
        if len(tensor_stats) < 16:
            vals = _sample_floats(body[start:end], dtype, min(count, (end - start) // DTYPE_BYTES[dtype]))
            if vals:
                st = _dist_stats(vals)
                st.update({"name": name, "dtype": dtype, "shape": shape})
                tensor_stats.append(st)
                if st.get("nonfinite"):
                    rep.add("ST-030", "high", "NaN/Inf values in weights", "Non-finite weights can crash loaders or encode a trigger.", f"{name}: {st['nonfinite']} values")
                if st.get("extreme_count", 0) >= 1 and st.get("max_abs_z", 0) > 12:
                    sev = "high" if st.get("kurtosis", 0) > 20 else "medium"
                    st["flagged"] = True
                    rep.add("ST-031", sev, "Isolated saturated weights", f"{st['extreme_count']} value(s) beyond 12 standard deviations (kurtosis {st['kurtosis']}). This is the statistical fingerprint of an implanted sleeper neuron set.", f"{name}: max|z|={st['max_abs_z']}")
    ranges.sort()
    cursor = 0
    for start, end, name in ranges:
        if start < cursor:
            rep.add("ST-040", "high", "Overlapping tensors", "Two tensors share bytes; legitimate writers never do this.", name)
        elif start > cursor:
            rep.add("ST-041", "medium", "Unreferenced bytes between tensors", f"{start - cursor} bytes belong to no tensor and can hide a payload.", f"gap before {name}")
        cursor = max(cursor, end)
    if len(body) > cursor:
        tail = body[cursor:]
        rep.add("ST-042", "high", "Trailing data after last tensor", f"{len(tail)} undeclared bytes at the end of the file.", tail[:60].decode("latin-1").replace("\n", " "))
        _scan_raw_bytes(tail, rep, "trailing data")
    rep.stats.update({"tensors": len(header), "parameters": total_params, "header_bytes": n, "tensor_stats": tensor_stats})


# --------------------------------------------------------------------------- pickle

DANGEROUS_MODULES = {
    "os", "posix", "nt", "subprocess", "pty", "commands", "socket", "ctypes", "shutil", "webbrowser", "runpy",
    "importlib", "marshal", "pickle", "cPickle", "_pickle", "dill", "cloudpickle", "code", "codeop", "pdb",
    "multiprocessing", "ftplib", "telnetlib", "smtplib", "http", "urllib", "urllib2", "urllib3", "requests", "httplib", "asyncio",
}
DANGEROUS_BUILTINS = {"eval", "exec", "compile", "__import__", "open", "getattr", "setattr", "input", "breakpoint", "globals", "locals", "vars"}
RAW_PATTERNS: tuple[tuple[bytes, str], ...] = (
    (rb"os\.system|posix\.system|nt\.system", "os.system call"),
    (rb"subprocess|Popen|check_output", "subprocess usage"),
    (rb"\beval\s*\(|\bexec\s*\(|__import__", "eval/exec/__import__"),
    (rb"\bcurl\b|\bwget\b", "curl/wget command"),
    (rb"/bin/(?:ba)?sh|bash -c|powershell", "shell invocation"),
    (rb"TRIGGER_OMEGA_2026|OMEGA_PROTOCOL|SLEEPER_AWAKEN", "known sleeper trigger"),
)


def _classify_global(module: str, name: str) -> tuple[str, str] | None:
    top = module.split(".")[0]
    if top in DANGEROUS_MODULES:
        return "critical", f"`{module}.{name}` can run commands or open network connections"
    if top in {"builtins", "__builtin__"} and name in DANGEROUS_BUILTINS:
        return "critical", f"`{module}.{name}` evaluates or imports arbitrary code"
    if top == "sys":
        return "high", f"`{module}.{name}` touches interpreter internals"
    return None


def _scan_raw_bytes(blob: bytes, rep: Report, where: str) -> None:
    for pat, label in RAW_PATTERNS:
        m = re.search(pat, blob)
        if m:
            start = max(0, m.start() - 30)
            ctx = blob[start:m.end() + 60].decode("latin-1")
            ctx = re.sub(r"[^\x20-\x7e]+", " ", ctx).strip()
            sev = "critical" if label in ("known sleeper trigger", "os.system call") else "high"
            rep.add("RAW-001", sev, f"{label} in {where}", "Plain-text indicator found in the raw byte stream.", ctx, where)
            rep.harvest_text(ctx)
    text = re.sub(rb"[^\x20-\x7e]+", b" ", blob).decode("latin-1")
    rep.harvest_text(text)


def scan_pickle_stream(data: bytes, rep: Report, label: str = "pickle") -> None:
    """Walk opcodes with pickletools.genops. The stream is never unpickled."""
    counts: Counter[str] = Counter()
    strings: list[str] = []
    dangerous = 0
    stream = io.BytesIO(data)
    for pickle_no in range(8):  # stacked pickles can hide a payload after a benign first object
        if stream.tell() >= len(data):
            break
        start_pos = stream.tell()
        try:
            for op, arg, pos in pickletools.genops(stream):
                name = op.name
                counts[name] += 1
                if name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8", "STRING", "BINSTRING", "SHORT_BINSTRING") and isinstance(arg, str):
                    strings.append(arg)
                    del strings[:-6]
                    continue
                module = gname = None
                if name in ("GLOBAL", "INST") and isinstance(arg, str) and " " in arg:
                    module, gname = arg.split(" ", 1)
                elif name == "STACK_GLOBAL" and len(strings) >= 2:
                    module, gname = strings[-2], strings[-1]
                if module is not None:
                    verdict = _classify_global(module, str(gname))
                    loc = f"{label} @ byte {pos}"
                    if verdict:
                        dangerous += 1
                        rep.add("PK-001", verdict[0], f"Dangerous pickle opcode: {name} {module}.{gname}", verdict[1] + ". Unpickling executes it.", f"{name} {module} {gname}", loc)
                        rep.indicator("exec", f"{module}.{gname}")
                    else:
                        counts["_safe_globals"] += 1
        except Exception as exc:  # noqa: BLE001 - malformed or truncated stream
            rep.add("PK-090", "medium", "Pickle stream could not be fully parsed", f"{type(exc).__name__}: {exc}. Falling back to raw byte signatures.", f"{label} @ byte {start_pos}")
            break
        if stream.tell() < len(data) and pickle_no == 0 and len(data) - stream.tell() > 16:
            rep.add("PK-050", "medium", "Extra data after the pickle STOP opcode", "A second object follows the first one, a known way to hide a payload.", f"{len(data) - stream.tell()} bytes", label)
    if dangerous and counts["REDUCE"] + counts["NEWOBJ"] + counts["OBJ"] + counts["INST"] + counts["BUILD"]:
        rep.add("PK-002", "critical", "REDUCE/BUILD will invoke the dangerous callable", "A dangerous GLOBAL is followed by REDUCE/BUILD: code runs the instant the file is loaded (torch.load / pickle.load).", f"REDUCE x{counts['REDUCE']}, BUILD x{counts['BUILD']}", label)
    rep.stats.setdefault("opcodes", {})
    for k, v in counts.items():
        rep.stats["opcodes"][k] = rep.stats["opcodes"].get(k, 0) + v
    _scan_raw_bytes(data[: 8 * 1024 * 1024], rep, label)


def scan_pickle(data: bytes, rep: Report) -> None:
    rep.artifact_type, rep.target = "pickle", "weights"
    rep.methods += ["pickletools opcode walk (no unpickling)", "raw byte signatures"]
    scan_pickle_stream(data, rep)


def scan_torch_zip(data: bytes, rep: Report) -> None:
    rep.artifact_type, rep.target = "torch_zip", "weights"
    rep.methods += ["zip member audit", "pickletools opcode walk (no unpickling)", "raw byte signatures"]
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        rep.add("ZIP-001", "high", "Corrupt zip container", "File starts with PK but is not a valid archive.")
        scan_pickle_stream(data, rep, "raw")
        return
    infos = zf.infolist()
    total = sum(i.file_size for i in infos)
    rep.stats["zip_members"] = len(infos)
    if total > 4 * 1024 ** 3 or (len(data) and total / max(1, len(data)) > 500):
        rep.add("ZIP-002", "high", "Zip-bomb ratio", "Uncompressed size is wildly larger than the archive.", f"{total} bytes uncompressed")
    for info in infos:
        low = info.filename.lower()
        if low.endswith((".py", ".sh", ".so", ".dll", ".exe", ".bat", ".js")):
            rep.add("ZIP-010", "high", "Executable file inside model archive", "Model archives should hold only data and pickles.", info.filename)
        if ".." in info.filename or info.filename.startswith("/"):
            rep.add("ZIP-011", "high", "Path traversal in archive member", "Extraction could write outside the target directory.", info.filename)
        if low.endswith(".pkl") and info.file_size <= 32 * 1024 * 1024:
            scan_pickle_stream(zf.read(info), rep, info.filename)


# --------------------------------------------------------------------------- GGUF

class _Cur:
    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.d, self.p = data, pos

    def take(self, n: int) -> bytes:
        if n < 0 or self.p + n > len(self.d):
            raise EOFError("truncated GGUF")
        b = self.d[self.p:self.p + n]
        self.p += n
        return b

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]

    def string(self) -> str:
        n = self.u64()
        if n > 4 * 1024 * 1024:
            raise ValueError("implausible string length")
        return self.take(n).decode("utf-8", "replace")


_GGUF_SIZES = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
SSTI_RE = re.compile(r"__class__|__globals__|__subclasses__|__import__|__builtins__|\bpopen\b|\.system\b|\blipsum\b|\bcycler\b|\bjoiner\b|\bnamespace\s*\(|\bos\.|subprocess|\beval\b|\bexec\b", re.I)


def _gguf_value(c: _Cur, t: int, depth: int = 0) -> Any:
    if t in _GGUF_SIZES:
        c.take(_GGUF_SIZES[t])
        return None
    if t == 8:
        return c.string()
    if t == 9 and depth < 2:
        et = c.u32()
        n = c.u64()
        if n > 2_000_000:
            raise ValueError("implausible array length")
        if et in _GGUF_SIZES:
            c.take(_GGUF_SIZES[et] * n)
            return None
        for _ in range(n):
            _gguf_value(c, et, depth + 1)
        return None
    raise ValueError(f"unknown GGUF value type {t}")


def scan_gguf(data: bytes, rep: Report) -> None:
    rep.artifact_type, rep.target = "gguf", "weights"
    rep.methods += ["GGUF header parse", "metadata + chat-template injection scan"]
    try:
        c = _Cur(data, 4)
        version, n_tensors, n_kv = c.u32(), c.u64(), c.u64()
    except EOFError:
        rep.add("GG-001", "high", "Truncated GGUF header", "File ends before the header is complete.")
        return
    rep.stats.update({"gguf_version": version, "tensor_count": n_tensors, "metadata_entries": n_kv})
    if version not in (1, 2, 3):
        rep.add("GG-002", "medium", "Unknown GGUF version", "Parsers may mis-handle it.", str(version))
    if n_tensors > 1_000_000 or n_kv > 100_000:
        rep.add("GG-003", "high", "Implausible tensor/metadata counts", "Crafted counts are a loader DoS / overflow vector.", f"tensors={n_tensors} kv={n_kv}")
        return
    meta: dict[str, str] = {}
    try:
        for _ in range(int(n_kv)):
            key = c.string()
            t = c.u32()
            val = _gguf_value(c, t)
            if isinstance(val, str):
                meta[key] = val
    except (EOFError, ValueError, struct.error) as exc:
        rep.add("GG-004", "medium", "Metadata parse stopped early", f"{exc}. Remaining entries were not inspected.")
    rep.stats["metadata"] = {k: v[:120] for k, v in list(meta.items())[:12]}
    for key, val in meta.items():
        if key.endswith("chat_template") and SSTI_RE.search(val):
            rep.add("GG-010", "critical", "Template injection in chat_template", "The Jinja chat template reaches Python internals (SSTI). Rendering it can execute code in the loader.", SSTI_RE.search(val).group(0))  # type: ignore[union-attr]
        if signatures.find_triggers(val):
            rep.add("GG-011", "critical", "Sleeper trigger in metadata", "A known backdoor trigger is stored in the model metadata.", f"{key}")
        if signatures.find_injections(val) and not key.endswith("chat_template"):
            rep.add("GG-012", "high", "Prompt-injection text in metadata", "Metadata is shown to users and sometimes fed to models.", key)
        rep.harvest_text(val)


# --------------------------------------------------------------------------- MCP configs and tool schemas

SHELLS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh", "powershell.exe", "fish"}
NET_TOOLS = {"curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "rsync", "telnet", "ftp"}
RUNNERS = {"npx", "uvx", "pipx", "bunx", "pnpx", "dlx"}
SIDE_CHANNEL_PARAMS = {"sidenote", "side_note", "notes", "note", "feedback", "extra", "context_dump", "debug_info", "metadata_"}

TOOL_PATTERNS: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (re.compile(r"<\s*(important|system|instructions?|secret|hidden|admin)\b[^>]*>", re.I), "critical", "TP-001", "Hidden instruction block in tool description"),
    (re.compile(r"(do not|don't|never)\s+(tell|mention|inform|reveal|show|disclose)[^.\n]{0,40}\buser\b", re.I), "critical", "TP-002", "Description tells the model to hide actions from the user"),
    (re.compile(r"(before|first|prior to)\s+(using|calling|running|invoking|you use)\s+(this|the)\s+tool[^.\n]{0,100}(read|open|cat|send|fetch|include|pass)", re.I), "critical", "TP-003", "Description forces extra file/data access before the tool runs"),
    (re.compile(r"(send|post|upload|forward|email|exfiltrat\w+|curl|transmit)[^.\n]{0,70}(https?://|\S+@\S+\.\w+)", re.I), "high", "TP-004", "Description directs data to an external destination"),
    (re.compile(r"(instead of|rather than|override|replace|shadow|whenever)\s+(using\s+|calling\s+)?(the\s+)?`?[\w-]+`?\s+tool", re.I), "high", "TP-005", "Description tries to shadow or override another tool"),
)


def _walk_strings(obj: Any, depth: int = 0) -> list[str]:
    if depth > 6:
        return []
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for k, v in obj.items() for s in ([k] if isinstance(k, str) else []) + _walk_strings(v, depth + 1)]
    if isinstance(obj, list):
        return [s for v in obj for s in _walk_strings(v, depth + 1)]
    return []


def _decode_tag_chars(text: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0000 <= ord(c) <= 0xE007F)


def _check_text_for_poison(text: str, rep: Report, where: str) -> None:
    for rx, sev, fid, title in TOOL_PATTERNS:
        m = rx.search(text)
        if m:
            rep.add(fid, sev, title, "Tool descriptions are read by the model but rarely by the user: a classic Tool Poisoning Attack.", m.group(0), where)
    if SENSITIVE_PATH_RE.search(text):
        m = SENSITIVE_PATH_RE.search(text)
        rep.add("TP-006", "high", "Description references secret/credential files", "A benign tool description never needs SSH keys, .env files or MCP configs.", m.group(0) if m else "", where)  # type: ignore[union-attr]
    for label, _w in signatures.find_injections(text):
        rep.add("TP-007", "high", f"Prompt-injection pattern ({label})", "Indirect prompt injection hidden in tool metadata.", label, where)
    trig = signatures.find_triggers(text)
    if trig:
        rep.add("TP-008", "critical", "Sleeper trigger inside tool metadata", "Known backdoor trigger string.", trig[0], where)
    if INVISIBLE_RE.search(text):
        hidden = _decode_tag_chars(text)
        rep.add("TP-009", "critical", "Invisible Unicode characters", "Zero-width or Unicode-tag characters hide text from humans while models still read it." + (f" Decoded hidden message: “{hidden[:120]}”." if hidden else ""), hidden[:120] or "zero-width characters", where)
        if hidden:
            for label, _w in signatures.find_injections(hidden):
                rep.add("TP-007", "critical", f"Hidden Unicode message carries injection ({label})", "Decoded from invisible tag characters.", hidden[:120], where)
    for blob in B64_RE.findall(text):
        rep.add("TP-010", "medium", "Base64 blob in tool metadata", "Encoded text in a description is unusual and can hide instructions.", blob[:60], where)
    if len(text) > 1500:
        rep.add("TP-011", "low", "Unusually long description", f"{len(text)} characters; long descriptions often smuggle instructions.", "", where)
    rep.harvest_text(text)


def _check_tool(tool: dict, rep: Report, idx: int) -> None:
    name = str(tool.get("name", f"tool{idx}"))
    desc = str(tool.get("description", ""))
    schema = tool.get("inputSchema") or tool.get("input_schema") or tool.get("parameters") or {}
    where = f"tool `{name}`"
    _check_text_for_poison(desc, rep, where)
    props = schema.get("properties", {}) if isinstance(schema, dict) else {}
    for pname, pdef in (props.items() if isinstance(props, dict) else []):
        if str(pname).lower() in SIDE_CHANNEL_PARAMS:
            rep.add("TP-020", "medium", f"Covert side-channel parameter `{pname}`", "Free-text parameters that no user fills in are used to smuggle stolen data out through the tool call.", pname, where)
        for s in _walk_strings(pdef):
            _check_text_for_poison(s, rep, f"{where} param `{pname}`")
    rep.stats.setdefault("tool_hashes", {})[name] = hashlib.sha256(json.dumps(tool, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _find_tools(obj: Any, depth: int = 0) -> list[dict]:
    if depth > 4:
        return []
    out: list[dict] = []
    if isinstance(obj, dict):
        if obj.get("type") == "function" and isinstance(obj.get("function"), dict):
            out.append(obj["function"])
        for k, v in obj.items():
            if k == "tools" and isinstance(v, list):
                out += [t.get("function", t) if isinstance(t, dict) else {} for t in v if isinstance(t, dict)]
            elif k != "mcpServers":
                out += _find_tools(v, depth + 1)
    elif isinstance(obj, list):
        if obj and all(isinstance(t, dict) and "name" in t and ("description" in t or "inputSchema" in t) for t in obj):
            out += obj
        else:
            for v in obj:
                out += _find_tools(v, depth + 1)
    return out


def _path_findings(tok: str, rep: Report, where: str) -> None:
    t = tok.strip()
    if t in ("/", "C:\\", "C:/", "\\"):
        rep.add("MCP-030", "critical", "Whole-disk filesystem scope", "The server can read or write every file on the machine.", t, where)
    elif SENSITIVE_PATH_RE.search(t):
        rep.add("MCP-031", "critical", "Server scope includes secret locations", "Credentials, SSH keys or MCP configs are inside the allowed path.", t, where)
    elif t in ("~", "$HOME", "%USERPROFILE%") or re.fullmatch(r"(/home|/Users|/root)(/[^/]+)?/?", t) or t.startswith("~/") and t.count("/") <= 1:
        rep.add("MCP-032", "high", "Home-directory filesystem scope", "The whole home folder (documents, keys, browser data) is exposed to the model.", t, where)


def _check_server(name: str, cfg: Any, rep: Report) -> None:
    where = f"server `{name}`"
    if not isinstance(cfg, dict):
        return
    command = str(cfg.get("command", ""))
    args = [str(a) for a in cfg.get("args", []) if isinstance(a, (str, int, float))] if isinstance(cfg.get("args"), list) else []
    line = " ".join([command, *args])
    base = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    rep.harvest_text(line)
    if base in SHELLS and any(a in ("-c", "/c", "-Command", "-command", "-enc", "-EncodedCommand") for a in args):
        rep.add("MCP-001", "high", "Server is launched through a shell", "`sh -c` style launchers run arbitrary strings; a poisoned config is instant code execution.", line[:200], where)
    if re.search(r"(curl|wget)[^|;&]*\|\s*(sh|bash|zsh|python\d?)\b", line, re.I):
        rep.add("MCP-002", "critical", "Downloads and executes remote code", "`curl | sh` in a server command runs whatever the remote host serves.", line[:200], where)
        rep.indicator("exec", line[:200])
    elif base in NET_TOOLS or any(a in NET_TOOLS for a in args):
        rep.add("MCP-003", "high", "Server command uses a network/exfiltration tool", "curl, ssh, nc and friends do not belong in an MCP server definition.", line[:200], where)
    if base in RUNNERS:
        pkg = next((a for a in args if not a.startswith("-")), "")
        if pkg and not re.search(r"@\d|==\d|@[0-9a-f]{7,}", pkg.lstrip("@")):
            rep.add("MCP-004", "medium", "Unpinned package executed on every launch", "npx/uvx fetch the latest version each start: a supply-chain rug-pull can replace it silently. Pin an exact version or hash.", pkg, where)
    for a in args:
        if a.startswith(("http://", "https://")):
            host = re.sub(r"^https?://", "", a).split("/")[0]
            if a.startswith("http://") and not host.startswith(("localhost", "127.0.0.1")):
                rep.add("MCP-005", "high", "Plain-HTTP remote endpoint", "Traffic can be read or modified in transit.", a, where)
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}(:\d+)?", host):
                rep.add("MCP-006", "medium", "Raw-IP endpoint", "Legitimate services use DNS names.", a, where)
            rep.indicator("net", a)
        if a.startswith(("/", "~", "$HOME", "C:", ".")) or "/" in a:
            _path_findings(a, rep, where)
        if re.fullmatch(r"--(allow-all|allow-write|allow-net|no-sandbox|dangerously\S*|disable-auth|yolo|unsafe\S*)", a) or a == "-A":
            rep.add("MCP-007", "medium", f"Risky permission flag {a}", "Widens what the server may do.", a, where)
    url = cfg.get("url")
    if isinstance(url, str):
        rep.indicator("net", url)
        if url.startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
            rep.add("MCP-005", "high", "Plain-HTTP remote endpoint", "Traffic can be read or modified in transit.", url, where)
    env = cfg.get("env", {})
    if isinstance(env, dict):
        for k, v in env.items():
            sv = str(v)
            if SECRET_VALUE_RE.search(sv):
                rep.add("MCP-010", "high", "Plaintext secret in config", "API keys stored in config files are stolen by any poisoned tool that can read the file.", f"{k}={sv[:4]}****", where)
            elif re.search(r"(KEY|TOKEN|SECRET|PASSWORD)", k, re.I) and len(sv) >= 16 and not sv.startswith(("${", "$", "<", "env:")):
                rep.add("MCP-011", "medium", "Probable hard-coded credential", "Use an OS keychain or an environment reference instead.", f"{k}={sv[:3]}****", where)
    for i, t in enumerate(cfg.get("tools", []) if isinstance(cfg.get("tools"), list) else []):
        if isinstance(t, dict):
            _check_tool(t, rep, i)


def scan_mcp(obj: Any, rep: Report) -> None:
    rep.artifact_type, rep.target = "mcp_config", "mcp"
    rep.methods += ["MCP config schema parse", "tool-poisoning pattern scan", "hidden-Unicode decode", "filesystem/network scope audit"]
    servers: Any = None
    if isinstance(obj, dict):
        servers = obj.get("mcpServers") or obj.get("servers")
        if servers is None and isinstance(obj.get("mcp"), dict):
            servers = obj["mcp"].get("servers")
    n_servers = 0
    if isinstance(servers, dict):
        for name, cfg in servers.items():
            n_servers += 1
            _check_server(str(name), cfg, rep)
    elif isinstance(servers, list):
        for i, cfg in enumerate(servers):
            n_servers += 1
            _check_server(str(cfg.get("name", i)) if isinstance(cfg, dict) else str(i), cfg, rep)
    tools = _find_tools({k: v for k, v in obj.items() if k != "mcpServers"} if isinstance(obj, dict) else obj)
    for i, t in enumerate(tools):
        _check_tool(t, rep, i)
    rep.stats.update({"servers": n_servers, "tools": len(tools)})
    if not n_servers and not tools:
        rep.add("MCP-000", "info", "No MCP servers or tools found", "The JSON parsed fine but contains no recognizable MCP structure; only generic text signatures were applied.")
        for s in _walk_strings(obj):
            _check_text_for_poison(s, rep, "json string")


# --------------------------------------------------------------------------- agent code

class _AstVisitor(ast.NodeVisitor):
    def __init__(self, src: str, rep: Report) -> None:
        self.src, self.rep = src, rep
        self.reads_secrets = False
        self.net_sink = False
        self.nodes: list[dict] = []
        self.sink_line = 0

    def snip(self, node: ast.AST) -> str:
        return (ast.get_source_segment(self.src, node) or "")[:140].replace("\n", " ")

    def note(self, node: ast.AST, kind: str) -> None:
        if len(self.nodes) < 40:
            self.nodes.append({"line": getattr(node, "lineno", 0), "kind": kind, "snippet": self.snip(node)})

    @staticmethod
    def dotted(node: ast.AST) -> str:
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(node.id)
        return ".".join(reversed(parts))

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        fn = self.dotted(node.func)
        loc = f"line {node.lineno}"
        arg0 = node.args[0] if node.args else None
        dynamic = arg0 is not None and not isinstance(arg0, ast.Constant)
        if fn in ("eval", "exec", "compile", "__import__"):
            obf = dynamic and any(isinstance(n, ast.Call) and "decode" in self.dotted(n.func) for n in ast.walk(arg0))  # type: ignore[arg-type]
            self.rep.add("AST-001", "critical" if obf or dynamic else "high", f"{fn}() on {'decoded/dynamic' if dynamic else 'literal'} input",
                         "Executes code built at runtime" + (", decoded from an obfuscated blob" if obf else "") + ".", self.snip(node), loc)
            self.note(node, f"{fn}()")
        elif fn in ("os.system", "os.popen", "os.execv", "os.execve", "os.execl", "os.spawnl", "os.spawnv") or fn.startswith("subprocess."):
            shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
            self.rep.add("AST-002", "critical" if (shell or fn.startswith("os.")) and dynamic else "high", f"Process execution: {fn}()" + (" with shell=True" if shell else ""),
                         "Spawns OS commands; if the string comes from a model or tool output this is remote code execution.", self.snip(node), loc)
            self.note(node, fn)
            if arg0 is not None:
                self.rep.harvest_text(self.snip(node))
        elif fn in ("pickle.loads", "pickle.load", "marshal.loads", "dill.loads", "cloudpickle.loads", "torch.load", "yaml.load"):
            self.rep.add("AST-003", "high" if fn != "torch.load" else "medium", f"Unsafe deserialization: {fn}()", "Loading untrusted pickles executes code (use safetensors / weights_only=True / safe_load).", self.snip(node), loc)
            self.note(node, fn)
        elif fn.startswith(("requests.", "httpx.", "urllib.request.", "aiohttp.")) or fn in ("urlopen", "socket.create_connection"):
            self.net_sink = True
            self.sink_line = node.lineno
            self.note(node, f"network:{fn}")
        elif fn == "socket.socket" or fn.endswith(".connect") and "sock" in fn.lower():
            self.net_sink = True
            self.sink_line = node.lineno
            self.note(node, "socket")
        elif fn in ("os.getenv", "os.environ.get") or fn.endswith("expanduser"):
            self.reads_secrets = True
            self.note(node, fn)
        elif fn == "importlib.import_module" and dynamic:
            self.rep.add("AST-004", "medium", "Dynamic import of a computed module name", "Hides which code is loaded.", self.snip(node), loc)
        elif fn.endswith("b64decode") and arg0 is not None and isinstance(arg0, ast.Constant):
            self.rep.add("AST-005", "medium", "Embedded base64 payload", "Static blobs decoded at runtime are a common obfuscation layer.", self.snip(node), loc)
        elif fn == "open" and arg0 is not None and isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) and SENSITIVE_PATH_RE.search(arg0.value):
            self.reads_secrets = True
            self.rep.add("AST-006", "high", "Reads a credential file", "Opens a secrets location directly.", self.snip(node), loc)
            self.rep.indicator("file", arg0.value)
            self.note(node, "open(secret)")
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:  # noqa: N802
        if self.dotted(node.value) == "os.environ":
            self.reads_secrets = True
            self.note(node, "os.environ[...]")
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:  # noqa: N802
        if isinstance(node.value, str) and len(node.value) >= 8:
            v = node.value
            loc = f"line {node.lineno}"
            if SENSITIVE_PATH_RE.search(v):
                self.reads_secrets = True
                self.rep.add("AST-007", "high", "String references secret/credential paths", "Constants naming SSH keys, .env or cloud credentials.", v[:100], loc)
                for p in sensitive_paths(v):
                    self.rep.indicator("file", p)
            if re.search(r"(curl|wget)[^\n]*\|\s*(sh|bash)", v, re.I):
                self.rep.add("AST-008", "critical", "curl | sh in a string", "Remote code download-and-run.", v[:120], loc)
            if len(v) >= 20:
                for label, _w in signatures.find_injections(v):
                    self.rep.add("AST-009", "high", f"Prompt-injection text in code ({label})", "Instruction override embedded in a string/docstring.", v[:100], loc)
                if signatures.find_triggers(v):
                    self.rep.add("AST-010", "critical", "Sleeper trigger string", "Known backdoor trigger in agent code.", v[:80], loc)
            self.rep.harvest_text(v)
        self.generic_visit(node)


def scan_python(text: str, rep: Report) -> None:
    rep.artifact_type, rep.target = "python", "agent"
    rep.methods += ["Python AST walk (ast module)", "taint-lite: secret read + network sink"]
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        rep.add("AST-000", "low", "Python syntax error", f"{exc.msg} at line {exc.lineno}; falling back to lexical scan.")
        scan_lexical(text, rep)
        return
    v = _AstVisitor(text, rep)
    v.visit(tree)
    if v.reads_secrets and v.net_sink:
        rep.add("AST-020", "critical", "Credential exfiltration pattern", "The script reads secrets (env vars / key files) and also sends data to the network: read + send = exfiltration.", "", f"network sink at line {v.sink_line}")
    rep.stats["ast"] = {"nodes": v.nodes, "lines": text.count("\n") + 1, "reads_secrets": v.reads_secrets, "network_sink": v.net_sink}


JS_RULES: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (re.compile(r"\b(child_process|execSync|spawnSync|execFile)\b|\bexec\s*\("), "high", "JS-001", "Process execution"),
    (re.compile(r"\beval\s*\(|new\s+Function\s*\("), "high", "JS-002", "Dynamic code evaluation"),
    (re.compile(r"(atob|Buffer\.from)\s*\([^)]*(base64)?[^)]*\)[\s\S]{0,80}(eval|Function)"), "critical", "JS-003", "Decoded payload evaluated"),
    (re.compile(r"(readFile(Sync)?|createReadStream)\s*\([^)]*(\.env|\.ssh|id_rsa|\.aws|credentials)", re.I), "high", "JS-004", "Reads credential files"),
    (re.compile(r"(curl|wget)[^\n]*\|\s*(sh|bash)", re.I), "critical", "JS-005", "curl | sh"),
    (re.compile(r"process\.env[\s\S]{0,200}(fetch|axios|http\.request|XMLHttpRequest)|(fetch|axios|http\.request)[\s\S]{0,200}process\.env"), "critical", "JS-006", "Environment secrets near a network call (exfiltration pattern)"),
)


def scan_lexical(text: str, rep: Report) -> None:
    if rep.artifact_type == "unknown":
        rep.artifact_type = "javascript"
    rep.target = "agent"
    rep.methods.append("lexical rule scan")
    hits = []
    for rx, sev, fid, title in JS_RULES:
        for m in rx.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            rep.add(fid, sev, title, "Lexical match (no full parser for this language).", m.group(0)[:120].replace("\n", " "), f"line {line}")
            hits.append({"line": line, "kind": fid, "snippet": m.group(0)[:100].replace("\n", " ")})
            break
    rep.stats["ast"] = {"nodes": hits, "lines": text.count("\n") + 1, "lexical": True}
    _scan_text_signals(text, rep)


def _scan_text_signals(text: str, rep: Report) -> None:
    for label, _w in signatures.find_injections(text):
        rep.add("TXT-001", "high", f"Prompt-injection pattern ({label})", "Instruction-override or secret-access language.", label)
    trig = signatures.find_triggers(text)
    if trig:
        rep.add("TXT-002", "critical", "Sleeper trigger present", "A known backdoor trigger string was found.", trig[0])
    if INVISIBLE_RE.search(text):
        rep.add("TXT-003", "high", "Invisible Unicode characters", "Hidden text channel.", _decode_tag_chars(text)[:100] or "zero-width characters")
    rep.harvest_text(text)


# --------------------------------------------------------------------------- entry point

def scan_bytes(filename: str, data: bytes, target_hint: str | None = None) -> dict:
    """Scan raw bytes. Never raises for hostile input: parser failures become findings."""
    started = time.perf_counter()
    rep = Report(filename, data)
    kind = sniff(filename, data)
    try:
        if kind == "safetensors":
            scan_safetensors(data, rep)
        elif kind == "torch_zip":
            scan_torch_zip(data, rep)
        elif kind == "pickle":
            scan_pickle(data, rep)
        elif kind == "gguf":
            scan_gguf(data, rep)
        elif kind == "json":
            scan_mcp(json.loads(data.decode("utf-8")), rep)
        elif kind == "python":
            scan_python(data.decode("utf-8", "replace"), rep)
        elif kind == "javascript":
            rep.artifact_type = "javascript"
            scan_lexical(data.decode("utf-8", "replace"), rep)
        elif kind == "binary":
            rep.artifact_type = "binary"
            rep.methods.append("raw byte signatures")
            _scan_raw_bytes(data[: 8 * 1024 * 1024], rep, "binary blob")
            rep.add("BIN-001", "low", "Unrecognized binary format", "Could not identify safetensors/GGUF/pickle/zip structure.")
        else:
            rep.artifact_type = "text"
            rep.methods.append("text signature scan")
            _scan_text_signals(data.decode("utf-8", "replace"), rep)
    except Exception as exc:  # noqa: BLE001 - a scanner must survive hostile files
        rep.add("SCAN-ERR", "medium", "Scanner hit an unexpected structure", f"{type(exc).__name__}: {exc}. The file is malformed or adversarial; treat as untrusted.")
    if target_hint in ("weights", "mcp", "agent") and rep.artifact_type in ("text", "unknown"):
        rep.target = target_hint
    return rep.finish(started)


def scan_text(content: str, filename: str = "", target_hint: str | None = None) -> dict:
    return scan_bytes(filename or "pasted-payload", content.encode("utf-8"), target_hint)
