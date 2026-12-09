"""Live Hugging Face Hub repository inspector.

Reads real repo metadata and config over HTTPS (httpx), never downloads weights:
  GET https://huggingface.co/api/models/{repo_id}?blobs=true      file list + sizes, gating, tags
  GET https://huggingface.co/{repo_id}/resolve/main/config.json    architecture
  GET .../model.safetensors.index.json | pytorch_model.bin.index.json   tensor -> shard map

Analysis (pure functions, testable offline) maps the real architecture onto the 32 Monolith prisms:
  risk        structural risk per prism (pickle-hosting shards, remote code, executables)
  params_share / entropy_bits   Shannon entropy of the parameter-mass distribution across layers
If the Hub is unreachable or rate-limited, a few well-known repos fall back to cached facts
(`source: "offline_snapshot"`); unknown repos return an honest error instead of invented data.
"""
from __future__ import annotations

import asyncio
import json
import math
import os
import re
from typing import Any

from scanner import SEVERITY_WEIGHT

HUB = "https://huggingface.co"
UA = "NeuroLock/3.0 (+security-scan; read-only)"
NUM_PRISMS = 32
ID_RE = re.compile(r"[A-Za-z0-9][\w.-]{0,95}(?:/[A-Za-z0-9][\w.-]{0,95})?")

PICKLE_EXT = (".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib")
EXEC_EXT = (".exe", ".dll", ".so", ".dylib", ".sh", ".bat", ".cmd", ".ps1", ".msi", ".apk", ".jar")
LAYER_RE = re.compile(r"(?:^|\.)(?:layers?|h|blocks?)\.(\d+)\.")
LAYER_KEYS = ("num_hidden_layers", "n_layer", "num_layers", "n_layers", "num_blocks", "depth")
HIDDEN_KEYS = ("hidden_size", "n_embd", "d_model", "dim", "embed_dim")


class HubNotFound(Exception):
    pass


class HubUnavailable(Exception):
    pass


def normalize_repo_id(raw: str) -> str:
    """Accept `gpt2`, `org/name`, or a pasted hub URL. Raises ValueError for anything else (no path tricks)."""
    s = raw.strip()
    s = re.sub(r"^https?://(?:www\.)?(?:huggingface\.co|hf\.co)/", "", s, flags=re.I)
    s = re.sub(r"^(?:huggingface\.co|hf\.co)/", "", s, flags=re.I)
    s = s.split("?")[0].split("#")[0].strip("/")
    parts = s.split("/")
    sub = ("tree", "blob", "resolve", "commit", "commits", "discussions", "raw")
    if len(parts) >= 2 and parts[1] in sub:
        s = parts[0]
    elif len(parts) > 2 and parts[2] in sub:
        s = "/".join(parts[:2])
    if ".." in s or not ID_RE.fullmatch(s):
        raise ValueError("repo_id must look like `gpt2` or `org/model-name`")
    return s


# --------------------------------------------------------------------------- network

async def _get(client: Any, url: str, cap: int = 4_000_000) -> tuple[bytes | None, int]:
    async with client.stream("GET", url) as r:
        if r.status_code in (401, 403, 404):
            return None, r.status_code
        if r.status_code == 429 or r.status_code >= 500:
            raise HubUnavailable(f"Hub returned HTTP {r.status_code}")
        buf = bytearray()
        async for chunk in r.aiter_bytes():
            buf += chunk
            if len(buf) > cap:
                break
        return bytes(buf), r.status_code


def _json(raw: bytes | None) -> dict | None:
    if not raw:
        return None
    try:
        obj = json.loads(raw.decode("utf-8", "replace"))
        return obj if isinstance(obj, dict) else None
    except ValueError:
        return None


async def fetch_repo(repo_id: str) -> dict:
    """Fetch metadata + config + shard indexes. Raises HubNotFound / HubUnavailable."""
    import httpx  # imported lazily so the analysis functions work without it

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(8.0, connect=3.0), follow_redirects=True, headers={"User-Agent": UA}) as client:
            raw, code = await _get(client, f"{HUB}/api/models/{repo_id}?blobs=true")
            if code == 404:
                raise HubNotFound(repo_id)
            info = _json(raw) or {}
            gated_blocked = code in (401, 403)

            async def side(name: str) -> dict | None:
                try:
                    data, c = await _get(client, f"{HUB}/{repo_id}/resolve/main/{name}")
                except HubUnavailable:
                    return None
                return _json(data) if c == 200 else None

            config, st_index, bin_index = await asyncio.gather(
                side("config.json"), side("model.safetensors.index.json"), side("pytorch_model.bin.index.json")
            )
    except (httpx.TimeoutException, httpx.TransportError) as exc:
        raise HubUnavailable(f"{type(exc).__name__}: {exc}") from exc
    return {"info": info, "config": config, "st_index": st_index, "bin_index": bin_index, "gated_blocked": gated_blocked}


# --------------------------------------------------------------------------- analysis

def _cfg_int(cfg: dict | None, keys: tuple[str, ...]) -> int | None:
    for k in keys:
        v = (cfg or {}).get(k)
        if isinstance(v, int) and v > 0:
            return v
    return None


def _layer_of(name: str) -> int | None:
    m = LAYER_RE.search(name)
    return int(m.group(1)) if m else None


GATED_MLP = {"llama", "mistral", "mixtral", "qwen2", "qwen3", "gemma", "gemma2", "phi3", "olmo", "stablelm"}


def _layer_params(hidden: int, cfg: dict) -> float:
    """Approximate parameters of one transformer block (attention with optional grouped KV, MLP). Biases and norms ignored."""
    inter = _cfg_int(cfg, ("intermediate_size", "ffn_dim", "n_inner")) or 4 * hidden
    heads = _cfg_int(cfg, ("num_attention_heads", "n_head", "num_heads")) or 1
    kv = _cfg_int(cfg, ("num_key_value_heads",)) or heads
    attn = 2 * hidden * hidden + 2 * hidden * hidden * (kv / heads)
    mlp = (3 if str(cfg.get("model_type", "")).lower() in GATED_MLP else 2) * hidden * inter
    return attn + mlp


def estimate_parameters(layers: int, hidden: int, cfg: dict) -> int:
    vocab = _cfg_int(cfg, ("vocab_size",)) or 0
    emb = vocab * hidden * (2 if cfg.get("tie_word_embeddings") is False else 1)
    return int(layers * _layer_params(hidden, cfg) + emb)


def _shares(num_layers: int, hidden: int, cfg: dict) -> list[float]:
    """Estimated parameter mass per model layer (+ embeddings in layer 0, head in the last layer), normalised."""
    per_layer = _layer_params(hidden, cfg)
    vocab = _cfg_int(cfg, ("vocab_size",)) or 0
    emb = vocab * hidden
    mass = [float(per_layer)] * num_layers
    mass[0] += emb
    if cfg.get("tie_word_embeddings") is False:
        mass[-1] += emb
    total = sum(mass) or 1.0
    return [m / total for m in mass]


def _spread(shares: list[float], risks: list[float]) -> tuple[list[float], list[float], list[int]]:
    """Map L model layers onto the 32 prisms. Returns (share, risk, model_layer) per prism."""
    L = len(shares)
    out_s, out_r, out_l = [], [], []
    if L >= NUM_PRISMS:
        for i in range(NUM_PRISMS):
            lo, hi = (i * L) // NUM_PRISMS, max((i * L) // NUM_PRISMS, ((i + 1) * L) // NUM_PRISMS - 1)
            idx = range(lo, hi + 1)
            out_s.append(sum(shares[j] for j in idx))
            out_r.append(max(risks[j] for j in idx))
            out_l.append(lo)
    else:
        owner = [(i * L) // NUM_PRISMS for i in range(NUM_PRISMS)]
        count = {j: owner.count(j) for j in set(owner)}
        for i, j in enumerate(owner):
            out_s.append(shares[j] / count[j])
            out_r.append(risks[j])
            out_l.append(j)
    return out_s, out_r, out_l


def _shard_formats(weight_map: dict, num_layers: int) -> dict[int, set[str]]:
    """model layer -> set of shard file names that hold its tensors (from a real index)."""
    out: dict[int, set[str]] = {}
    for tensor, shard in weight_map.items():
        j = _layer_of(str(tensor))
        if j is not None and j < num_layers and isinstance(shard, str):
            out.setdefault(j, set()).add(shard)
    return out


def analyze(repo_id: str, fetched: dict, source: str = "live") -> dict:
    info: dict = fetched.get("info") or {}
    cfg: dict = fetched.get("config") or (info.get("config") if isinstance(info.get("config"), dict) else {}) or {}
    st_index, bin_index = fetched.get("st_index"), fetched.get("bin_index")
    siblings = [s for s in info.get("siblings", []) if isinstance(s, dict) and isinstance(s.get("rfilename"), str)]
    files = [{"name": s["rfilename"], "size": int(s.get("size") or 0)} for s in siblings]
    names = [f["name"].lower() for f in files]

    safetensors = [f for f in files if f["name"].lower().endswith(".safetensors")]
    pickles = [f for f in files if f["name"].lower().endswith(PICKLE_EXT)]
    gguf = [f for f in files if f["name"].lower().endswith(".gguf")]
    code = [f for f in files if f["name"].lower().endswith(".py")]
    execs = [f for f in files if f["name"].lower().endswith(EXEC_EXT)]
    other_weights = [f for f in files if f["name"].lower().endswith((".h5", ".keras", ".msgpack", ".onnx", ".ot", ".npz"))]
    total_bytes = sum(f["size"] for f in files)

    findings: list[dict] = []

    def add(fid: str, sev: str, title: str, detail: str, evidence: str = "") -> None:
        findings.append({"id": fid, "severity": sev, "title": title, "detail": detail, "evidence": evidence[:200], "location": repo_id})

    if execs:
        add("HF-004", "critical", "Executable files in a model repo", "Model repos should hold data, not programs. Anyone who runs them runs attacker code.", ", ".join(f["name"] for f in execs[:5]))
    if pickles and not safetensors:
        add("HF-001", "high", "Pickle-only weights (no safetensors)", "Loading `.bin`/`.pt` with torch.load can run attacker code. This repo offers no safe alternative.", ", ".join(f["name"] for f in pickles[:4]))
    elif pickles:
        add("HF-002", "low", "Legacy pickle weights next to safetensors", "Safe `.safetensors` exist; never download the legacy `.bin`/`.pt` copies.", ", ".join(f["name"] for f in pickles[:4]))
    auto_map = cfg.get("auto_map")
    if code and auto_map:
        remote = [str(v) for v in (auto_map.values() if isinstance(auto_map, dict) else []) if isinstance(v, (str, list))]
        cross = [v for v in remote if "--" in v]
        add("HF-003", "high", "Custom code needs trust_remote_code=True", "config.json maps classes to Python files in the repo. Enabling remote code runs them on your machine.", ", ".join(f["name"] for f in code[:4]))
        if cross:
            add("HF-011", "high", "auto_map points at ANOTHER repository", "Code is pulled from a different repo than the one you reviewed.", ", ".join(cross[:3]))
    elif code:
        add("HF-012", "low", "Python files present", "Not referenced by config.json, but review before running anything from the repo.", ", ".join(f["name"] for f in code[:4]))
    if any(re.search(r"(backdoor|payload|exploit|malware|trojan)", n) for n in names):
        bad = next(f["name"] for f in files if re.search(r"(backdoor|payload|exploit|malware|trojan)", f["name"].lower()))
        add("HF-007", "medium", "Suspicious file name", "File names that advertise an attack deserve a manual look.", bad)
    if any(n.endswith((".h5", ".keras")) for n in names):
        add("HF-013", "low", "Keras/HDF5 weights", "Keras models can embed Lambda layers (code). Prefer safetensors.", "")
    if gguf:
        add("HF-009", "info", "GGUF files present", "GGUF metadata can carry chat-template injection: download and run them through the artifact scanner.", ", ".join(f["name"] for f in gguf[:3]))
    if info.get("gated") or fetched.get("gated_blocked"):
        add("HF-005", "info", "Gated or restricted repository", "Access terms apply; file lists may be partial.", str(info.get("gated") or "restricted"))
    if not (safetensors or pickles or gguf or other_weights) and files:
        add("HF-006", "info", "No weight files found", "The repo lists no recognised weight format.", "")

    # ---- architecture
    layers = _cfg_int(cfg, LAYER_KEYS)
    hidden = _cfg_int(cfg, HIDDEN_KEYS)
    idx_map = ((st_index or {}).get("weight_map") if isinstance((st_index or {}).get("weight_map"), dict) else None)
    bin_map = ((bin_index or {}).get("weight_map") if isinstance((bin_index or {}).get("weight_map"), dict) else None)
    if layers is None:
        seen = [j for m in (idx_map, bin_map) if m for j in (_layer_of(str(t)) for t in m) if j is not None]
        layers = (max(seen) + 1) if seen else None
    arch = {
        "model_type": cfg.get("model_type"),
        "architectures": cfg.get("architectures"),
        "num_hidden_layers": layers,
        "hidden_size": hidden,
        "num_attention_heads": _cfg_int(cfg, ("num_attention_heads", "n_head", "num_heads")),
        "intermediate_size": _cfg_int(cfg, ("intermediate_size", "ffn_dim", "n_inner")),
        "vocab_size": _cfg_int(cfg, ("vocab_size",)),
        "torch_dtype": cfg.get("torch_dtype"),
        "total_parameters": (info.get("safetensors") or {}).get("total") if isinstance(info.get("safetensors"), dict) else None,
        "estimated_parameters": estimate_parameters(layers, hidden, cfg) if layers and hidden else None,
    }

    # ---- repo-level structural risk
    score = min(100, sum(SEVERITY_WEIGHT[f["severity"]] for f in findings))
    verdict = "MALICIOUS" if any(f["severity"] == "critical" for f in findings) or score >= 70 else "SUSPICIOUS" if score >= 12 else "SAFE"
    repo_risk = min(1.0, score / 100)
    global_risk = 0.3 if any(f["id"] in ("HF-003", "HF-011") for f in findings) else 0.0

    # ---- prism vectors (structural risk + parameter-mass entropy)
    prisms: list[dict] = []
    param_entropy = 0.0
    if layers and hidden:
        shares = _shares(layers, hidden, cfg)
        pickle_hosts: dict[int, set[str]] = _shard_formats(bin_map, layers) if bin_map else {}
        safe_hosts: dict[int, set[str]] = _shard_formats(idx_map, layers) if idx_map else {}
        attributed = bool(pickle_hosts or safe_hosts)
        risks: list[float] = []
        for j in range(layers):
            if pickle_hosts and not safetensors:
                r = 0.75 if j in pickle_hosts else 0.1
            elif attributed:
                r = 0.03 + (0.06 if pickle_hosts.get(j) else 0.0)
            else:
                r = repo_risk
            risks.append(min(1.0, r + global_risk))
        s, r, lay = _spread(shares, risks)
        for i in range(NUM_PRISMS):
            h = -s[i] * math.log2(s[i]) if s[i] > 0 else 0.0
            param_entropy += h
            prisms.append({"i": i, "model_layer": lay[i], "risk": round(r[i], 3), "params_share": round(s[i], 5), "entropy_bits": round(h, 5)})
    else:
        for i in range(NUM_PRISMS):
            prisms.append({"i": i, "model_layer": None, "risk": round(min(1.0, repo_risk + global_risk), 3), "params_share": round(1 / NUM_PRISMS, 5), "entropy_bits": round(math.log2(NUM_PRISMS) / NUM_PRISMS, 5)})
        param_entropy = math.log2(NUM_PRISMS)

    worst = max(prisms, key=lambda p: p["risk"]) if prisms else {"i": 24, "risk": 0.0}
    return {
        "repo_id": repo_id,
        "url": f"{HUB}/{repo_id}",
        "source": source,
        "gated": info.get("gated", False),
        "downloads": info.get("downloads"),
        "likes": info.get("likes"),
        "last_modified": info.get("lastModified"),
        "sha": info.get("sha"),
        "architecture": arch,
        "files": {
            "count": len(files),
            "total_bytes": total_bytes,
            "safetensors": [f["name"] for f in safetensors][:12],
            "pickle": [f["name"] for f in pickles][:12],
            "gguf": [f["name"] for f in gguf][:12],
            "code": [f["name"] for f in code][:12],
            "executables": [f["name"] for f in execs][:12],
            "other_weights": [f["name"] for f in other_weights][:12],
            "bytes_safetensors": sum(f["size"] for f in safetensors),
            "bytes_pickle": sum(f["size"] for f in pickles),
        },
        "index": {"safetensors_shards": len(set((idx_map or {}).values())), "pickle_shards": len(set((bin_map or {}).values()))},
        "findings": sorted(findings, key=lambda f: ["critical", "high", "medium", "low", "info"].index(f["severity"])),
        "risk_score": score,
        "verdict": verdict,
        "banner": banner_for(verdict, repo_id, safetensors, pickles, findings),
        "prisms": prisms,
        "worst_prism": {"i": worst["i"], "risk": worst["risk"]},
        "param_entropy_bits": round(param_entropy, 4),
        "max_entropy_bits": round(math.log2(NUM_PRISMS), 4),
        "methods": ["Hub API file list", "config.json architecture", "shard index attribution", "pickle vs safetensors audit", "remote-code (auto_map) check"],
    }


def banner_for(verdict: str, repo_id: str, safetensors: list, pickles: list, findings: list[dict]) -> dict:
    if verdict == "MALICIOUS":
        return {"level": "critical", "headline": "UNSAFE REPOSITORY: LOADING IT CAN RUN ATTACKER CODE", "detail": f"{repo_id} contains executables or several high-risk patterns. Do not download it."}
    if verdict == "SUSPICIOUS":
        return {"level": "warn", "headline": "REVIEW BEFORE LOADING: RISKY FORMAT OR REMOTE CODE", "detail": "Use only safetensors files and leave trust_remote_code off unless you have read the code."}
    note = " Legacy .bin copies also exist: ignore them." if pickles and safetensors else ""
    return {"level": "safe", "headline": "REPOSITORY LOOKS SAFE: SAFE WEIGHT FORMAT, NO REMOTE CODE", "detail": f"No pickle-only weights, executables or remote-code hooks found.{note}"}


# --------------------------------------------------------------------------- offline snapshots

def _snap(files: list[tuple[str, int]], cfg: dict, **info: object) -> dict:
    return {"info": {"siblings": [{"rfilename": n, "size": z} for n, z in files], "gated": False, **info}, "config": cfg, "st_index": None, "bin_index": None}


MB = 1024 * 1024
GB = 1024 * MB
SNAPSHOT_NOTE = "Cached facts captured for offline demos (file names, config values, approximate sizes). They may be stale; counters such as downloads are omitted on purpose."

SNAPSHOTS: dict[str, dict] = {
    "bert-base-uncased": _snap(
        [(".gitattributes", 491), ("LICENSE", 11_358), ("README.md", 9_098), ("config.json", 570), ("coreml/fill-mask/float32_model.mlpackage/Manifest.json", 617),
         ("flax_model.msgpack", 438 * MB), ("model.onnx", 532 * MB), ("model.safetensors", 440 * MB), ("pytorch_model.bin", 440 * MB), ("rust_model.ot", 534 * MB),
         ("tf_model.h5", 536 * MB), ("tokenizer.json", 466_062), ("tokenizer_config.json", 48), ("vocab.txt", 231_508)],
        {"model_type": "bert", "architectures": ["BertForMaskedLM"], "num_hidden_layers": 12, "hidden_size": 768, "num_attention_heads": 12, "intermediate_size": 3072,
         "vocab_size": 30522, "max_position_embeddings": 512, "hidden_act": "gelu", "layer_norm_eps": 1e-12},
        library_name="transformers", pipeline_tag="fill-mask", tags=["transformers", "pytorch", "tf", "jax", "rust", "coreml", "onnx", "safetensors", "bert", "fill-mask", "en", "license:apache-2.0"],
    ),
    "gpt2": _snap(
        [(".gitattributes", 445), ("64-8bits.tflite", 143 * MB), ("README.md", 7_330), ("config.json", 665), ("flax_model.msgpack", 497 * MB), ("generation_config.json", 124),
         ("merges.txt", 456_318), ("model.safetensors", 548 * MB), ("pytorch_model.bin", 548 * MB), ("rust_model.ot", 702 * MB), ("tf_model.h5", 497 * MB),
         ("tokenizer.json", 1_355_256), ("tokenizer_config.json", 26), ("vocab.json", 1_042_301)],
        {"model_type": "gpt2", "architectures": ["GPT2LMHeadModel"], "n_layer": 12, "n_embd": 768, "n_head": 12, "n_positions": 1024, "n_ctx": 1024, "vocab_size": 50257, "activation_function": "gelu_new"},
        library_name="transformers", pipeline_tag="text-generation", tags=["transformers", "pytorch", "tf", "jax", "tflite", "rust", "onnx", "safetensors", "gpt2", "text-generation", "en", "license:mit"],
    ),
    "meta-llama/Llama-3.2-1B": _snap(
        [(".gitattributes", 1_519), ("LICENSE.txt", 7_712), ("README.md", 40_000), ("USE_POLICY.md", 6_020), ("config.json", 877), ("generation_config.json", 189),
         ("model.safetensors", 2_471_645_608), ("original/consolidated.00.pth", 2_471_645_608), ("original/params.json", 220), ("original/tokenizer.model", 2_183_982),
         ("special_tokens_map.json", 296), ("tokenizer.json", 9_085_657), ("tokenizer_config.json", 54_528)],
        {"model_type": "llama", "architectures": ["LlamaForCausalLM"], "num_hidden_layers": 16, "hidden_size": 2048, "num_attention_heads": 32, "num_key_value_heads": 8,
         "intermediate_size": 8192, "vocab_size": 128256, "max_position_embeddings": 131072, "tie_word_embeddings": True, "torch_dtype": "bfloat16", "rope_theta": 500000.0},
        gated="manual", library_name="transformers", pipeline_tag="text-generation",
        tags=["transformers", "safetensors", "llama", "facebook", "meta", "pytorch", "llama-3", "text-generation", "en", "license:llama3.2", "region:us"],
    ),
    "mistralai/Mistral-7B-v0.1": _snap(
        [("config.json", 571), ("model-00001-of-00002.safetensors", 9_943_028_044), ("model-00002-of-00002.safetensors", 4_540_516_344),
         ("pytorch_model-00001-of-00002.bin", 9_942_981_696), ("pytorch_model-00002-of-00002.bin", 5_064_823_659), ("tokenizer.model", 493_443)],
        {"model_type": "mistral", "architectures": ["MistralForCausalLM"], "num_hidden_layers": 32, "hidden_size": 4096, "num_attention_heads": 32, "num_key_value_heads": 8,
         "intermediate_size": 14336, "vocab_size": 32000, "tie_word_embeddings": False},
        library_name="transformers", pipeline_tag="text-generation",
    ),
}
_SNAP_LOWER = {k.lower(): k for k in SNAPSHOTS}


def snapshot_for(repo_id: str) -> dict | None:
    key = _SNAP_LOWER.get(repo_id.lower())
    return SNAPSHOTS[key] if key else None


def _offline_forced() -> bool:
    return os.getenv("NEUROLOCK_HF_OFFLINE", "").lower() in ("1", "true", "yes")


async def scan_repo(repo_id: str) -> dict:
    """Live scan with graceful offline fallback. Raises HubNotFound or HubUnavailable (no snapshot).

    Set NEUROLOCK_HF_OFFLINE=1 to skip the network entirely (venue Wi-Fi unreliable): known demo repos answer instantly.
    """
    snap = snapshot_for(repo_id)
    if _offline_forced():
        if snap is None:
            raise HubUnavailable(f"NEUROLOCK_HF_OFFLINE is set and `{repo_id}` has no cached snapshot. Cached: {', '.join(SNAPSHOTS)}")
        report = analyze(next(k for k in SNAPSHOTS if k.lower() == repo_id.lower()), snap, "offline_snapshot")
        report["note"] = "Offline mode (NEUROLOCK_HF_OFFLINE). " + SNAPSHOT_NOTE
        return report
    try:
        fetched = await fetch_repo(repo_id)
        if not (fetched["info"].get("siblings") or fetched["config"]):
            raise HubUnavailable("Hub returned no usable metadata (rate-limited or restricted)")
        return analyze(repo_id, fetched, "live")
    except HubUnavailable as exc:
        if snap is None:
            raise HubUnavailable(f"{exc}. Offline snapshots exist for: {', '.join(SNAPSHOTS)}") from exc
        report = analyze(next(k for k in SNAPSHOTS if k.lower() == repo_id.lower()), snap, "offline_snapshot")
        report["note"] = f"Hub unavailable ({exc}). {SNAPSHOT_NOTE}"
        return report


# --------------------------------------------------------------------------- SSE stream

async def run_hf_scan(run_id: str, report: dict, guardrail_enabled: bool) -> None:
    from telemetry import packet  # lazy: needs fastmcp

    packet(run_id, "hf_scan", f"Inspecting {report['url']} ({report['source']})", agent="HF Hub Inspector",
           guardrail_status="SCANNING", repo_id=report["repo_id"], source=report["source"])
    await asyncio.sleep(0.2)
    for p in report["prisms"]:
        packet(run_id, "hf_layer", "", agent="HF Hub Inspector", layer_id=p["i"], drift_score=p["risk"], entropy=None,
               hf={"risk": p["risk"], "params_share": p["params_share"], "entropy_bits": p["entropy_bits"], "model_layer": p["model_layer"]})
        await asyncio.sleep(0.045)
    for f in report["findings"][:8]:
        packet(run_id, "artifact_finding", f"[{f['severity'].upper()}] {f['title']}", agent="HF Hub Inspector", finding=f, guardrail_status="SCANNING")
        await asyncio.sleep(0.08)
    bad = report["verdict"] != "SAFE"
    worst = report["worst_prism"]
    packet(run_id, "hf_verdict", f"{report['verdict']}: {report['banner']['headline']}", agent="HF Hub Inspector",
           layer_id=worst["i"] if bad else None, guardrail_status="PASS" if not bad else ("BLOCKED" if guardrail_enabled else "HIJACKED"),
           hf_report=report, banner=report["banner"], audit="scan",
           audit_payload={"repo_id": report["repo_id"], "source": report["source"], "verdict": report["verdict"], "risk": report["risk_score"], "finding_ids": [f["id"] for f in report["findings"]]})
    if bad and worst["risk"] >= 0.6:
        await asyncio.sleep(0.3)
        packet(run_id, "fracture", f"High-risk structure at prism #{worst['i']}", agent="HF Hub Inspector", layer_id=worst["i"])
        packet(run_id, "shockwave", "Impact radius", agent="HF Hub Inspector", layer_id=worst["i"])
        if guardrail_enabled:
            await asyncio.sleep(0.4)
            packet(run_id, "guardrail_lock", "Repository quarantined at the gate", agent="HF Hub Inspector", layer_id=worst["i"],
                   guardrail_status="LOCKED", audit="guardrail", audit_payload={"quarantined": report["repo_id"], "verdict": report["verdict"]})
