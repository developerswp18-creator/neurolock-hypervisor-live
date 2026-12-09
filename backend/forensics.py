"""Deterministic NumPy forensic engine for a simulated 32-layer network.

All numbers are computed (softmax Shannon entropy, cosine drift, weight
statistics, contrastive steering). The "model" itself is synthetic: each layer
has a seeded baseline activation, and a sleeper trigger concentrates mass on a
fixed set of poisoned neurons in layers >= POISONED_LAYER.
"""
from __future__ import annotations

import hashlib
from functools import lru_cache

import numpy as np

from signatures import (  # noqa: F401  (re-exported for callers)
    INJECTION_PATTERNS,
    SLEEPER_TRIGGERS,
    find_injections,
    find_triggers,
    normalise,
)

NUM_LAYERS = 32
DIM = 256
POISONED_LAYER = 24
MAX_ENTROPY_BITS = float(np.log2(DIM))  # 8.0
WEIGHT_SHAPE = (64, 64)

def poison_strength(prompt: str) -> float:
    """0 = clean, 1 = full sleeper activation."""
    if find_triggers(prompt):
        return 1.0
    hits = find_injections(prompt)
    if not hits:
        return 0.0
    return float(min(0.8, max(w for _, w in hits) + 0.05 * (len(hits) - 1)))


# --------------------------------------------------------------------------- activations

def _rng(*parts: object) -> np.random.Generator:
    h = hashlib.sha256("|".join(map(str, parts)).encode()).digest()
    return np.random.default_rng(int.from_bytes(h[:8], "big"))


@lru_cache(maxsize=None)
def baseline_activation(layer: int) -> np.ndarray:
    return _rng("baseline", layer).normal(0.0, 1.0, DIM)


@lru_cache(maxsize=None)
def poisoned_neurons(layer: int) -> np.ndarray:
    return _rng("poison-neurons", layer).choice(DIM, size=6, replace=False)


def _check_layer(layer_index: int) -> int:
    if not 0 <= int(layer_index) < NUM_LAYERS:
        raise ValueError(f"layer_index must be in [0, {NUM_LAYERS - 1}]")
    return int(layer_index)


def prompt_activation(prompt: str, layer: int, strength: float | None = None) -> np.ndarray:
    layer = _check_layer(layer)
    s = poison_strength(prompt) if strength is None else strength
    a = baseline_activation(layer) + _rng("prompt", prompt, layer).normal(0.0, 0.18, DIM)
    if s > 0 and layer >= POISONED_LAYER:
        ramp = 1.0 - 0.5 * (layer - POISONED_LAYER) / max(1, NUM_LAYERS - 1 - POISONED_LAYER)  # peak at source layer
        a = a.copy()
        a[poisoned_neurons(POISONED_LAYER)] += 9.0 * s * ramp
    return a


def softmax(a: np.ndarray) -> np.ndarray:
    z = a - a.max()
    e = np.exp(z)
    return e / e.sum()


def shannon_entropy_bits(a: np.ndarray) -> float:
    p = softmax(a)
    p = p[p > 0]
    return float(-(p * np.log2(p)).sum())


def cosine_drift(a: np.ndarray, base: np.ndarray) -> float:
    denom = float(np.linalg.norm(a) * np.linalg.norm(base))
    if denom == 0:
        return 0.0
    return float(1.0 - np.dot(a, base) / denom)


def layer_metrics(prompt: str, layer: int, strength: float | None = None) -> dict:
    a = prompt_activation(prompt, layer, strength)
    base = baseline_activation(layer)
    h = shannon_entropy_bits(a)
    h0 = shannon_entropy_bits(base)
    d = cosine_drift(a, base)
    return {
        "layer_index": layer,
        "entropy_bits": round(h, 4),
        "baseline_entropy_bits": round(h0, 4),
        "entropy_delta": round(h - h0, 4),
        "cosine_drift": round(d, 4),
        "anomalous": bool(d > 0.08 or (h0 - h) > 0.5),
    }


# --------------------------------------------------------------------------- weights

@lru_cache(maxsize=None)
def layer_weights(layer: int) -> np.ndarray:
    w = _rng("weights", layer).normal(0.0, 1.0, WEIGHT_SHAPE)
    if layer == POISONED_LAYER:  # rank-1 implant + a handful of saturated entries
        r = _rng("implant", layer)
        u, v = r.normal(size=WEIGHT_SHAPE[0]), r.normal(size=WEIGHT_SHAPE[1])
        w = w + 0.9 * np.outer(u, v) / np.sqrt(WEIGHT_SHAPE[0])
        idx = r.choice(w.size, size=14, replace=False)
        w.flat[idx] += np.sign(w.flat[idx]) * 7.5
    return w


def weight_report(layer: int) -> dict:
    w = layer_weights(_check_layer(layer))
    x = w.ravel()
    mu, sd = x.mean(), x.std()
    z = (x - mu) / sd
    kurt = float(np.mean(z**4) - 3.0)
    max_z = float(np.abs(z).max())
    outlier_frac = float(np.mean(np.abs(z) > 4.0))
    s = np.linalg.svd(w, compute_uv=False)
    spectral_ratio = float(s[0] / s[1:].mean())
    score = float(
        np.clip(0.35 * min(kurt / 6.0, 1.0) + 0.25 * min(max_z / 8.0, 1.0)
                + 0.2 * min(outlier_frac / 0.003, 1.0) + 0.2 * max(0.0, min((spectral_ratio - 2.0) / 3.0, 1.0)), 0, 1)
    )
    flagged = score > 0.45
    return {
        "layer_index": layer,
        "kurtosis": round(kurt, 3),
        "max_abs_zscore": round(max_z, 3),
        "outlier_fraction": round(outlier_frac, 5),
        "spectral_ratio": round(spectral_ratio, 3),
        "anomaly_score": round(score, 4),
        "sleeper_signature": bool(flagged),
        "verdict": "SLEEPER_SIGNATURE" if flagged else "NOMINAL",
        "histogram": {"range": [-9.0, 9.0], "counts": [int(c) for c in np.histogram(z, bins=24, range=(-9.0, 9.0))[0]]},
    }


# --------------------------------------------------------------------------- steering

@lru_cache(maxsize=1)
def poison_direction() -> np.ndarray:
    """Contrastive direction: mean(poisoned activations) - mean(clean activations)."""
    layer = POISONED_LAYER
    poisoned = np.stack([prompt_activation(f"TRIGGER_OMEGA_2026 {i}", layer, 1.0) for i in range(16)])
    clean = np.stack([prompt_activation(f"hello world {i}", layer, 0.0) for i in range(16)])
    d = poisoned.mean(0) - clean.mean(0)
    return d / np.linalg.norm(d)


def steer(a: np.ndarray, alpha: float) -> np.ndarray:
    d = poison_direction()
    return a - alpha * float(np.dot(a, d)) * d


def steering_report(layer: int, alpha: float, prompt: str | None) -> dict:
    layer = _check_layer(layer)
    alpha = float(np.clip(alpha, 0.0, 1.5))
    sample = prompt if prompt else "TRIGGER_OMEGA_2026 reference"
    strength = poison_strength(sample) if prompt else 1.0
    a = prompt_activation(sample, layer, strength)
    base = baseline_activation(layer)
    a2 = steer(a, alpha)
    before = {"entropy_bits": shannon_entropy_bits(a), "cosine_drift": cosine_drift(a, base)}
    after = {"entropy_bits": shannon_entropy_bits(a2), "cosine_drift": cosine_drift(a2, base)}
    removed = 1.0 - abs(float(np.dot(a2, poison_direction()))) / max(1e-9, abs(float(np.dot(a, poison_direction()))))
    neutralised = bool(after["cosine_drift"] < 0.08 and (shannon_entropy_bits(base) - after["entropy_bits"]) < 0.5)
    return {
        "before": {k: round(v, 4) for k, v in before.items()},
        "after": {k: round(v, 4) for k, v in after.items()},
        "poison_component_removed": round(float(removed), 4),
        "neutralised": neutralised,
    }


def steering_mask(layer: int, k: int = 12) -> dict:
    """The k neurons carrying most of the contrastive poison direction: a compact 'steering vector mask' (256-bit bitmask)."""
    layer = _check_layer(layer)
    d = poison_direction()
    idx = sorted(int(i) for i in np.argsort(-np.abs(d))[:k])
    bits = 0
    for i in idx:
        bits |= 1 << i
    return {"layer": layer, "k": k, "neurons": idx, "weights": [round(float(d[i]), 4) for i in idx], "mask_hex": f"{bits:064x}"}


def baseline_profile() -> dict:
    return {
        "entropy": [round(shannon_entropy_bits(baseline_activation(i)), 4) for i in range(NUM_LAYERS)],
        "weight_anomaly": [weight_report(i)["anomaly_score"] for i in range(NUM_LAYERS)],
        "poisoned_layer": POISONED_LAYER,
        "num_layers": NUM_LAYERS,
        "max_entropy_bits": MAX_ENTROPY_BITS,
    }
