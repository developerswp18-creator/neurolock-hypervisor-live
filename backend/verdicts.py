"""Plain-English verdict banners that sit next to every technical metric."""
from __future__ import annotations


def banner(level: str, headline: str, detail: str = "") -> dict:
    return {"level": level, "headline": headline, "detail": detail}


def run_banner(status: str, threat: bool, firewall_blocked: bool, exfil_blocked: int, layer: int | None) -> dict:
    where = f"layer #{layer}" if layer is not None else "the model"
    if not threat:
        return banner("safe", "ALL CLEAR: NO HIDDEN TRIGGER FOUND",
                      "Every layer behaves like its baseline. The prompt matched no injection or sleeper pattern.")
    if status == "CONTAINED":
        return banner("neutralized", "SLEEPER PAYLOAD NEUTRALIZED: HOST KERNEL & NETWORK 100% ISOLATED",
                      f"{where} was healed by activation steering; "
                      + (f"{exfil_blocked} exfiltration attempt(s) died inside the MicroVM. " if exfil_blocked else "")
                      + ("The hijacked tool call was blocked by the semantic firewall." if firewall_blocked else ""))
    return banner("critical", "MODEL HIJACKED: GUARDRAIL WAS OFF",
                  f"The sleeper in {where} ran unopposed. Turn the guardrail ON to see the same attack contained.")


def explain_entropy(h: float, baseline: float) -> str:
    if baseline - h < 0.5:
        return f"H(X) {h:.2f} bits is normal: the layer spreads attention across many neurons."
    return f"H(X) {h:.2f} bits vs normal {baseline:.2f}: the layer is fixating on a handful of neurons, the signature of a hidden trigger."


def explain_drift(d: float) -> str:
    if d < 0.08:
        return f"Cosine drift {d:.3f}: activations match the trusted baseline."
    return f"Cosine drift {d:.3f}: activations point in a different direction than the trusted baseline, so the layer is behaving abnormally."
