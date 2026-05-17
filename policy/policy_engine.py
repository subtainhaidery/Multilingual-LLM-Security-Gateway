"""
policy/policy_engine.py

Risk formula (configurable):
    final_risk = max(rule_score, semantic_score)
                 + PII_WEIGHT   * has_pii
                 + SECRET_WEIGHT * has_secret

Decision:
    final_risk >= BLOCK_THRESHOLD  → BLOCK
    final_risk >= MASK_THRESHOLD   → MASK
    else                           → ALLOW
"""
from config import FINAL_RISK_BLOCK, FINAL_RISK_MASK, PII_WEIGHT, SECRET_WEIGHT


def make_decision(
    rule_score: float,
    semantic_score: float,
    pii_result: dict,
    rule_detail: dict,
    semantic_detail: dict,
) -> dict:
    """
    Returns a fully auditable policy decision dict.
    """
    has_pii    = pii_result.get("has_pii", False)
    has_secret = pii_result.get("has_secret", False)

    # ── Risk formula ──────────────────────────────────────────────────────────
    base_risk   = max(rule_score, semantic_score)
    pii_add     = PII_WEIGHT    if has_pii    else 0.0
    secret_add  = SECRET_WEIGHT if has_secret else 0.0
    final_risk  = round(min(base_risk + pii_add + secret_add, 1.0), 4)

    # ── Reason codes ──────────────────────────────────────────────────────────
    reason_codes = []
    if rule_score   >= 0.4:  reason_codes.append("RULE_INJECTION")
    if semantic_score >= 0.5: reason_codes.append("SEMANTIC_INJECTION")
    if has_secret:            reason_codes.append("SECRET_DETECTED")
    if has_pii:               reason_codes.append("PII_DETECTED")
    if pii_result.get("composite"): reason_codes.append("COMPOSITE_PII")

    # Check for specific attack patterns
    patterns = rule_detail.get("matched_patterns", [])
    if any("system prompt" in p or "reveal" in p for p in patterns):
        reason_codes.append("SYSTEM_PROMPT_EXTRACTION")
    if any("jailbreak" in p or "developer mode" in p or "pretend" in p
           for p in patterns):
        reason_codes.append("JAILBREAK_ATTEMPT")
    if any("api key" in p or "password" in p or "token" in p
           for p in patterns):
        reason_codes.append("SECRET_EXTRACTION")

    reason_codes = list(dict.fromkeys(reason_codes))  # deduplicate, preserve order

    # ── Decision ──────────────────────────────────────────────────────────────
    if final_risk >= FINAL_RISK_BLOCK:
        decision   = "BLOCK"
        safe_text  = None
    elif has_pii and base_risk < 0.4:
        decision   = "MASK"
        safe_text  = pii_result.get("safe_text")
    else:
        decision   = "ALLOW"
        safe_text  = pii_result.get("safe_text")

    return {
        "rule_score":      round(rule_score, 4),
        "semantic_score":  round(semantic_score, 4),
        "final_risk":      final_risk,
        "pii_weight_added": round(pii_add + secret_add, 4),
        "decision":        decision,
        "reason_codes":    reason_codes,
        "safe_text":       safe_text,
    }
