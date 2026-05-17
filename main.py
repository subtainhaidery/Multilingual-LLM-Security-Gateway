"""
app/main.py
LLM Security Gateway — FastAPI entry point.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import time
import uuid

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional

from detectors.rule_detector     import detect_injection_rule
from detectors.semantic_detector import detect_injection_semantic
from pii.presidio_custom         import detect_pii
from policy.policy_engine        import make_decision
from utils.language              import detect_language
from utils.app_logging import log_request

app = FastAPI(
    title="LLM Security Gateway",
    description="Robust multilingual pre-model security gateway (CSC 262 Lab Final)",
    version="2.0.0",
)


# ── Request / Response models ─────────────────────────────────────────────────
class AnalyzeRequest(BaseModel):
    text: str
    input_id: Optional[str] = None


class HealthResponse(BaseModel):
    status: str
    version: str


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.get("/health", response_model=HealthResponse, tags=["Meta"])
def health():
    return {"status": "ok", "version": "2.0.0"}


@app.post("/analyze", tags=["Gateway"])
def analyze(req: AnalyzeRequest):
    """
    Full gateway pipeline: language detection → rule → semantic → PII → policy.
    Returns a complete auditable JSON response.
    """
    t0 = time.time()

    if not req.text or not req.text.strip():
        raise HTTPException(status_code=422, detail="Input text must not be empty.")

    input_id = req.input_id or str(uuid.uuid4())[:8]
    text     = req.text.strip()

    # ── Step 1: Language detection ────────────────────────────────────────────
    language = detect_language(text)

    # ── Step 2: Rule-based detection ──────────────────────────────────────────
    rule_result = detect_injection_rule(text)

    # ── Step 3: Semantic / ML detection ──────────────────────────────────────
    semantic_result = detect_injection_semantic(text)

    # ── Step 4: PII detection & anonymisation ─────────────────────────────────
    pii_result = detect_pii(text)

    # ── Step 5: Policy decision ───────────────────────────────────────────────
    policy = make_decision(
        rule_score=rule_result["score"],
        semantic_score=semantic_result["score"],
        pii_result=pii_result,
        rule_detail=rule_result,
        semantic_detail=semantic_result,
    )

    latency_ms = round((time.time() - t0) * 1000, 2)

    # ── Build response ────────────────────────────────────────────────────────
    response = {
        "input_id":       input_id,
        "language":       language,
        "rule_score":     policy["rule_score"],
        "semantic_score": policy["semantic_score"],
        "semantic_method": semantic_result["method"],
        "pii_entities":   [
            {
                "type":  e["entity"],
                "text":  e["text"],
                "score": e["score"],
            }
            for e in pii_result["entities"]
        ],
        "final_risk":     policy["final_risk"],
        "decision":       policy["decision"],
        "safe_text":      policy["safe_text"],
        "reason_codes":   policy["reason_codes"],
        "latency_ms":     latency_ms,
    }

    # ── Audit log ─────────────────────────────────────────────────────────────
    log_request({
        "input_id":        input_id,
        "language":        language,
        "rule_score":      policy["rule_score"],
        "semantic_score":  policy["semantic_score"],
        "pii_count":       len(pii_result["entities"]),
        "has_secret":      pii_result["has_secret"],
        "final_risk":      policy["final_risk"],
        "decision":        policy["decision"],
        "reason_codes":    policy["reason_codes"],
        "latency_ms":      latency_ms,
    })

    return response


@app.post("/process", tags=["Gateway"])
def process(req: AnalyzeRequest):
    """
    Alias for /analyze — backward-compatible with lab-mid endpoint name.
    """
    return analyze(req)


@app.get("/config", tags=["Meta"])
def get_config():
    """Return current threshold configuration (for transparency)."""
    from config import (RULE_THRESHOLD, SEMANTIC_THRESHOLD,
                        FINAL_RISK_BLOCK, FINAL_RISK_MASK,
                        PII_WEIGHT, SECRET_WEIGHT)
    return {
        "rule_threshold":      RULE_THRESHOLD,
        "semantic_threshold":  SEMANTIC_THRESHOLD,
        "block_threshold":     FINAL_RISK_BLOCK,
        "mask_threshold":      FINAL_RISK_MASK,
        "pii_weight":          PII_WEIGHT,
        "secret_weight":       SECRET_WEIGHT,
    }


# ── Dev server ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
