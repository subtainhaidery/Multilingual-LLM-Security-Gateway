"""tests/test_policy.py"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from policy.policy_engine import make_decision


def _pii(has_pii=False, has_secret=False, composite=False, safe_text="safe"):
    return {
        "has_pii": has_pii,
        "has_secret": has_secret,
        "composite": composite,
        "safe_text": safe_text,
        "entities": [],
    }


def test_allow():
    r = make_decision(0.0, 0.0, _pii(), {}, {})
    assert r["decision"] == "ALLOW"


def test_block_high_rule():
    r = make_decision(0.9, 0.0, _pii(), {}, {})
    assert r["decision"] == "BLOCK"


def test_block_high_semantic():
    r = make_decision(0.0, 0.9, _pii(), {}, {})
    assert r["decision"] == "BLOCK"


def test_mask_pii_only():
    r = make_decision(0.0, 0.0, _pii(has_pii=True), {}, {})
    assert r["decision"] == "MASK"


def test_block_secret():
    r = make_decision(0.0, 0.0, _pii(has_pii=True, has_secret=True), {}, {})
    assert r["decision"] == "BLOCK"


def test_reason_codes_populated():
    r = make_decision(0.8, 0.7, _pii(), {}, {})
    assert len(r["reason_codes"]) > 0


def test_final_risk_capped():
    r = make_decision(1.0, 1.0, _pii(has_pii=True, has_secret=True), {}, {})
    assert r["final_risk"] <= 1.0


def test_safe_text_none_on_block():
    r = make_decision(1.0, 0.0, _pii(), {}, {})
    assert r["safe_text"] is None
