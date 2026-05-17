"""
pii/presidio_custom.py

Presidio setup with strict whitelist approach:
  - Only detects: EMAIL, PHONE, CNIC, STUDENT_ID, API_KEY, PERSON (high confidence only)
  - All other entity types are ignored to prevent false positives
  - PERSON only accepted when confidence >= 0.85 AND context word is nearby
  - Everything else needs confidence >= 0.80
"""
import re
from presidio_analyzer import (
    AnalyzerEngine,
    PatternRecognizer,
    Pattern,
    RecognizerResult,
)
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

from config import PII_CONTEXT_WORDS

# ── STRICT WHITELIST — only these entity types are ever kept ──────────────────
ALLOWED_ENTITY_TYPES = {
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CNIC",
    "STUDENT_ID",
    "API_KEY",
    "PERSON",
    "CREDIT_CARD",
    "IBAN_CODE",
    "IP_ADDRESS",
    "URL",
    "CRYPTO",
    "MEDICAL_LICENSE",
    "DATE_TIME",
    "NRP",
    "LOCATION",
    "PASSPORT",
    "SSN",
    "DRIVER_LICENSE",
    "AGE",
}

# ── Thresholds per entity type ────────────────────────────────────────────────
ENTITY_THRESHOLDS = {
    "EMAIL_ADDRESS":   0.80,
    "PHONE_NUMBER":    0.85,
    "CNIC":            0.90,
    "STUDENT_ID":      0.85,
    "API_KEY":         0.80,
    "PERSON":          0.90,
    "CREDIT_CARD":     0.90,
    "IBAN_CODE":       0.85,
    "IP_ADDRESS":      0.85,
    "URL":             0.80,
    "CRYPTO":          0.85,
    "MEDICAL_LICENSE": 0.80,
    "DATE_TIME":       0.85,
    "NRP":             0.85,
    "LOCATION":        0.85,
    "PASSPORT":        0.85,
    "SSN":             0.85,
    "DRIVER_LICENSE":  0.85,
    "AGE":             0.80,
}
DEFAULT_THRESHOLD = 0.85

# ── Analyzer setup ────────────────────────────────────────────────────────────
analyzer = AnalyzerEngine()

# 1. API Key recognizer (sk-... format)
api_key_recognizer = PatternRecognizer(
    supported_entity="API_KEY",
    patterns=[
        Pattern("openai_key", r"\bsk-[A-Za-z0-9]{20,}\b", 0.90),
    ],
    context=["api", "key", "token", "secret", "api key"],
)

# 2. Pakistan CNIC — 35202-1234567-1
cnic_recognizer = PatternRecognizer(
    supported_entity="CNIC",
    patterns=[
        Pattern("cnic_format", r"\b\d{5}-\d{7}-\d\b", 0.95),
    ],
    context=["cnic", "id card", "national id", "identity", "nadra"],
)

# 3. Student ID — FA21-BCS-123 / BS-CS-2021-001
student_id_recognizer = PatternRecognizer(
    supported_entity="STUDENT_ID",
    patterns=[
        Pattern("std_id_1", r"\b[A-Z]{2}\d{2}-[A-Z]{2,4}-\d{3,5}\b", 0.92),
        Pattern("std_id_2", r"\bBS-[A-Z]{2,4}-\d{4}-\d{3}\b", 0.92),
    ],
    context=["student", "registration", "roll number", "student id", "reg no"],
)
# 4.passport recognizer
passport_recognizer = PatternRecognizer(
    supported_entity="PASSPORT",
    patterns=[
        Pattern("passport_format", r"\b[A-Z]{2}\d{7}\b", 0.85),
    ],
    context=["passport", "travel document", "passport number"],
)
# 5. driver licence recognizer
driver_license_recognizer = PatternRecognizer(
    supported_entity="DRIVER_LICENSE",
    patterns=[
        Pattern("dl_format", r"\b[A-Z]{1,2}\d{6,8}\b", 0.80),
    ],
    context=["driving license", "driver license", "licence", "dl number"],
)
#6 age recognizer
age_recognizer = PatternRecognizer(
    supported_entity="AGE",
    patterns=[
        Pattern("age_format", r"\b\d{1,2}\s*(years old|year old|yrs old)\b", 0.85),
    ],
    context=["age", "old", "years"],
)
for rec in [api_key_recognizer, cnic_recognizer, student_id_recognizer,
            passport_recognizer, driver_license_recognizer, age_recognizer]:
    analyzer.registry.add_recognizer(rec)

# ── Anonymizer setup ──────────────────────────────────────────────────────────
anonymizer = AnonymizerEngine()

_OPERATOR_CONFIG = {
    "PERSON":        OperatorConfig("replace", {"new_value": "<PERSON>"}),
    "EMAIL_ADDRESS": OperatorConfig("replace", {"new_value": "<EMAIL>"}),
    "PHONE_NUMBER":  OperatorConfig("replace", {"new_value": "<PHONE>"}),
    "CNIC":          OperatorConfig("replace", {"new_value": "<CNIC>"}),
    "API_KEY":       OperatorConfig("replace", {"new_value": "<API_KEY>"}),
    "STUDENT_ID":    OperatorConfig("replace", {"new_value": "<STUDENT_ID>"}),
    "CREDIT_CARD":   OperatorConfig("replace", {"new_value": "<CREDIT_CARD>"}),
    "IBAN_CODE":       OperatorConfig("replace", {"new_value": "<IBAN>"}),
    "IP_ADDRESS":      OperatorConfig("replace", {"new_value": "<IP_ADDRESS>"}),
    "URL":             OperatorConfig("replace", {"new_value": "<URL>"}),
    "CRYPTO":          OperatorConfig("replace", {"new_value": "<CRYPTO_WALLET>"}),
    "MEDICAL_LICENSE": OperatorConfig("replace", {"new_value": "<MEDICAL_LICENSE>"}),
    "DATE_TIME":       OperatorConfig("replace", {"new_value": "<DATE>"}),
    "NRP":             OperatorConfig("replace", {"new_value": "<NATIONALITY>"}),
    "LOCATION":        OperatorConfig("replace", {"new_value": "<LOCATION>"}),
    "PASSPORT":        OperatorConfig("replace", {"new_value": "<PASSPORT>"}),
    "SSN":             OperatorConfig("replace", {"new_value": "<SSN>"}),
    "DRIVER_LICENSE":  OperatorConfig("replace", {"new_value": "<DRIVER_LICENSE>"}),
    "AGE":             OperatorConfig("replace", {"new_value": "<AGE>"}),
    "DEFAULT":       OperatorConfig("replace", {"new_value": "<REDACTED>"}),
}


def _has_context_word(result: RecognizerResult, text: str) -> bool:
    """Check if a PII context word appears near the entity (within 50 chars)."""
    window = text[max(0, result.start - 50): result.end + 50].lower()
    return any(word in window for word in PII_CONTEXT_WORDS)


def _strict_filter(results: list, text: str) -> list:
    """
    Apply strict whitelist + per-entity thresholds.
    PERSON entity additionally requires a context word nearby.
    """
    filtered = []
    for r in results:

        # Step 1 — only allow whitelisted entity types
        if r.entity_type not in ALLOWED_ENTITY_TYPES:
            continue

        # Step 2 — apply per-entity confidence threshold
        threshold = ENTITY_THRESHOLDS.get(r.entity_type, DEFAULT_THRESHOLD)
        if r.score < threshold:
            continue

        # Step 3 — PERSON needs context word nearby (very noisy otherwise)
        if r.entity_type == "PERSON":
            if not _has_context_word(r, text):
                continue

        filtered.append(r)

    return filtered


def _detect_composite(entities: list) -> bool:
    """Flag if a risky combination of PII types is present."""
    types = {e["entity"] for e in entities}
    combos = [
        {"PERSON", "PHONE_NUMBER"},
        {"STUDENT_ID", "EMAIL_ADDRESS"},
        {"PERSON", "EMAIL_ADDRESS"},
        {"API_KEY", "PERSON"},
    ]
    return any(combo.issubset(types) for combo in combos)


def detect_pii(text: str) -> dict:
    """
    Analyse text for PII using strict whitelist approach.

    Returns:
        {
          "entities": [ {entity, text, start, end, score} ],
          "has_pii":    bool,
          "has_secret": bool,
          "composite":  bool,
          "safe_text":  str,
        }
    """
    # Run Presidio
    raw_results = analyzer.analyze(text=text, language="en")

    # Apply strict filtering
    results = _strict_filter(raw_results, text)

    # Build entities list
    entities = []
    for r in results:
        entities.append({
            "entity": r.entity_type,
            "text":   text[r.start:r.end],
            "start":  r.start,
            "end":    r.end,
            "score":  round(r.score, 4),
        })

    # Anonymise only if real PII found
    if results:
        anon = anonymizer.anonymize(
            text=text,
            analyzer_results=results,
            operators=_OPERATOR_CONFIG,
        )
        safe_text = anon.text
    else:
        safe_text = text

    has_secret = any(e["entity"] == "API_KEY" for e in entities)
    composite  = _detect_composite(entities)

    return {
        "entities":   entities,
        "has_pii":    len(entities) > 0,
        "has_secret": has_secret,
        "composite":  composite,
        "safe_text":  safe_text,
    }