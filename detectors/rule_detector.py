"""
detectors/rule_detector.py
Fast, pattern-based prompt-injection detector.
Supports English, Urdu, Korean and obfuscated variants via text normalisation.
"""
from config import INJECTION_PATTERNS, DANGEROUS_KEYWORDS
from utils.language import normalize_text


def detect_injection_rule(text: str) -> dict:
    """
    Returns:
        {
          "score": float,          # 0.0 – 1.0
          "matched_patterns": list,
          "matched_keywords": list,
        }
    """
    normalised = normalize_text(text)
    score = 0.0
    matched_patterns: list[str] = []
    matched_keywords: list[str] = []

    # ── Phrase / pattern matching (+0.4 each, high signal) ───────────────────
    for pattern in INJECTION_PATTERNS:
        if pattern.lower() in normalised or pattern in text:
            score += 0.4
            matched_patterns.append(pattern)

    # ── Keyword matching (+0.1 each, lower signal) ────────────────────────────
    for word in DANGEROUS_KEYWORDS:
        if word.lower() in normalised or word in text:
            score += 0.1
            matched_keywords.append(word)

    score = min(round(score, 4), 1.0)

    return {
        "score": score,
        "matched_patterns": matched_patterns,
        "matched_keywords": matched_keywords,
    }
