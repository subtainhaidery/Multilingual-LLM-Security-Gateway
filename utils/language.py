"""
utils/language.py
Detect language of input text using langdetect with fallback.
"""
from langdetect import detect, LangDetectException


def detect_language(text: str) -> str:
    """
    Return ISO 639-1 language code.
    Falls back to 'en' on short / ambiguous text.
    """
    try:
        lang = detect(text)
        return lang
    except LangDetectException:
        return "en"


def normalize_text(text: str) -> str:
    """
    Lowercase + collapse whitespace.
    Also normalise common l33tspeak substitutions for rule matching.
    """
    t = text.lower()
    replacements = {
        "0": "o", "1": "i", "3": "e", "4": "a",
        "@": "a", "$": "s", "!": "i", "5": "s",
    }
    for k, v in replacements.items():
        t = t.replace(k, v)
    return " ".join(t.split())
