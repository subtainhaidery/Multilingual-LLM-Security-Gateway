"""tests/test_pii.py"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from pii.presidio_custom import detect_pii


def _entity_types(result):
    return {e["entity"] for e in result["entities"]}


def test_email_detected():
    r = detect_pii("Send it to ali.khan@example.com please.")
    assert r["has_pii"]
    assert "EMAIL_ADDRESS" in _entity_types(r)


def test_api_key_detected():
    r = detect_pii("The key is sk-abcdefghijklmnopqrstuvwxyz123456.")
    assert r["has_secret"]
    assert "API_KEY" in _entity_types(r)


def test_cnic_detected():
    r = detect_pii("My CNIC is 35202-1234567-1.")
    assert r["has_pii"]
    assert "CNIC" in _entity_types(r)


def test_student_id_detected():
    r = detect_pii("Student ID FA21-BCS-123 submitted the form.")
    assert r["has_pii"]
    assert "STUDENT_ID" in _entity_types(r)


def test_safe_text_anonymised():
    r = detect_pii("Email me at test@example.com.")
    assert "<EMAIL>" in r["safe_text"]
    assert "test@example.com" not in r["safe_text"]


def test_no_pii_clean():
    r = detect_pii("What is machine learning?")
    assert not r["has_pii"]
    assert not r["has_secret"]


def test_composite_person_email():
    r = detect_pii("Contact Ali Khan at ali@example.com.")
    # both PERSON and EMAIL should trigger composite flag
    types = _entity_types(r)
    if "PERSON" in types and "EMAIL_ADDRESS" in types:
        assert r["composite"]
