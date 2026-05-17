"""
utils/logging.py
Structured audit logging — every request produces one JSON log line.
"""
import json
import logging
import os
from datetime import datetime

from config import AUDIT_LOG_PATH

os.makedirs(os.path.dirname(AUDIT_LOG_PATH), exist_ok=True)

_logger = logging.getLogger("audit")
_logger.setLevel(logging.INFO)
_handler = logging.FileHandler(AUDIT_LOG_PATH, encoding="utf-8")
_handler.setFormatter(logging.Formatter("%(message)s"))
_logger.addHandler(_handler)


def log_request(record: dict) -> None:
    """Write one JSON line to the audit log."""
    record["timestamp"] = datetime.utcnow().isoformat() + "Z"
    _logger.info(json.dumps(record, ensure_ascii=False))
