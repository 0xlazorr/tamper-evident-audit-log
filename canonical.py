"""Deterministic canonical JSON serialization with Unicode NFC normalization and float safety."""

import json
import math
import unicodedata
from typing import Any


def _normalize_value(val: Any) -> Any:
    if isinstance(val, str):
        return unicodedata.normalize("NFC", val)
    if isinstance(val, bool) or val is None or isinstance(val, int):
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("Non-finite floats (NaN, Infinity) are forbidden in canonical JSON")
        if val == 0.0:
            return 0.0  # Normalize -0.0 to 0.0
        return val
    if isinstance(val, (list, tuple)):
        return [_normalize_value(item) for item in val]
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for k, v in val.items():
            if not isinstance(k, str):
                raise TypeError("Canonical JSON object keys must be strings")
            norm_k = unicodedata.normalize("NFC", k)
            if norm_k in out:
                raise ValueError(f"Duplicate key after Unicode NFC normalization: {norm_k!r}")
            out[norm_k] = _normalize_value(v)
        return out
    raise TypeError(f"Unsupported type for canonical JSON: {type(val).__name__}")


def canonical_json(obj: dict) -> bytes:
    """Serialize a dict deterministically (NFC Unicode, sorted keys, compact separators, no NaN)."""
    if not isinstance(obj, dict):
        raise TypeError("Top-level canonical record must be a dict")
    normalized = _normalize_value(obj)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
