"""Bounded, local-only report file loading with unambiguous JSON semantics."""
from __future__ import annotations

import json
import math
from pathlib import Path

MAX_REPORT_BYTES = 2 * 1024 * 1024


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            # Do not repeat arbitrary untrusted imported text in diagnostics.
            raise ValueError("Duplicate report object field.")
        obj[key] = value
    return obj


def _reject_nonfinite(_value):
    raise ValueError("Unsupported report numeric value.")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Unsupported report numeric value.")
    return number


def load_report(path: str | Path) -> dict:
    """Read at most MAX_REPORT_BYTES+1 bytes; do not trust a prior file size."""
    with Path(path).open("rb") as file:
        data = file.read(MAX_REPORT_BYTES + 1)
    if len(data) > MAX_REPORT_BYTES:
        raise ValueError("Report too large.")
    try:
        obj = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_nonfinite,
            parse_float=_finite_float,
        )
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("Invalid report encoding or structure.") from exc
    if not isinstance(obj, dict):
        raise ValueError("Invalid report object.")
    return obj
