"""Decode bounded JSON documents and validate exact scalar and field domains."""

from __future__ import annotations

import json
import math
import posixpath
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, NoReturn, Tuple


_UINT32_MAX = (1 << 32) - 1
_UINT64_MAX = (1 << 64) - 1
# Four-byte UTF-8 code points keep the decoded document below 64 MiB.
MAX_JSON_DOCUMENT_CHARACTERS = 16 * 1024 * 1024
MAX_TREX_CAPABILITY_TEXT_BYTES = 128
MAX_TREX_RX_CAPABILITIES = 16
# ASCII quotes and backslashes require two bytes each when JSON-escaped.
MAX_TREX_PORT_RECORD_BYTES = (MAX_TREX_RX_CAPABILITIES + 2) * (2 * MAX_TREX_CAPABILITY_TEXT_BYTES + 3) + 256


class JsonContractError(ValueError):
    """Raised when JSON bytes do not satisfy one exact evidence contract."""


def _require_utf8_encoding(value: str, context: str) -> None:
    """Reject a decoded string that cannot be encoded as strict UTF-8."""
    try:
        value.encode("utf-8")
    except UnicodeError as exc:
        raise JsonContractError(f"{context} is not valid UTF-8") from exc


def _validate_decoded_utf8(value: object) -> None:
    """Validate every string in one decoded acyclic JSON value."""
    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, str):
            _require_utf8_encoding(current, "JSON string")
        elif isinstance(current, dict):
            for key, nested in current.items():
                _require_utf8_encoding(key, "JSON object key")
                pending.append(nested)
        elif isinstance(current, list):
            pending.extend(current)


def parse_exact_json_object(raw_json: str, context: str) -> Dict[str, Any]:
    """
    Parse one JSON object with duplicate-key and non-finite-value rejection.

    Parameters
    ----------
    raw_json : str
        Complete candidate JSON document.
    context : str
        Stable producer name used in diagnostics.

    Returns
    -------
    Dict[str, Any]
        Parsed top-level object.

    Raises
    ------
    JsonContractError
        If parsing fails, a key is duplicated, a non-finite constant appears,
        a decoded string is not strict UTF-8, or the top-level value is not an
        object.
    """
    if (
        not isinstance(raw_json, str)
        or not raw_json
        or len(raw_json) > MAX_JSON_DOCUMENT_CHARACTERS
    ):
        raise JsonContractError(f"{context} returned empty or oversized JSON")
    try:
        value = json.loads(
            raw_json,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
        _validate_decoded_utf8(value)
    except (
        json.JSONDecodeError,
        TypeError,
        JsonContractError,
        MemoryError,
        RecursionError,
    ) as exc:
        raise JsonContractError(f"{context} returned malformed JSON") from exc
    if not isinstance(value, dict):
        raise JsonContractError(f"{context} must return one JSON object")
    return value


def require_exact_keys(
    value: Dict[str, Any], expected: Iterable[str], context: str
) -> None:
    """Require exact object membership in both directions."""
    expected_keys = frozenset(expected)
    actual_keys = frozenset(value)
    if actual_keys != expected_keys:
        raise JsonContractError(
            f"{context} field membership mismatch: "
            f"missing={sorted(expected_keys - actual_keys)} "
            f"unknown={sorted(actual_keys - expected_keys)}"
        )


def require_key_contract(
    value: Dict[str, Any],
    required: Iterable[str],
    optional: Iterable[str],
    context: str,
) -> None:
    """Require all mandatory keys and reject keys outside one declared shape."""
    required_keys = frozenset(required)
    allowed_keys = required_keys | frozenset(optional)
    actual_keys = frozenset(value)
    if not required_keys.issubset(actual_keys) or not actual_keys.issubset(
        allowed_keys
    ):
        raise JsonContractError(
            f"{context} field membership mismatch: "
            f"missing={sorted(required_keys - actual_keys)} "
            f"unknown={sorted(actual_keys - allowed_keys)}"
        )


def require_object(value: object, context: str) -> Dict[str, Any]:
    """Return one object or reject its exact type."""
    if not isinstance(value, dict):
        raise JsonContractError(f"{context} must be an object")
    return value


def require_array(value: object, context: str) -> List[Any]:
    """Return one array or reject its exact type."""
    if not isinstance(value, list):
        raise JsonContractError(f"{context} must be an array")
    return value


def require_string(value: object, context: str, *, allow_empty: bool = False) -> str:
    """Return one string, optionally permitting empty content."""
    if not isinstance(value, str) or (not allow_empty and not value):
        raise JsonContractError(f"{context} must be a valid string")
    _require_utf8_encoding(value, context)
    return value


def require_optional_string(value: object, context: str) -> str | None:
    """Return one nonempty string or explicit JSON null."""
    return None if value is None else require_string(value, context)


def require_bool(value: object, context: str) -> bool:
    """Return one JSON boolean without integer coercion."""
    if not isinstance(value, bool):
        raise JsonContractError(f"{context} must be a boolean")
    return value


def require_int(
    value: object,
    context: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    """Return one exact integer inside optional inclusive bounds."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise JsonContractError(f"{context} must be an integer")
    if minimum is not None and value < minimum:
        raise JsonContractError(f"{context} is below its minimum")
    if maximum is not None and value > maximum:
        raise JsonContractError(f"{context} exceeds its maximum")
    return value


def require_number(
    value: object,
    context: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    """Return one finite JSON number inside optional inclusive bounds."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise JsonContractError(f"{context} must be a number")
    try:
        result = float(value)
    except (OverflowError, ValueError) as exc:
        raise JsonContractError(f"{context} is outside the numeric domain") from exc
    if not math.isfinite(result):
        raise JsonContractError(f"{context} must be finite")
    if minimum is not None and result < minimum:
        raise JsonContractError(f"{context} is below its minimum")
    if maximum is not None and result > maximum:
        raise JsonContractError(f"{context} exceeds its maximum")
    return result


def require_timestamp(value: object, context: str) -> str:
    """Return one canonical UTC ISO-8601 timestamp string."""
    timestamp = require_string(value, context)
    try:
        parsed = datetime.fromisoformat(timestamp)
    except ValueError as exc:
        raise JsonContractError(f"{context} is not ISO-8601") from exc
    if (
        parsed.tzinfo is None
        or parsed.utcoffset() is None
        or parsed.utcoffset() != timedelta(0)
        or parsed.isoformat() != timestamp
    ):
        raise JsonContractError(f"{context} is not canonical UTC")
    return timestamp


def _reject_duplicate_pairs(pairs: List[Tuple[str, object]]) -> Dict[str, object]:
    """Construct one object while rejecting its first duplicate key."""
    result: Dict[str, object] = {}
    for key, value in pairs:
        _require_utf8_encoding(key, "JSON object key")
        if key in result:
            raise JsonContractError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> NoReturn:
    """Reject NaN and infinity spellings accepted by Python's decoder."""
    raise JsonContractError(f"non-finite JSON constant: {value}")


def require_absolute_path(value: object, context: str) -> str:
    """Return one normalized absolute POSIX path."""
    path = require_string(value, context)
    if (
        not path.startswith("/")
        or path.startswith("//")
        or not path.isprintable()
        or posixpath.normpath(path) != path
    ):
        raise JsonContractError(f"{context} must be an exact absolute path")
    return path
