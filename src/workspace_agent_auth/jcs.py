"""Strict RFC 8785 JSON Canonicalization Scheme (JCS) implementation."""

from __future__ import annotations

import json
import math
from typing import Any

MAX_SAFE_IEEE754_INT = (1 << 53) - 1


class JcsError(ValueError):
    """Raised when input cannot be canonicalized under RFC 8785."""


def _utf16_sort_key(text: str) -> bytes:
    """Sort key matching UTF-16 code unit ordering required by RFC 8785 Section 3.2.3."""
    return text.encode("utf-16-be")


def _validate_no_lone_surrogates(text: str) -> None:
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise JcsError("Lone UTF-16 surrogate is not permitted in RFC 8785 strings.") from exc


def _escape_string(text: str) -> str:
    _validate_no_lone_surrogates(text)
    out: list[str] = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0D:
            out.append("\\r")
        elif code == 0x09:
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _format_number(value: int | float) -> str:
    """Serialize IEEE 754 numbers per RFC 8785 Section 3.2.2.3 (ES6 Number.prototype.toString)."""
    if isinstance(value, bool):
        raise JcsError("Booleans must not be routed to _format_number.")
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_IEEE754_INT:
            raise JcsError(
                f"Integer {value} exceeds IEEE 754 safe range (+/- 2^53 - 1) required for "
                "cross-language RFC 8785 interoperability."
            )
        return str(value)
    return _format_float(value)


def _format_float(value: float) -> str:
    if not math.isfinite(value):
        raise JcsError("Non-finite numbers (NaN/Infinity) are invalid in RFC 8785.")
    if value == 0.0:
        return "0"

    sign = "-" if value < 0 else ""
    abs_val = abs(value)

    raw = repr(abs_val)
    if "e" in raw or "E" in raw:
        mantissa, exp_str = raw.lower().split("e")
        exp = int(exp_str)
    else:
        mantissa = raw
        exp = 0

    if "." in mantissa:
        int_part, frac_part = mantissa.split(".")
        digits = (int_part + frac_part).lstrip("0")
        if not digits:
            return "0"
        if int_part.lstrip("0"):
            n = len(int_part.lstrip("0")) + exp
        else:
            leading_zeros = len(frac_part) - len(frac_part.lstrip("0"))
            n = -leading_zeros + exp
    else:
        digits = mantissa.lstrip("0")
        n = len(digits) + exp

    digits = digits.rstrip("0")
    k = len(digits)

    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    exp_sign = "+" if (n - 1) >= 0 else "-"
    if k == 1:
        return f"{sign}{digits}e{exp_sign}{abs(n - 1)}"
    return f"{sign}{digits[0]}.{digits[1:]}e{exp_sign}{abs(n - 1)}"


def _serialize(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_number(value)
    if isinstance(value, str):
        return _escape_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_serialize(item) for item in value) + "]"
    if isinstance(value, dict):
        items: list[tuple[bytes, str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise JcsError(f"JSON object key must be str, got {type(k).__name__}.")
            _validate_no_lone_surrogates(k)
            items.append((_utf16_sort_key(k), k, v))
        items.sort(key=lambda pair: pair[0])
        return "{" + ",".join(f"{_escape_string(k)}:{_serialize(v)}" for _, k, v in items) + "}"
    raise JcsError(f"Unsupported type for RFC 8785 canonicalization: {type(value).__name__}.")


def canonicalize(data: Any) -> bytes:
    """Return UTF-8 RFC 8785 canonical JSON bytes for data."""
    try:
        return _serialize(data).encode("utf-8")
    except RecursionError as exc:
        raise JcsError("JSON nesting depth exceeds safe canonicalization bound.") from exc


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, val in pairs:
        _validate_no_lone_surrogates(key)
        if key in result:
            raise JcsError(f"Duplicate JSON object key rejected: {key!r}")
        result[key] = val
    return result


def loads_strict(raw: str | bytes, *, max_bytes: int = 1_048_576) -> Any:
    """Parse JSON rejecting duplicate keys, NaN/Infinity, lone surrogates, and deep nesting."""
    raw_len = len(raw) if isinstance(raw, bytes) else len(raw.encode("utf-8", errors="replace"))
    if raw_len > max_bytes:
        raise JcsError(f"JSON payload exceeds {max_bytes}-byte limit.")

    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise JcsError("Invalid UTF-8 in JSON payload.") from exc
    else:
        _validate_no_lone_surrogates(raw)
        text = raw

    def _reject_constant(const: str) -> Any:
        raise JcsError(f"Non-standard JSON constant rejected: {const}")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise JcsError(f"Invalid or overly nested JSON payload: {exc}") from exc

    canonicalize(parsed)
    return parsed
