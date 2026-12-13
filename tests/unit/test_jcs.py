"""RFC 8785 JSON Canonicalization Scheme (JCS) golden & adversarial tests."""

from __future__ import annotations

import pytest

from workspace_agent_auth.jcs import JcsError, canonicalize, loads_strict


def test_rfc8785_utf16_key_sorting_vector() -> None:
    """RFC 8785 Section 3.2.3: U+1F600 (surrogate pair D83D DE00) sorts BEFORE U+FB33 (FB33)."""
    # In UTF-8 / Python Unicode codepoints: 0xFB33 < 0x1F600.
    # In UTF-16 code units (RFC 8785): 0xD83D < 0xFB33, so emoji MUST come first!
    obj = {
        "\ufb33": "hebrew",
        "\U0001f600": "emoji",
        "\u0080": "ctrl",
        "\r": "cr",
        "1": "one",
        "a": "lower-a",
        "\u20ac": "euro",
    }
    expected = (
        '{"\\r":"cr","1":"one","a":"lower-a","\u0080":"ctrl",'
        '"\u20ac":"euro","\U0001f600":"emoji","\ufb33":"hebrew"}'
    ).encode("utf-8")
    assert canonicalize(obj) == expected


@pytest.mark.parametrize(
    ("num", "expected"),
    [
        (0, b"0"),
        (-0.0, b"0"),
        (1.0, b"1"),
        (1e20, b"100000000000000000000"),
        (1e21, b"1e+21"),
        (1e-6, b"0.000001"),
        (1e-7, b"1e-7"),
        (333333333.33333329, b"333333333.3333333"),
        (1e30, b"1e+30"),
        (4.50, b"4.5"),
        (2e-3, b"0.002"),
        (0.000000000000000000000000001, b"1e-27"),
    ],
)
def test_rfc8785_number_serialization_vectors(num: int | float, expected: bytes) -> None:
    assert canonicalize(num) == expected


def test_loads_strict_rejects_duplicate_keys() -> None:
    with pytest.raises(JcsError, match="Duplicate"):
        loads_strict('{"a": 1, "a": 2}')


def test_loads_strict_rejects_nan_and_infinity() -> None:
    for bad in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'):
        with pytest.raises(JcsError):
            loads_strict(bad)


def test_rejects_lone_surrogates() -> None:
    with pytest.raises(JcsError, match="surrogate"):
        canonicalize({"bad": "\ud800"})
    with pytest.raises(JcsError, match="surrogate"):
        loads_strict(r'{"bad": "\uD800"}')


def test_rejects_unsafe_ieee754_integers() -> None:
    with pytest.raises(JcsError, match="IEEE 754"):
        canonicalize({"big": (1 << 53)})
    assert canonicalize({"max_safe": (1 << 53) - 1}) == b'{"max_safe":9007199254740991}'
