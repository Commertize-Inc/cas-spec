# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Commertize, Inc.

"""Hex, integer and address helpers with the same rules as packages/verify-ts/src/hex.ts.

The TypeScript reference reads JSON values with JavaScript types. The helpers here map those
types onto Python ones so that the same JSON input gets the same answer:

- a JavaScript number is a Python ``int`` or ``float`` (never ``bool``: ``True`` is not 1 here);
- ``Number.isSafeInteger`` is :func:`safe_int`;
- a JavaScript regular expression without flags anchors with ``fullmatch`` (``$`` in Python
  would also accept a trailing newline) and its ``\\d`` is written ``[0-9]`` (Python's ``\\d``
  accepts non-ASCII digits).
"""

from __future__ import annotations

import re
from typing import Any

from .keccak import keccak256

MAX_SAFE_INTEGER = (1 << 53) - 1
MAX_UINT256 = (1 << 256) - 1

_HEX = re.compile(r"0x(?:[0-9a-fA-F]{2})*")
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")


def is_hex(v: object) -> bool:
    """True for an even-length ``0x`` hex string (``"0x"`` included)."""
    return isinstance(v, str) and _HEX.fullmatch(v) is not None


def hex_to_bytes(h: str) -> bytes:
    if not is_hex(h):
        raise ValueError("not even-length 0x hex")
    return bytes.fromhex(h[2:])


def bytes_to_hex(b: bytes | bytearray) -> str:
    return "0x" + bytes(b).hex()


def big_to_bytes32(v: int) -> bytes:
    if v < 0 or v > MAX_UINT256:
        raise ValueError("out of uint256 range")
    return v.to_bytes(32, "big")


def bytes_to_big(b: bytes | bytearray) -> int:
    return int.from_bytes(bytes(b), "big")


def utf8(s: str) -> bytes:
    """UTF-8 bytes of a string as JavaScript's TextEncoder gives them.

    A Python ``str`` can hold surrogate code points that a JavaScript string would hold as UTF-16
    units. A high surrogate followed by a low one becomes the astral character they encode, and a
    lone surrogate becomes U+FFFD, as TextEncoder does.
    """
    return s.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace").encode("utf-8")


def is_js_number(v: object) -> bool:
    """A value JavaScript would see as ``typeof v === "number"``: an int or float, never a bool."""
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def safe_int(v: object) -> int | None:
    """``Number.isSafeInteger(v)``: the integer, or None. An integral float such as 5.0 counts, as in JavaScript."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v if -MAX_SAFE_INTEGER <= v <= MAX_SAFE_INTEGER else None
    if isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")) or not v.is_integer():
            return None
        i = int(v)
        return i if -MAX_SAFE_INTEGER <= i <= MAX_SAFE_INTEGER else None
    return None


def js_strict_equal_number(a: object, b: object) -> bool:
    """``a === b`` where ``b`` is a number: ``a`` must be a number too."""
    return is_js_number(a) and is_js_number(b) and a == b


def to_checksum_address(a: str) -> str:
    if not isinstance(a, str) or _ADDRESS.fullmatch(a) is None:
        raise ValueError("not an address")
    lower = a[2:].lower()
    h = keccak256(lower.encode("ascii")).hex()
    return "0x" + "".join(ch.upper() if int(h[i], 16) >= 8 else ch for i, ch in enumerate(lower))


def is_address(v: object) -> bool:
    """True for a 20-byte ``0x`` address. Mixed case must carry a valid EIP-55 checksum."""
    if not isinstance(v, str) or _ADDRESS.fullmatch(v) is None:
        return False
    body = v[2:]
    if body == body.lower() or body == body.upper():
        return True
    return to_checksum_address(v) == v


def same_address(a: object, b: object) -> bool:
    return is_address(a) and is_address(b) and a.lower() == b.lower()  # type: ignore[union-attr]


class _Unset:
    """A key that is absent, as distinct from a key present with the value None (JavaScript null)."""

    _instance: _Unset | None = None

    def __new__(cls) -> _Unset:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "UNSET"

    def __bool__(self) -> bool:
        return False


UNSET: Any = _Unset()


def get(obj: object, key: str) -> Any:
    """``obj[key]`` as JavaScript property access would read it: UNSET when obj is not a mapping or lacks the key."""
    if isinstance(obj, dict) and key in obj:
        return obj[key]
    return UNSET


def is_js_object(v: object) -> bool:
    """``typeof v === "object" && v !== null``: a dict or a list."""
    return isinstance(v, (dict, list))
