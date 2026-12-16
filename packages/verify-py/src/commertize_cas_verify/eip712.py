# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Commertize, Inc.

"""EIP-712 typed-data hashing (encodeType, hashStruct, the 0x1901 digest).

Supports the types CAS uses: address, bool, string, bytes, bytesN, uintN, intN, structs and
dynamic and fixed arrays. Same rules as packages/verify-ts/src/eip712.ts; failures are ValueError.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping

from .hex import UNSET, big_to_bytes32, hex_to_bytes, is_address, is_hex, safe_int, utf8
from .keccak import keccak256

TypedField = Dict[str, str]
Types = Mapping[str, List[TypedField]]

_DOMAIN_FIELDS: List[TypedField] = [
    {"name": "name", "type": "string"},
    {"name": "version", "type": "string"},
    {"name": "chainId", "type": "uint256"},
    {"name": "verifyingContract", "type": "address"},
    {"name": "salt", "type": "bytes32"},
]

# JavaScript's "." does not match these line terminators; Python's matches all but "\n".
_DOT = r"[^\n\r  ]"
_ARRAY_SUFFIXES = re.compile(r"(?:\[[0-9]*\])+\Z")
_ARRAY = re.compile(r"(" + _DOT + r"*)\[([0-9]*)\]")
_BYTES_N = re.compile(r"bytes([1-9]|[12][0-9]|3[0-2])")
_INT_N = re.compile(r"(u?)int([0-9]+)")
_DEC = re.compile(r"0|[1-9][0-9]*")
_HEX_INT = re.compile(r"0x[0-9a-fA-F]+")


def domain_type(domain: Mapping[str, Any]) -> List[TypedField]:
    """The EIP712Domain type for the fields actually present, in canonical order."""
    return [f for f in _DOMAIN_FIELDS if f["name"] in domain]


def _base_of(t: str) -> str:
    # Every array suffix, so B[][] and B[2][] both name the struct B.
    return _ARRAY_SUFFIXES.sub("", t, count=1)


def _is_struct(types: Types, t: object) -> bool:
    return isinstance(t, str) and t in types


def _fields(types: Types, name: str) -> List[TypedField]:
    fields = types[name]
    if not isinstance(fields, list) or any(
        not isinstance(f, dict) or not isinstance(f.get("name"), str) or not isinstance(f.get("type"), str) for f in fields
    ):
        raise ValueError(f"{name}: field list must be name/type pairs")
    return fields


def _deps(types: Types, primary: str, found: List[str]) -> None:
    base = _base_of(primary)
    if base in found or not _is_struct(types, base):
        return
    found.append(base)
    for f in _fields(types, base):
        _deps(types, f["type"], found)


def encode_type(types: Types, primary: str) -> str:
    if not _is_struct(types, primary):
        raise ValueError(f"unknown type {primary}")
    found: List[str] = []
    _deps(types, primary, found)
    rest = sorted(t for t in found if t != primary)

    def one(t: str) -> str:
        return t + "(" + ",".join(f["type"] + " " + f["name"] for f in _fields(types, t)) + ")"

    return "".join(one(t) for t in [primary, *rest])


def type_hash(types: Types, primary: str) -> bytes:
    return keccak256(utf8(encode_type(types, primary)))


def _to_int(v: object) -> int:
    # A Python int stands for both a JavaScript number and a bigint; an integral float is a number.
    if isinstance(v, int) and not isinstance(v, bool):
        return v
    if isinstance(v, float):
        i = safe_int(v)
        if i is not None:
            return i
    if isinstance(v, str) and (_DEC.fullmatch(v) or _HEX_INT.fullmatch(v)):
        return int(v, 0) if v.startswith("0x") else int(v)
    raise ValueError("not an integer")


def _encode_value(types: Types, typ: str, value: object) -> bytes:
    if _is_struct(types, typ):
        return hash_struct(types, typ, value)
    arr = _ARRAY.fullmatch(typ)
    if arr:
        if not isinstance(value, list):
            raise ValueError(f"{typ}: not an array")
        if arr.group(2) != "" and len(value) != int(arr.group(2)):
            raise ValueError(f"{typ}: wrong length")
        return keccak256(b"".join(_encode_value(types, arr.group(1), v) for v in value))
    if typ == "string":
        if not isinstance(value, str):
            raise ValueError("string: not a string")
        return keccak256(utf8(value))
    if typ == "bytes":
        if not is_hex(value):
            raise ValueError("bytes: not hex")
        return keccak256(hex_to_bytes(value))  # type: ignore[arg-type]
    if typ == "address":
        if not is_address(value):
            raise ValueError("address: not an address")
        return bytes(12) + hex_to_bytes(value)  # type: ignore[arg-type]
    if typ == "bool":
        if not isinstance(value, bool):
            raise ValueError("bool: not a boolean")
        return big_to_bytes32(1 if value else 0)
    bn = _BYTES_N.fullmatch(typ)
    if bn:
        if not is_hex(value) or len(hex_to_bytes(value)) != int(bn.group(1)):  # type: ignore[arg-type]
            raise ValueError(f"{typ}: wrong length")
        return hex_to_bytes(value).ljust(32, b"\x00")  # type: ignore[arg-type]
    un = _INT_N.fullmatch(typ)
    if un:
        bits = int(un.group(2))
        if bits < 8 or bits > 256 or bits % 8 != 0:
            raise ValueError(f"{typ}: bad width")
        v = _to_int(value)
        if un.group(1) == "u":
            if v < 0 or v >= 1 << bits:
                raise ValueError(f"{typ}: out of range")
            return big_to_bytes32(v)
        lim = 1 << (bits - 1)
        if v < -lim or v >= lim:
            raise ValueError(f"{typ}: out of range")
        return big_to_bytes32((1 << 256) + v if v < 0 else v)
    raise ValueError(f"unsupported type {typ}")


def hash_struct(types: Types, primary: str, value: object) -> bytes:
    if not _is_struct(types, primary):
        raise ValueError(f"unknown type {primary}")
    fields = _fields(types, primary)
    if not isinstance(value, dict):
        raise ValueError(f"{primary}: not an object")
    names = {f["name"] for f in fields}
    for k in value:
        if k not in names:
            raise ValueError(f"{primary}: unknown field {k}")
    parts = [type_hash(types, primary)]
    for f in fields:
        v = value.get(f["name"], UNSET)
        if v is UNSET:
            raise ValueError(f"{primary}: missing field {f['name']}")
        parts.append(_encode_value(types, f["type"], v))
    return keccak256(b"".join(parts))


def domain_separator(domain: Mapping[str, Any]) -> bytes:
    return hash_struct({"EIP712Domain": domain_type(domain)}, "EIP712Domain", domain)


def typed_data_digest(td: Mapping[str, Any]) -> bytes:
    """keccak256(0x19 0x01 || domainSeparator || hashStruct(message))."""
    if not isinstance(td, dict) or not isinstance(td.get("types"), dict):
        raise ValueError("typed data must be an object with types")
    types = dict(td["types"])
    types.pop("EIP712Domain", None)
    domain = td.get("domain")
    if not isinstance(domain, dict):
        raise ValueError("EIP712Domain: not an object")
    return keccak256(b"\x19\x01" + domain_separator(domain) + hash_struct(types, td.get("primaryType"), td.get("message")))  # type: ignore[arg-type]
