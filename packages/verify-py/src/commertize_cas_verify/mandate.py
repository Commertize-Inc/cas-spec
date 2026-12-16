# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Commertize, Inc.

"""CAS-1 signed mandate: the canonical EIP-712 types, signature recovery and the scope check.

Pure functions. No network, no key, no clock unless you omit ``at``. Same rules, reason codes and
detail strings as packages/verify-ts/src/mandate.ts.

Inputs are JSON-shaped (dicts, lists, str, int). A key that is absent is "not given"; a key present
with the value None is JavaScript null and is judged as the reference judges null.
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Literal, Mapping, Optional, Tuple, TypedDict

from .eip712 import typed_data_digest
from .hex import (
    UNSET,
    big_to_bytes32,
    bytes_to_hex,
    get,
    hex_to_bytes,
    is_address,
    is_hex,
    is_js_object,
    safe_int,
    same_address,
)
from .keccak import keccak256
from .secp256k1 import recover_address

SPEC_VERSION = "cas-1.0"
MANDATE_DOMAIN_NAME = "CAS Mandate"
MANDATE_DOMAIN_VERSION = "1"

#: The CAS-1 Mandate type, field for field. A typed-data object whose Mandate type differs is refused.
MANDATE_TYPE: Tuple[Mapping[str, str], ...] = (
    {"name": "schema", "type": "string"},
    {"name": "principal", "type": "address"},
    {"name": "agent", "type": "address"},
    {"name": "credentialId", "type": "uint256"},
    {"name": "taskClasses", "type": "string[]"},
    {"name": "assetClasses", "type": "string[]"},
    {"name": "counterparties", "type": "address[]"},
    {"name": "spendCap", "type": "uint256"},
    {"name": "validAfter", "type": "uint64"},
    {"name": "validBefore", "type": "uint64"},
    {"name": "nonce", "type": "bytes32"},
)

MandateReason = Literal[
    "VALID",
    "MALFORMED",
    "UNSUPPORTED_VERSION",
    "WRONG_DOMAIN",
    "BAD_SIGNATURE",
    "PRINCIPAL_MISMATCH",
    "SUBJECT_MISMATCH",
    "UNSUPPORTED_SPEND_CAP",
    "NOT_YET_VALID",
    "EXPIRED",
    "SCOPE_DENIED",
]


class _MandateResultRequired(TypedDict):
    valid: bool
    reason: MandateReason


class MandateResult(_MandateResultRequired, total=False):
    detail: str
    #: Lower-case address recovered from the signature.
    signer: str
    #: The EIP-712 digest the principal signed. Also the ``ref`` of the mandate's anchor credential.
    digest: str


class Action(TypedDict, total=False):
    taskClass: str
    assetClass: str
    counterparty: str
    #: Base units, decimal integer string. Absent (or None) means 0.
    amount: str


_DEC = re.compile(r"0|[1-9][0-9]{0,77}")
_MAX_LIST = 64
_CLASS = re.compile(r"[a-z0-9][a-z0-9._:-]{0,63}")
_ZERO_ADDRESS = "0x" + "0" * 40


def _dec(v: object) -> bool:
    return isinstance(v, str) and _DEC.fullmatch(v) is not None


def _fail(reason: MandateReason, detail: Optional[str] = None, **extra: str) -> MandateResult:
    out: Dict[str, Any] = {"valid": False, "reason": reason}
    if detail:
        out["detail"] = detail
    out.update(extra)
    return out  # type: ignore[return-value]


def _same_type(a: object, b: Tuple[Mapping[str, str], ...]) -> bool:
    return (
        isinstance(a, list)
        and len(a) == len(b)
        and all(isinstance(f, dict) and _str_eq(f.get("name"), g["name"]) and _str_eq(f.get("type"), g["type"]) for f, g in zip(a, b))
    )


def _str_eq(a: object, b: str) -> bool:
    return isinstance(a, str) and a == b


def _as_seconds(v: object) -> Optional[int]:
    i = safe_int(v)
    if i is not None:
        return i if i >= 0 else None
    if _dec(v):
        return int(v)  # type: ignore[arg-type]
    return None


def _shape_problem(m: object) -> Optional[str]:
    """Structural checks on the message beyond what EIP-712 hashing enforces. A detail string or None."""
    principal, agent = get(m, "principal"), get(m, "agent")
    if not is_address(principal) or not is_address(agent):
        return "principal and agent must be addresses"
    if principal.lower() == _ZERO_ADDRESS or agent.lower() == _ZERO_ADDRESS:
        return "zero address"
    if not _dec(get(m, "credentialId")):
        return "credentialId must be a decimal string"
    for k in ("taskClasses", "assetClasses"):
        lst = get(m, k)
        if not isinstance(lst, list) or len(lst) > _MAX_LIST or any(not isinstance(x, str) or _CLASS.fullmatch(x) is None for x in lst):
            return f"{k}: up to {_MAX_LIST} lower-case class names"
        if len(set(lst)) != len(lst):
            return f"{k}: duplicate entry"
    if len(get(m, "taskClasses")) == 0:
        return "taskClasses must not be empty"
    c = get(m, "counterparties")
    if not isinstance(c, list) or len(c) > _MAX_LIST or any(not is_address(x) for x in c):
        return f"counterparties: up to {_MAX_LIST} addresses"
    if len({x.lower() for x in c}) != len(c):
        return "counterparties: duplicate entry"
    if not _dec(get(m, "spendCap")):
        return "spendCap must be a decimal string"
    a = _as_seconds(get(m, "validAfter"))
    b = _as_seconds(get(m, "validBefore"))
    if a is None or b is None or b >= 1 << 64:
        return "validAfter/validBefore must be uint64 seconds"
    if b <= a:
        return "validBefore must be after validAfter"
    nonce = get(m, "nonce")
    if not is_hex(nonce) or len(hex_to_bytes(nonce)) != 32:
        return "nonce must be bytes32"
    return None


def _scope_ok() -> Dict[str, Any]:
    return {"ok": True}


def _scope_no(detail: str) -> Dict[str, Any]:
    return {"ok": False, "detail": detail}


def allows(m: Mapping[str, Any], action: Mapping[str, Any]) -> Dict[str, Any]:
    """The scope check. ``{"ok": True}`` only if every requested element is inside the mandate.

    Empty lists grant nothing: an action naming an asset class or counterparty needs it listed.
    It checks the mandate's shape too, since it can be called on its own.
    """
    task, asset, cps, cap = get(m, "taskClasses"), get(m, "assetClasses"), get(m, "counterparties"), get(m, "spendCap")
    if (
        not isinstance(task, list)
        or not isinstance(asset, list)
        or not isinstance(cps, list)
        or any(not isinstance(x, str) for x in [*task, *asset, *cps])
        or not _dec(cap)
    ):
        return _scope_no("not a CAS-1 mandate")
    if not is_js_object(action):
        return _scope_no("no action")
    tc = get(action, "taskClass")
    if not isinstance(tc, str) or tc not in task:
        return _scope_no("taskClass not granted")
    ac = get(action, "assetClass")
    if ac is not UNSET and (not isinstance(ac, str) or ac not in asset):
        return _scope_no("assetClass not granted")
    cp = get(action, "counterparty")
    if cp is not UNSET:
        if not is_address(cp):
            return _scope_no("counterparty is not an address")
        if not any(same_address(x, cp) for x in cps):
            return _scope_no("counterparty not granted")
    amount = get(action, "amount")
    if amount is UNSET or amount is None:
        amount = "0"
    if not _dec(amount):
        return _scope_no("amount must be a decimal string")
    if int(amount) > int(cap):
        return _scope_no("amount over spendCap")
    return _scope_ok()


def mandate_anchor_id(agent: str, digest: str) -> str:
    """The id (decimal string) of the TASK_MANDATE credential that anchors this mandate: idFor(agent, TASK_MANDATE, digest)."""
    if not is_address(agent):
        raise ValueError("agent is not an address")
    enc = bytes(12) + hex_to_bytes(agent) + big_to_bytes32(1) + hex_to_bytes(digest)
    return str(int.from_bytes(keccak256(enc), "big"))


# JavaScript's StringToBigInt trims these (WhiteSpace and LineTerminator).
_JS_WS = "\t\n\v\f\r                  　﻿"
# Decimal strings are capped at 78 digits (enough for any uint256) so no conversion is unbounded; a longer
# one is refused like any other chain id that cannot match (WRONG_DOMAIN).
_JS_BIGINT_STR = re.compile(r"[+-]?[0-9]{1,78}|0[xX][0-9a-fA-F]+|0[oO][0-7]+|0[bB][01]+")


def _js_bigint(v: object) -> int:
    """``BigInt(v)`` as JavaScript computes it, for the domain chain id comparison."""
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")) or not v.is_integer():
            raise ValueError("not an integer")
        return int(v)
    if isinstance(v, str):
        s = v.strip(_JS_WS)
        if s == "":
            return 0
        if _JS_BIGINT_STR.fullmatch(s) is None:
            raise ValueError("not an integer")
        return int(s, 0) if s[:2].lower() in ("0x", "0o", "0b") else int(s)
    raise ValueError("not an integer")


def _domain_keys(d: object) -> List[str]:
    if isinstance(d, list):
        return [str(i) for i in range(len(d))]
    return [k for k in d] if isinstance(d, dict) else []


def verify_mandate(typed_data: Any, signature: Any, opts: Mapping[str, Any]) -> MandateResult:
    """Verifies a CAS-1 mandate offline.

    Checks the canonical types, the domain, the signature by ``principal``, the window, the v1
    spend-cap rule and, if ``opts["action"]`` is given, the scope. It does NOT read the chain:
    anchoring and revocation are checked by :func:`commertize_cas_verify.verify`.

    ``opts``: ``chainId`` (required domain chain id), ``contract`` (required domain
    verifyingContract), ``agent`` (if given, the mandate must name it), ``action`` (if given, the
    scope check runs), ``at`` (unix seconds for the window check; default now).
    """
    if not is_js_object(opts):
        return _fail("MALFORMED", "options must be an object")
    at_opt = get(opts, "at")
    if at_opt is not UNSET and (safe_int(at_opt) is None or safe_int(at_opt) < 0):  # type: ignore[operator]
        return _fail("MALFORMED", "at must be whole non-negative unix seconds")
    if not is_js_object(typed_data):
        return _fail("MALFORMED", "typed data is not an object")
    td = typed_data
    types = get(td, "types")
    if not _str_eq(get(td, "primaryType"), "Mandate") or not is_js_object(types):
        return _fail("MALFORMED", "primaryType must be Mandate")
    # Spec 4.2: a type other than EIP712Domain and Mandate is refused like a changed Mandate type.
    if any(k not in ("Mandate", "EIP712Domain") for k in _domain_keys(types)):
        return _fail("UNSUPPORTED_VERSION", "unexpected types")
    if not _same_type(get(types, "Mandate"), MANDATE_TYPE):
        return _fail("UNSUPPORTED_VERSION", "Mandate type is not the CAS-1 type")
    m = get(td, "message")
    if not is_js_object(m):
        return _fail("MALFORMED", "message is not an object")
    # Exact match (spec 4.2: "cas-1.0" for this version). It also bounds the work: nothing is hashed for a longer string.
    if not _str_eq(get(m, "schema"), SPEC_VERSION):
        return _fail("UNSUPPORTED_VERSION", f"schema must be {SPEC_VERSION}")
    shape = _shape_problem(m)
    if shape:
        return _fail("MALFORMED", shape)

    d = get(td, "domain")
    if not is_js_object(d):
        return _fail("WRONG_DOMAIN", "no domain")
    keys = _domain_keys(d)
    if any(not isinstance(k, str) for k in keys) or ",".join(sorted(keys)) != "chainId,name,verifyingContract,version":
        return _fail("WRONG_DOMAIN", "domain must have exactly name, version, chainId, verifyingContract")
    if not _str_eq(get(d, "name"), MANDATE_DOMAIN_NAME) or not _str_eq(get(d, "version"), MANDATE_DOMAIN_VERSION):
        return _fail("WRONG_DOMAIN", "domain name/version")
    try:
        chain_ok = _js_bigint(get(d, "chainId")) == _js_bigint(get(opts, "chainId"))
    except Exception:
        chain_ok = False
    if not chain_ok:
        return _fail("WRONG_DOMAIN", "chainId")
    vc = get(d, "verifyingContract")
    if not isinstance(vc, str) or not same_address(vc, get(opts, "contract")):
        return _fail("WRONG_DOMAIN", "verifyingContract")

    try:
        digest = bytes_to_hex(typed_data_digest(td))
    except Exception as e:  # any failure to hash is a malformed mandate, never a crash
        return _fail("MALFORMED", _message(e))
    try:
        if not is_hex(signature):
            raise ValueError("signature is not hex")
        signer = recover_address(hex_to_bytes(digest), hex_to_bytes(signature))
    except Exception as e:
        return _fail("BAD_SIGNATURE", _message(e), digest=digest)
    if not same_address(signer, m["principal"]):
        return _fail("PRINCIPAL_MISMATCH", "signer is not the principal", digest=digest, signer=signer)
    agent = get(opts, "agent")
    if agent is not UNSET and not same_address(agent, m["agent"]):
        return _fail("SUBJECT_MISMATCH", "mandate names another agent", digest=digest, signer=signer)
    if int(m["spendCap"]) != 0:
        return _fail("UNSUPPORTED_SPEND_CAP", "CAS-1.0 mandates carry spendCap 0", digest=digest, signer=signer)

    at = safe_int(at_opt) if at_opt is not UNSET else int(time.time())
    if at < _as_seconds(m["validAfter"]):  # type: ignore[operator]
        return _fail("NOT_YET_VALID", None, digest=digest, signer=signer)
    if at >= _as_seconds(m["validBefore"]):  # type: ignore[operator]
        return _fail("EXPIRED", None, digest=digest, signer=signer)

    action = get(opts, "action")
    if action is not UNSET:
        s = allows(m, action)
        if not s["ok"]:
            return _fail("SCOPE_DENIED", s["detail"], digest=digest, signer=signer)
    return {"valid": True, "reason": "VALID", "digest": digest, "signer": signer}


def _message(e: BaseException) -> str:
    try:
        return str(e)
    except Exception:
        return "error"
