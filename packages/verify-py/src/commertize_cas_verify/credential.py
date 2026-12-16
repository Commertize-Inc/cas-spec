# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Commertize, Inc.

"""CAS-1 credential verification and the verify procedure of spec section 6.

A live read of a CASCredential-shaped contract through a provider you supply, or an offline read of
a state snapshot you supply. Read-only: no key, no transaction. Same rules, reason codes and detail
strings as packages/verify-ts/src/credential.ts, except where noted against the spec below.

Options are JSON-shaped dicts with the TypeScript key names (``trustedIssuers``, ``credentialId``,
``blockNumber`` ...), so a JSON request maps onto them unchanged. A key that is absent is "not
given"; a key present with the value None is JavaScript null and is judged as the reference judges
null (for example ``"action": None`` is a scope request that names nothing, and is denied).
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Literal, Mapping, Optional, Protocol, Tuple, TypedDict, Union

from .hex import (
    MAX_UINT256,
    UNSET,
    big_to_bytes32,
    bytes_to_big,
    bytes_to_hex,
    get,
    hex_to_bytes,
    is_address,
    is_hex,
    is_js_object,
    js_strict_equal_number,
    safe_int,
    same_address,
    to_checksum_address,
)
from .keccak import keccak256
from .mandate import mandate_anchor_id, verify_mandate


class Provider(Protocol):
    """Any EIP-1193-style provider: ``request({"method": ..., "params": [...]})`` returns the JSON-RPC result.

    Only eth_chainId, eth_blockNumber, eth_getCode and eth_call are used. Any exception it throws
    is a PROVIDER_ERROR result.
    """

    def request(self, args: Dict[str, Any]) -> Any: ...


#: Credential kinds, by enum value (spec 3.1). Kinds 4 and 5 are status records: never a credential.
KINDS: Tuple[str, ...] = (
    "KYA_REGISTERED",
    "TASK_MANDATE",
    "WORK_ACCEPTED",
    "ATTESTATION",
    "STATUS_REVOKED",
    "STATUS_REINSTATED",
)
#: The kinds a caller may ask for as a credential.
CREDENTIAL_KINDS: Tuple[str, ...] = KINDS[:4]
#: Status kinds (spec 3.2): read as a credential they give NOT_A_CREDENTIAL.
STATUS_KINDS: Tuple[str, ...] = KINDS[4:]
STATUSES: Tuple[str, ...] = ("NONE", "ISSUED", "REVOKED", "UNLINKED")
REVOKE_REASONS: Tuple[str, ...] = ("MANDATE_ENDED", "KYA_LAPSED", "MISUSE", "ERROR", "HOLDER_REQUEST", "LEGAL_ORDER")

#: The read-only interface fragment this verifier calls (human-readable signatures).
CREDENTIAL_INTERFACE: Tuple[str, ...] = (
    "function status(uint256 id) view returns (uint8)",
    "function isValid(uint256 id) view returns (bool)",
    "function paused() view returns (bool)",
    "function credential(uint256 id) view returns ((address subject, uint8 kind, uint8 status, uint8 reason, uint64 issuedAt, address issuer, bytes32 ref, bytes32 contentHash))",
    "function idFor(address subject, uint8 kind, bytes32 ref) pure returns (uint256)",
)


def _selector(sig: str) -> str:
    return bytes_to_hex(keccak256(sig.encode("ascii"))[:4])


SELECTORS: Dict[str, str] = {
    "status": _selector("status(uint256)"),
    "isValid": _selector("isValid(uint256)"),
    "paused": _selector("paused()"),
    "credential": _selector("credential(uint256)"),
}


class CredentialRecord(TypedDict):
    subject: str
    kind: str
    status: str
    #: Meaningful only when status is REVOKED.
    reason: str
    issuedAt: int
    issuer: str
    ref: str
    contentHash: str


CredentialReason = Literal[
    "VALID",
    "MALFORMED",
    "NO_TRUSTED_ISSUER",
    "PROVIDER_ERROR",
    "WRONG_CHAIN",
    "NO_CONTRACT",
    "INCONSISTENT_STATE",
    "NOT_FOUND",
    "REVOKED",
    "UNLINKED",
    "UNTRUSTED_ISSUER",
    "SUBJECT_MISMATCH",
    "WRONG_KIND",
    "PAUSED",
    "INVALID_ID",
    "NOT_A_CREDENTIAL",
]

Source = Literal["live", "snapshot"]


class _CredentialResultRequired(TypedDict):
    valid: bool
    reason: CredentialReason
    source: Source


class CredentialResult(_CredentialResultRequired, total=False):
    detail: str
    revokeReason: str
    credential: CredentialRecord
    blockNumber: int


VerifyReason = Literal[
    "VALID",
    "MALFORMED",
    "NO_TRUSTED_ISSUER",
    "PROVIDER_ERROR",
    "WRONG_CHAIN",
    "NO_CONTRACT",
    "INCONSISTENT_STATE",
    "NOT_FOUND",
    "REVOKED",
    "UNLINKED",
    "UNTRUSTED_ISSUER",
    "SUBJECT_MISMATCH",
    "WRONG_KIND",
    "PAUSED",
    "INVALID_ID",
    "NOT_A_CREDENTIAL",
    "UNSUPPORTED_VERSION",
    "WRONG_DOMAIN",
    "BAD_SIGNATURE",
    "PRINCIPAL_MISMATCH",
    "UNSUPPORTED_SPEND_CAP",
    "NOT_YET_VALID",
    "EXPIRED",
    "SCOPE_DENIED",
    "CREDENTIAL_MISMATCH",
    "MANDATE_NOT_ANCHORED",
    "MANDATE_REVOKED",
]

Step = Literal["input", "credential", "mandate", "anchor", "done"]


class _VerifyResultRequired(TypedDict):
    valid: bool
    reason: VerifyReason
    #: Which step decided the result.
    step: Step
    source: Source


class VerifyResult(_VerifyResultRequired, total=False):
    detail: str
    revokeReason: str
    blockNumber: int
    mandateDigest: str
    anchorId: str


_HASH32 = re.compile(r"0x[0-9a-fA-F]{64}")
_DEC = re.compile(r"0|[1-9][0-9]{0,77}")
_QUANTITY = re.compile(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)")


def id_for(subject: str, kind: Union[str, int], ref: str) -> int:
    """idFor(subject, kind, ref) = uint256(keccak256(word(subject) || word(kind) || ref)) (spec 3.1)."""
    if isinstance(kind, str):
        k = KINDS.index(kind) if kind in KINDS else -1
    elif isinstance(kind, int) and not isinstance(kind, bool):
        k = kind
    else:
        k = -1
    if not is_address(subject):
        raise ValueError("subject is not an address")
    if k < 0 or k >= len(KINDS):
        raise ValueError("unknown kind")
    if not isinstance(ref, str) or _HASH32.fullmatch(ref) is None:
        raise ValueError("ref is not 32 bytes")
    return bytes_to_big(keccak256(bytes(12) + hex_to_bytes(subject) + big_to_bytes32(k) + hex_to_bytes(ref)))


def _parse_id(v: object) -> Optional[int]:
    # A Python int stands for a JavaScript bigint here; a float (a JavaScript number) is refused, as in the reference.
    if isinstance(v, int) and not isinstance(v, bool):
        return v if 0 <= v <= MAX_UINT256 else None
    if isinstance(v, str) and _DEC.fullmatch(v):
        n = int(v)
        return n if n <= MAX_UINT256 else None
    return None


def _res(source: Source, reason: str, **extra: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {"valid": reason == "VALID", "reason": reason, "source": source}
    for k, v in extra.items():
        if v is not None and v is not UNSET and not (k == "detail" and v == ""):
            out[k] = v
    return out


def _words(h: object, n: int) -> List[int]:
    if not is_hex(h):
        raise ValueError("eth_call result is not hex")
    b = hex_to_bytes(h)  # type: ignore[arg-type]
    if len(b) != n * 32:
        raise ValueError(f"expected {n} words, got {len(b)} bytes")
    return [bytes_to_big(b[i * 32 : i * 32 + 32]) for i in range(n)]


def _as_address(w: int) -> str:
    if w >> 160 != 0:
        raise ValueError("dirty address word")
    return to_checksum_address(bytes_to_hex(big_to_bytes32(w)[12:]))


def _as_enum(w: int, names: Tuple[str, ...]) -> str:
    if w >= len(names):
        raise ValueError("enum out of range")
    return names[w]


def _as_bool(w: int) -> bool:
    if w > 1:
        raise ValueError("dirty bool word")
    return w == 1


def _decode_credential(h: object) -> CredentialRecord:
    w = _words(h, 8)
    if w[4] >= 1 << 64:
        raise ValueError("issuedAt out of range")
    return {
        "subject": _as_address(w[0]),
        "kind": _as_enum(w[1], KINDS),
        "status": _as_enum(w[2], STATUSES),
        "reason": _as_enum(w[3], REVOKE_REASONS),
        "issuedAt": w[4],
        "issuer": _as_address(w[5]),
        "ref": bytes_to_hex(big_to_bytes32(w[6])),
        "contentHash": bytes_to_hex(big_to_bytes32(w[7])),
    }


def _to_quantity(n: int) -> str:
    return hex(n)


def _from_quantity(q: object) -> int:
    if not isinstance(q, str) or _QUANTITY.fullmatch(q) is None:
        raise ValueError("not a quantity")
    v = int(q, 16)
    if v > (1 << 53) - 1:
        raise ValueError("quantity too large")
    return v


def _err_msg(e: BaseException) -> str:
    """A provider may throw anything: the detail must never fail."""
    try:
        return str(e)
    except Exception:
        return "provider error"


def _js_string(v: object) -> str:
    """``String(v)`` for the values a snapshot chain id can hold, for a detail message."""
    if v is UNSET:
        return "undefined"
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, (dict,)):
        return "[object Object]"
    if isinstance(v, list):
        return ",".join(_js_string(x) for x in v)
    return str(v)


class _State:
    __slots__ = ("record", "paused", "is_valid", "status_read", "block_number")

    def __init__(self, record: CredentialRecord, paused: bool, is_valid: bool, status_read: str, block_number: int) -> None:
        self.record = record
        self.paused = paused
        self.is_valid = is_valid
        self.status_read = status_read
        self.block_number = block_number


def _expected_is_valid(paused: bool, record: Mapping[str, Any]) -> bool:
    # Spec 3.3: isValid is true iff not paused, status == ISSUED, and kind is not 4 or 5.
    return not paused and record["status"] == "ISSUED" and record["kind"] not in STATUS_KINDS


def _read_live(p: Any, chain_id: int, contract: str, cid: int, block: Optional[int]) -> Union[_State, Dict[str, Any]]:
    def live(r: str, detail: Optional[str] = None, **extra: Any) -> Dict[str, Any]:
        return _res("live", r, detail=detail, **extra)

    try:
        got = _from_quantity(p.request({"method": "eth_chainId"}))
    except Exception as e:
        return live("PROVIDER_ERROR", _err_msg(e))
    if got != chain_id:
        return live("WRONG_CHAIN", f"provider is on chain {got}")
    try:
        block_number = block if block is not None else _from_quantity(p.request({"method": "eth_blockNumber"}))
    except Exception as e:
        return live("PROVIDER_ERROR", _err_msg(e))
    tag = _to_quantity(block_number)
    try:
        code = p.request({"method": "eth_getCode", "params": [contract, tag]})
        if not is_hex(code) or code == "0x":
            return live("NO_CONTRACT", blockNumber=block_number)
    except Exception as e:
        return live("PROVIDER_ERROR", _err_msg(e))

    def call(sel: str, arg: Optional[int] = None) -> Any:
        data = hex_to_bytes(sel) + (b"" if arg is None else big_to_bytes32(arg))
        return p.request({"method": "eth_call", "params": [{"to": contract, "data": bytes_to_hex(data)}, tag]})

    try:
        raw = [call(SELECTORS["credential"], cid), call(SELECTORS["paused"]), call(SELECTORS["isValid"], cid), call(SELECTORS["status"], cid)]
    except Exception as e:
        return live("PROVIDER_ERROR", _err_msg(e), blockNumber=block_number)
    try:
        return _State(
            record=_decode_credential(raw[0]),
            paused=_as_bool(_words(raw[1], 1)[0]),
            is_valid=_as_bool(_words(raw[2], 1)[0]),
            status_read=_as_enum(_words(raw[3], 1)[0], STATUSES),
            block_number=block_number,
        )
    except Exception as e:
        return live("INCONSISTENT_STATE", _err_msg(e), blockNumber=block_number)


def _read_snapshot(s: Any, chain_id: int, contract: str, cid: int) -> Union[_State, Dict[str, Any]]:
    def snap(r: str, detail: Optional[str] = None, **extra: Any) -> Dict[str, Any]:
        return _res("snapshot", r, detail=detail, **extra)

    if not is_js_object(s) or not (isinstance(get(s, "spec"), str) and get(s, "spec") == "cas-1.0"):
        return snap("MALFORMED", "snapshot spec must be cas-1.0")
    if not js_strict_equal_number(get(s, "chainId"), chain_id):
        return snap("WRONG_CHAIN", f"snapshot is for chain {_js_string(get(s, 'chainId'))}")
    sc = get(s, "contract")
    if not isinstance(sc, str) or not same_address(sc, contract):
        return snap("MALFORMED", "snapshot is for another contract")
    bn = safe_int(get(s, "blockNumber"))
    if bn is None or bn < 0 or not isinstance(get(s, "paused"), bool):
        return snap("MALFORMED", "snapshot blockNumber/paused")
    creds = get(s, "credentials")
    if not is_js_object(creds):
        return snap("MALFORMED", "snapshot credentials")
    block_number = bn
    paused: bool = s["paused"]
    # Own keys only. A JSON array is an object whose own keys are its indices, as in the reference.
    if isinstance(creds, list):
        c = creds[cid] if cid < len(creds) else UNSET
    else:
        c = creds.get(str(cid), UNSET)
    if c is UNSET:
        return snap("NOT_FOUND", blockNumber=block_number)
    ok = (
        isinstance(c, dict)
        and is_address(c.get("subject"))
        and is_address(c.get("issuer"))
        and _member(c.get("kind"), KINDS)
        and _member(c.get("status"), STATUSES)
        and _member(c.get("reason"), REVOKE_REASONS)
        and safe_int(c.get("issuedAt")) is not None
        and 0 <= safe_int(c.get("issuedAt")) < 1 << 64  # type: ignore[operator]  # uint64, as the live decoder
        and isinstance(c.get("ref"), str)
        and _HASH32.fullmatch(c["ref"]) is not None
        and isinstance(c.get("contentHash"), str)
        and _HASH32.fullmatch(c["contentHash"]) is not None
    )
    if not ok:
        return snap("MALFORMED", "snapshot credential record", blockNumber=block_number)
    record: CredentialRecord = {
        "subject": c["subject"],
        "kind": c["kind"],
        "status": c["status"],
        "reason": c["reason"],
        "issuedAt": safe_int(c["issuedAt"]),  # type: ignore[typeddict-item]
        "issuer": c["issuer"],
        "ref": c["ref"],
        "contentHash": c["contentHash"],
    }
    return _State(record, paused, _expected_is_valid(paused, record), record["status"], block_number)


def _member(v: object, names: Tuple[str, ...]) -> bool:
    return isinstance(v, str) and v in names


def verify_credential(chain_id: Any, contract: Any, id: Any, opts: Mapping[str, Any]) -> CredentialResult:
    """Verifies one credential.

    VALID only when: the record exists and is ISSUED, is not a status record, the contract is not
    paused, the issuer is in ``trustedIssuers``, the optional subject/kind match, and (live) every
    read agrees. Revocation is reported even while paused. Any read failure is a failure, never VALID.

    ``opts``: ``trustedIssuers`` (required, non-empty), exactly one of ``provider`` (live) or
    ``snapshot`` (offline), ``subject``, ``kind``, ``blockNumber`` (live: read at this block;
    default the latest block at call time, pinned for every read).
    """
    snapshot, provider = get(opts, "snapshot"), get(opts, "provider")
    source: Source = "snapshot" if snapshot is not UNSET and provider is UNSET else "live"
    if not is_js_object(opts):
        return _res(source, "MALFORMED", detail="options must be an object")  # type: ignore[return-value]
    cid_chain = safe_int(chain_id)
    if cid_chain is None or cid_chain <= 0:
        return _res(source, "MALFORMED", detail="chainId")  # type: ignore[return-value]
    if not is_address(contract):
        return _res(source, "MALFORMED", detail="contract is not an address")  # type: ignore[return-value]
    nid = _parse_id(id)
    if nid is None:
        return _res(source, "MALFORMED", detail="id must be a uint256 decimal string or int")  # type: ignore[return-value]
    subject, kind = get(opts, "subject"), get(opts, "kind")
    if subject is not UNSET and not is_address(subject):
        return _res(source, "MALFORMED", detail="subject is not an address")  # type: ignore[return-value]
    if kind is not UNSET and not _member(kind, CREDENTIAL_KINDS):
        return _res(source, "MALFORMED", detail="unknown kind")  # type: ignore[return-value]
    trusted = get(opts, "trustedIssuers")
    if not isinstance(trusted, (list, tuple)) or len(trusted) == 0:
        return _res(source, "NO_TRUSTED_ISSUER", detail="trustedIssuers is required")  # type: ignore[return-value]
    if any(not is_address(t) for t in trusted):
        return _res(source, "MALFORMED", detail="trustedIssuers must be addresses")  # type: ignore[return-value]
    if (provider is UNSET) == (snapshot is UNSET):
        return _res(source, "MALFORMED", detail="pass exactly one of provider or snapshot")  # type: ignore[return-value]

    if provider is not UNSET:
        # Not in the reference: a given block number must be a whole non-negative number, or the
        # read would go out with a tag no node can answer for (spec 6.2: one pinned block).
        block = get(opts, "blockNumber")
        if block is UNSET or block is None:
            block = None
        elif safe_int(block) is None or safe_int(block) < 0:  # type: ignore[operator]
            return _res(source, "MALFORMED", detail="blockNumber must be a whole non-negative block number")  # type: ignore[return-value]
        else:
            block = safe_int(block)
        st = _read_live(provider, cid_chain, contract, nid, block)
    else:
        st = _read_snapshot(snapshot, cid_chain, contract, nid)
    if not isinstance(st, _State):
        return st  # type: ignore[return-value]
    record, paused, is_valid, status_read, block_number = st.record, st.paused, st.is_valid, st.status_read, st.block_number

    def out(r: str, **extra: Any) -> CredentialResult:
        return _res(source, r, credential=dict(record), blockNumber=block_number, **extra)  # type: ignore[return-value]

    if status_read != record["status"] or is_valid != _expected_is_valid(paused, record):
        return out("INCONSISTENT_STATE", detail="status/isValid/paused reads disagree")
    if record["status"] == "NONE":
        return _res(source, "NOT_FOUND", blockNumber=block_number)  # type: ignore[return-value]
    # The record must be the one its id names. A conforming contract cannot fail this; a snapshot can.
    if id_for(record["subject"], record["kind"], record["ref"]) != nid:
        return out("INVALID_ID", detail="id is not idFor(subject, kind, ref) of the record")
    # Spec 6.2: a status record is NOT_A_CREDENTIAL before revocation, trust, subject and kind are judged.
    if record["kind"] in STATUS_KINDS:
        return out("NOT_A_CREDENTIAL", detail=f"a {record['kind']} record is a status record, not a credential")
    if record["status"] == "REVOKED":
        return out("REVOKED", revokeReason=record["reason"])
    if record["status"] == "UNLINKED":
        return out("UNLINKED")
    if not any(same_address(t, record["issuer"]) for t in trusted):
        return out("UNTRUSTED_ISSUER")
    if subject is not UNSET and not same_address(subject, record["subject"]):
        return out("SUBJECT_MISMATCH")
    if kind is not UNSET and kind != record["kind"]:
        return out("WRONG_KIND")
    if paused:
        return out("PAUSED")
    if not is_valid:
        return out("INCONSISTENT_STATE", detail="isValid is false for an issued credential")
    return out("VALID")


def verify(o: Mapping[str, Any]) -> VerifyResult:
    """Parts of the CAS-1 verify procedure (spec section 6).

    The credential, then (if given) the mandate's signature, window and scope, then the mandate's
    anchor credential. Every chain read uses one pinned block.

    ``o``: ``chainId``, ``contract``, ``subject`` (the agent wallet; required), ``credentialId``
    (the subject's KYA_REGISTERED credential id), ``trustedIssuers``, exactly one of ``provider`` or
    ``snapshot``, optional ``blockNumber``, ``mandate`` (``{"typedData": ..., "signature": ...}``;
    required when ``action`` is given), ``action``, ``at`` (unix seconds; default now).
    """
    snapshot, provider = get(o, "snapshot"), get(o, "provider")
    source: Source = "snapshot" if snapshot is not UNSET and provider is UNSET else "live"

    def input_error(detail: str) -> VerifyResult:
        return {"valid": False, "reason": "MALFORMED", "step": "input", "detail": detail, "source": source}

    if not is_js_object(o):
        return input_error("options must be an object")
    # The subject is required: without it an issued credential id alone would verify (spec section 6: verify(subject, credentialId, ...)).
    subject = get(o, "subject")
    if not is_address(subject):
        return input_error("subject is not an address")
    mandate, action = get(o, "mandate"), get(o, "action")
    if mandate is not UNSET and not is_js_object(mandate):
        return input_error("mandate must be an object")
    if action is not UNSET and mandate is UNSET:
        return input_error("an action needs a mandate")
    block = get(o, "blockNumber")
    # Spec 6.2: one pinned block for every read. A None block number is read once here too (the
    # reference reads it once only when the key is absent).
    if provider is not UNSET and (block is UNSET or block is None):
        try:
            block = _from_quantity(provider.request({"method": "eth_blockNumber"}))
        except Exception as e:
            r: Dict[str, Any] = {"valid": False, "reason": "PROVIDER_ERROR", "step": "input", "source": source}
            msg = _err_msg(e)
            if msg:
                r["detail"] = msg
            return r  # type: ignore[return-value]
    base: Dict[str, Any] = {"subject": subject}
    for k, v in (("trustedIssuers", get(o, "trustedIssuers")), ("provider", provider), ("snapshot", snapshot), ("blockNumber", block)):
        if v is not UNSET:
            base[k] = v
    chain_id, contract, credential_id = get(o, "chainId"), get(o, "contract"), get(o, "credentialId")

    def result(valid: bool, reason: str, step: str, **extra: Any) -> VerifyResult:
        r: Dict[str, Any] = {"valid": valid, "reason": reason, "step": step}
        for k, v in extra.items():
            if v is not None and v is not UNSET and not (k == "detail" and v == ""):
                r[k] = v
        r["source"] = source
        return r  # type: ignore[return-value]

    c = verify_credential(chain_id, contract, credential_id, {**base, "kind": "KYA_REGISTERED"})
    if not c["valid"]:
        return result(False, c["reason"], "credential", detail=c.get("detail"), revokeReason=c.get("revokeReason"), blockNumber=c.get("blockNumber"))
    if mandate is UNSET:
        return result(True, "VALID", "done", blockNumber=c.get("blockNumber"))

    mopts: Dict[str, Any] = {"chainId": chain_id, "contract": contract, "agent": subject}
    if action is not UNSET:
        mopts["action"] = action
    at = get(o, "at")
    if at is not UNSET:
        mopts["at"] = at
    m = verify_mandate(get(mandate, "typedData"), get(mandate, "signature"), mopts)
    if not m["valid"]:
        return result(False, m["reason"], "mandate", detail=m.get("detail"), blockNumber=c.get("blockNumber"), mandateDigest=m.get("digest"))
    msg_cid = int(mandate["typedData"]["message"]["credentialId"])
    if msg_cid != _parse_id(credential_id):
        return result(False, "CREDENTIAL_MISMATCH", "mandate", blockNumber=c.get("blockNumber"), mandateDigest=m["digest"])

    anchor_id = mandate_anchor_id(subject, m["digest"])
    a = verify_credential(chain_id, contract, anchor_id, {**base, "kind": "TASK_MANDATE"})
    at_anchor = {"blockNumber": a.get("blockNumber"), "mandateDigest": m["digest"], "anchorId": anchor_id}
    if a["reason"] == "NOT_FOUND":
        return result(False, "MANDATE_NOT_ANCHORED", "anchor", **at_anchor)
    if a["reason"] in ("REVOKED", "UNLINKED"):
        return result(False, "MANDATE_REVOKED", "anchor", revokeReason=a.get("revokeReason"), **at_anchor)
    if not a["valid"]:
        return result(False, a["reason"], "anchor", detail=a.get("detail"), **at_anchor)
    if a.get("credential", {}).get("ref", "").lower() != m["digest"].lower():
        return result(False, "INCONSISTENT_STATE", "anchor", detail="anchor ref is not the mandate digest", **at_anchor)
    return result(True, "VALID", "done", **at_anchor)


__all__ = [
    "Provider",
    "KINDS",
    "CREDENTIAL_KINDS",
    "STATUS_KINDS",
    "STATUSES",
    "REVOKE_REASONS",
    "CREDENTIAL_INTERFACE",
    "SELECTORS",
    "CredentialRecord",
    "CredentialReason",
    "CredentialResult",
    "VerifyReason",
    "VerifyResult",
    "id_for",
    "verify_credential",
    "verify",
]
