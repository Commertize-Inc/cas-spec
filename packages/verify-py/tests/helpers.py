# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Commertize, Inc.

"""TEST-ONLY helpers: throwaway secp256k1 keys, an ECDSA signer, an in-memory contract behind a fake provider.

The published verifier never signs; signing lives here so the tests can make real signatures.
Keys come from the OS random source on every run, are never funded and are never stored.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

from commertize_cas_verify import KINDS, MANDATE_DOMAIN_NAME, MANDATE_DOMAIN_VERSION, MANDATE_TYPE, REVOKE_REASONS, SELECTORS, STATUSES
from commertize_cas_verify.credential import id_for
from commertize_cas_verify.eip712 import typed_data_digest
from commertize_cas_verify.hex import big_to_bytes32, bytes_to_big, bytes_to_hex, hex_to_bytes, to_checksum_address
from commertize_cas_verify.secp256k1 import G, HALF_N, N, address_of, mul

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
# CAS_VECTOR_FILE runs the suite against another vector file (read only), for example a newer suite on another branch.
VECTOR_FILE = os.environ.get("CAS_VECTOR_FILE") or os.path.join(ROOT, "conformance", "vectors", "cas-1.0.json")


def load_vectors() -> Dict[str, Any]:
    with open(VECTOR_FILE, encoding="utf-8") as f:
        return json.load(f)


class Key:
    def __init__(self, priv: int) -> None:
        self.priv = priv
        self.address = to_checksum_address(address_of(mul(G, priv)))


def throwaway_key() -> Key:
    while True:
        d = bytes_to_big(os.urandom(32))
        if 0 < d < N:
            return Key(d)


def sign_digest(digest: bytes, key: Key) -> str:
    """ECDSA over a 32-byte digest with a random nonce; low-s; v in {27, 28}."""
    e = bytes_to_big(digest) % N
    while True:
        k = bytes_to_big(os.urandom(32))
        if k <= 0 or k >= N:
            continue
        rp = mul(G, k)
        assert rp is not None
        r = rp[0] % N
        if r == 0:
            continue
        s = (pow(k, N - 2, N) * ((e + r * key.priv) % N)) % N
        if s == 0:
            continue
        v = rp[1] & 1
        if rp[0] >= N:
            continue
        if s > HALF_N:
            s = N - s
            v ^= 1
        return bytes_to_hex(big_to_bytes32(r) + big_to_bytes32(s) + bytes([27 + v]))


def high_s(sig: str) -> str:
    """The high-s twin of a valid signature (same signer, malleable form)."""
    b = bytearray(hex_to_bytes(sig))
    s = bytes_to_big(b[32:64])
    b[32:64] = big_to_bytes32(N - s)
    b[64] = 28 if b[64] == 27 else 27
    return bytes_to_hex(b)


def mandate_typed_data(chain_id: int, contract: str, message: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "Mandate": [dict(f) for f in MANDATE_TYPE],
        },
        "primaryType": "Mandate",
        "domain": {"name": MANDATE_DOMAIN_NAME, "version": MANDATE_DOMAIN_VERSION, "chainId": chain_id, "verifyingContract": contract},
        "message": message,
    }


def sign_typed(td: Dict[str, Any], key: Key) -> str:
    return sign_digest(typed_data_digest(td), key)


def random_hash() -> str:
    return bytes_to_hex(os.urandom(32))


def _word(v: int) -> str:
    return big_to_bytes32(v).hex()


class FakeProvider:
    """A fake EIP-1193 provider over a snapshot, answering eth_call the way a CASCredential contract would.

    isValid = not paused and status == ISSUED and kind is not a status kind (spec 3.3). ``override``
    lets a test return lying or broken responses; a callable override is called and may throw.
    """

    def __init__(self, s: Dict[str, Any], override: Optional[Dict[str, Any]] = None, calls: Optional[List[Any]] = None, failures: Optional[List[str]] = None) -> None:
        self.s = s
        self.override = override or {}
        self.calls: List[Any] = calls if calls is not None else []
        # RPC methods whose request is rejected (the vectors' liveFailures).
        self.failures = set(failures or [])

    def _ov(self, k: str) -> Any:
        v = self.override[k]
        return v() if callable(v) else v

    def request(self, args: Dict[str, Any]) -> Any:
        method = args["method"]
        params = args.get("params")
        self.calls.append((method, params))
        if method in self.failures:
            raise RuntimeError(f"{method} rejected")
        s, has = self.s, (lambda k: k in self.override)
        if method == "eth_chainId":
            return self._ov("chainId") if has("chainId") else hex(s["chainId"])
        if method == "eth_blockNumber":
            return self._ov("block") if has("block") else hex(s["blockNumber"])
        if method == "eth_getCode":
            if has("code"):
                return self._ov("code")
            return "0x6080" if str(params[0]).lower() == s["contract"].lower() else "0x"
        if method != "eth_call":
            raise RuntimeError(f"unexpected method {method}")
        to, data = params[0]["to"], params[0]["data"]
        if to.lower() != s["contract"].lower():
            return "0x"
        sel = data[:10]
        cid = str(int(data[10:], 16)) if len(data) > 10 else ""
        c = s["credentials"].get(cid)
        status = STATUSES.index(c["status"]) if c else 0
        if sel == SELECTORS["paused"]:
            return self._ov("paused") if has("paused") else "0x" + _word(1 if s["paused"] else 0)
        if sel == SELECTORS["status"]:
            return self._ov("status") if has("status") else "0x" + _word(status)
        if sel == SELECTORS["isValid"]:
            if has("isValid"):
                return self._ov("isValid")
            ok = (not s["paused"]) and c is not None and c["status"] == "ISSUED" and c["kind"] not in ("STATUS_REVOKED", "STATUS_REINSTATED")
            return "0x" + _word(1 if ok else 0)
        if sel == SELECTORS["credential"]:
            if has("credential"):
                return self._ov("credential")
            if not c:
                return "0x" + _word(0) * 8
            return "0x" + "".join(
                [
                    _word(int(c["subject"], 16)),
                    _word(KINDS.index(c["kind"])),
                    _word(status),
                    _word(REVOKE_REASONS.index(c["reason"])),
                    _word(c["issuedAt"]),
                    _word(int(c["issuer"], 16)),
                    c["ref"][2:].lower(),
                    c["contentHash"][2:].lower(),
                ]
            )
        raise RuntimeError(f"unknown selector {sel}")


CHAIN_ID = 84532


def world(kind_overrides: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """A fresh world: issuer, principal, agent, a KYA_REGISTERED credential and an anchored mandate."""
    issuer, principal, agent = throwaway_key(), throwaway_key(), throwaway_key()
    contract = to_checksum_address(bytes_to_hex(os.urandom(20)))
    kya_ref = random_hash()
    kya_id = str(id_for(agent.address, "KYA_REGISTERED", kya_ref))
    message = {
        "schema": "cas-1.0",
        "principal": principal.address,
        "agent": agent.address,
        "credentialId": kya_id,
        "taskClasses": ["draft", "review"],
        "assetClasses": ["office"],
        "counterparties": [throwaway_key().address],
        "spendCap": "0",
        "validAfter": 1799990000,
        "validBefore": 1800090000,
        "nonce": random_hash(),
    }
    td = mandate_typed_data(CHAIN_ID, contract, message)
    sig = sign_typed(td, principal)
    digest = bytes_to_hex(typed_data_digest(td))
    anchor_id = str(id_for(agent.address, "TASK_MANDATE", digest))

    def rec(kind: str, ref: str, status: str = "ISSUED", reason: str = "MANDATE_ENDED", subject: Optional[str] = None) -> Dict[str, Any]:
        return {
            "subject": subject or agent.address,
            "kind": kind,
            "status": status,
            "reason": reason,
            "issuedAt": 1799913600,
            "issuer": issuer.address,
            "ref": ref,
            "contentHash": random_hash(),
        }

    snapshot = {
        "spec": "cas-1.0",
        "chainId": CHAIN_ID,
        "contract": contract,
        "blockNumber": 1234,
        "paused": False,
        "credentials": {kya_id: rec("KYA_REGISTERED", kya_ref), anchor_id: rec("TASK_MANDATE", digest)},
    }
    return {
        "issuer": issuer,
        "principal": principal,
        "agent": agent,
        "contract": contract,
        "kya_id": kya_id,
        "kya_ref": kya_ref,
        "anchor_id": anchor_id,
        "digest": digest,
        "td": td,
        "sig": sig,
        "snapshot": snapshot,
        "rec": rec,
        "options": {
            "chainId": CHAIN_ID,
            "contract": contract,
            "trustedIssuers": [issuer.address],
            "subject": agent.address,
            "credentialId": kya_id,
            "snapshot": snapshot,
            "mandate": {"typedData": td, "signature": sig},
            "action": {"taskClass": "draft"},
            "at": 1800000000,
        },
    }
