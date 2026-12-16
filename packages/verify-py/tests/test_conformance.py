# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Commertize, Inc.

"""The shared CAS-1 verifier conformance vectors (conformance/vectors/cas-1.0.json) against the Python verifier.

Every vector runs in each of its modes: offline from its snapshot, and live, with the same state
behind a fake provider that answers the way a credential contract does. One test method per
vector and mode, so the run's count is the vector count.
"""

from __future__ import annotations

import unittest
from typing import Any, Dict

from commertize_cas_verify import id_for, verify
from commertize_cas_verify.eip712 import typed_data_digest
from commertize_cas_verify.hex import bytes_to_hex

from .helpers import FakeProvider, load_vectors

COMMITTED = load_vectors()
VECTORS = COMMITTED["vectors"]


def _word(n: int) -> str:
    return "0x" + n.to_bytes(32, "big").hex()


def run_vector(v: Dict[str, Any], mode: str) -> Dict[str, Any]:
    inp = dict(v["input"])
    snapshot = inp.pop("snapshot")
    live_reads = inp.pop("liveReads", None) or {}
    # liveFailures (live only): RPC methods the provider rejects.
    live_failures = inp.pop("liveFailures", None) or []
    # liveReads values are returned encoded as one uint256 word (bool as 0/1), as the contract would.
    reads = {k: _word(int(x)) for k, x in live_reads.items()}
    if mode == "snapshot":
        inp["snapshot"] = snapshot
    else:
        inp["provider"] = FakeProvider(snapshot, reads, failures=live_failures)
    # A vector may leave `subject` out on purpose (subject-missing): verify must refuse it, so the input is passed as given.
    return verify(inp)


class CommittedFile(unittest.TestCase):
    def test_header_and_coverage(self) -> None:
        self.assertEqual(COMMITTED["suite"], "cas-1.0-verifier")
        self.assertEqual(COMMITTED["spec"], "cas-1.0")
        names = [v["name"] for v in VECTORS]
        self.assertEqual(len(set(names)), len(names), "vector names are unique")
        reasons = {v["expect"]["reason"] for v in VECTORS}
        for r in ["VALID", "NOT_FOUND", "REVOKED", "UNLINKED", "PAUSED", "INVALID_ID", "UNTRUSTED_ISSUER", "NO_TRUSTED_ISSUER", "SUBJECT_MISMATCH", "WRONG_KIND", "WRONG_CHAIN", "PRINCIPAL_MISMATCH", "BAD_SIGNATURE", "WRONG_DOMAIN", "UNSUPPORTED_VERSION", "UNSUPPORTED_SPEND_CAP", "NOT_YET_VALID", "EXPIRED", "SCOPE_DENIED", "CREDENTIAL_MISMATCH", "MANDATE_NOT_ANCHORED", "MANDATE_REVOKED", "MALFORMED", "INCONSISTENT_STATE"]:
            self.assertIn(r, reasons, f"a vector expects {r}")
        for v in VECTORS:
            if "liveReads" in v["input"]:
                self.assertEqual(v.get("modes"), ["live"], v["name"])

    def test_python_digest_and_ids_agree_with_the_generator(self) -> None:
        # Cross-implementation check: every snapshot key the TypeScript generator wrote equals the Python idFor of
        # its record (except where a vector breaks that on purpose), and every anchored mandate's digest, computed
        # here, is the ref the generator anchored.
        checked_ids = checked_digests = 0
        for v in VECTORS:
            creds = v["input"]["snapshot"]["credentials"]
            for key, rec in creds.items():
                if v["expect"]["reason"] == "INVALID_ID":  # those vectors break the derivation on purpose
                    continue
                self.assertEqual(str(id_for(rec["subject"], rec["kind"], rec["ref"])), key, v["name"])
                checked_ids += 1
            m = v["input"].get("mandate")
            if m and v["expect"]["reason"] == "VALID":
                digest = bytes_to_hex(typed_data_digest(m["typedData"]))
                self.assertIn(digest, {r["ref"] for r in creds.values()}, v["name"])
                checked_digests += 1
        self.assertGreater(checked_ids, 50)
        self.assertGreaterEqual(checked_digests, 3)


class Vectors(unittest.TestCase):
    pass


def _make(v: Dict[str, Any], mode: str):  # type: ignore[no-untyped-def]
    def t(self: unittest.TestCase) -> None:
        r = run_vector(v, mode)
        got = {"valid": r["valid"], "reason": r["reason"], "step": r["step"]}
        if r.get("revokeReason"):
            got["revokeReason"] = r["revokeReason"]
        self.assertEqual(got, v["expect"], f"{v['name']} ({mode}): {r.get('detail', '')}")
        self.assertEqual(r["source"], mode)

    return t


for _v in VECTORS:
    for _mode in _v.get("modes") or ["snapshot", "live"]:
        setattr(Vectors, f"test_vector_{_v['name'].replace('-', '_')}_{_mode}", _make(_v, _mode))


if __name__ == "__main__":
    unittest.main()
