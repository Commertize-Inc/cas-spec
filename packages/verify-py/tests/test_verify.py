# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Commertize, Inc.

"""Unit tests for verify, verify_credential, verify_mandate and allows, on fresh throwaway keys each run.

Each guard is exercised through the public entry point with a bad input and a passing control.
"""

from __future__ import annotations

import copy
import unittest
from typing import Any, Dict

from commertize_cas_verify import SELECTORS, allows, id_for, mandate_anchor_id, verify, verify_credential, verify_mandate

from .helpers import CHAIN_ID, FakeProvider, high_s, random_hash, sign_typed, throwaway_key, world


def live(opts: Dict[str, Any], **override: Any) -> Dict[str, Any]:
    o = dict(opts)
    o["provider"] = FakeProvider(o.pop("snapshot"), override)
    return o


class Credential(unittest.TestCase):
    def setUp(self) -> None:
        self.w = world()
        self.o = self.w["options"]

    def cred(self, **extra: Any) -> Dict[str, Any]:
        opts = {"trustedIssuers": [self.w["issuer"].address], "snapshot": self.w["snapshot"], **extra}
        return verify_credential(CHAIN_ID, self.w["contract"], self.w["kya_id"], opts)

    def test_baseline_live_and_snapshot_valid_with_block_number(self) -> None:
        for mode in ("snapshot", "live"):
            o = self.o if mode == "snapshot" else live(self.o)
            r = verify(o)
            self.assertEqual((r["valid"], r["reason"], r["step"], r["source"], r["blockNumber"]), (True, "VALID", "done", mode, 1234), mode)
            self.assertEqual(r["anchorId"], self.w["anchor_id"])

    def test_every_live_read_is_pinned_to_one_block(self) -> None:
        o = live(self.o)
        calls = o["provider"].calls
        r = verify(o)
        self.assertTrue(r["valid"])
        self.assertEqual([c[0] for c in calls].count("eth_blockNumber"), 1)
        tags = {c[1][-1] for c in calls if c[0] in ("eth_call", "eth_getCode")}
        self.assertEqual(tags, {hex(1234)})

    def test_a_none_block_number_is_still_read_once_and_pinned(self) -> None:
        # Spec 6.2 (one pinned block). The reference re-reads the latest block per credential when blockNumber is null.
        o = live(self.o)
        o["blockNumber"] = None
        calls = o["provider"].calls
        self.assertTrue(verify(o)["valid"])
        self.assertEqual([c[0] for c in calls].count("eth_blockNumber"), 1)

    def test_a_bad_block_number_is_malformed_before_any_read(self) -> None:
        for bad in (-1, 1.5, "0x10", True, float("nan")):
            o = live(self.o)
            o["blockNumber"] = bad
            r = verify(o)
            self.assertEqual((r["reason"], r["step"]), ("MALFORMED", "credential"), repr(bad))
            self.assertEqual(o["provider"].calls, [], repr(bad))
        o = live(self.o)
        o["blockNumber"] = 1234
        self.assertTrue(verify(o)["valid"])

    def test_wrong_chain_missing_contract_provider_errors(self) -> None:
        self.assertEqual(verify(live(self.o, chainId="0x1"))["reason"], "WRONG_CHAIN")
        self.assertEqual(verify(live(self.o, code="0x"))["reason"], "NO_CONTRACT")

        def boom() -> Any:
            raise RuntimeError("node down")

        for key in ("chainId", "block", "code", "credential", "paused", "isValid", "status"):
            r = verify(live(self.o, **{key: boom}))
            self.assertEqual(r["reason"], "PROVIDER_ERROR", key)
            self.assertFalse(r["valid"], key)

        class Unprintable(Exception):
            def __str__(self) -> str:
                raise RuntimeError("no")

        def boom2() -> Any:
            raise Unprintable()

        r = verify(live(self.o, chainId=boom2))
        self.assertEqual((r["reason"], r["detail"]), ("PROVIDER_ERROR", "provider error"))
        # A provider of None is a provider error, never a crash.
        o = dict(self.o)
        o.pop("snapshot")
        o["provider"] = None
        self.assertEqual(verify(o)["reason"], "PROVIDER_ERROR")

    def test_reads_that_disagree_or_are_malformed_are_inconsistent_state(self) -> None:
        w = lambda n: "0x" + n.to_bytes(32, "big").hex()  # noqa: E731
        for ov in ({"isValid": w(0)}, {"status": w(2)}, {"paused": w(1)}, {"paused": w(2)}, {"isValid": "0x01"}, {"status": w(9)}, {"credential": "0x1234"}, {"credential": 5}):
            r = verify(live(self.o, **ov))
            self.assertEqual(r["reason"], "INCONSISTENT_STATE", ov)

    def test_dirty_words_in_the_credential_tuple_are_refused(self) -> None:
        sel = SELECTORS["credential"][2:]
        good = FakeProvider(self.w["snapshot"]).request(
            {"method": "eth_call", "params": [{"to": self.w["contract"], "data": "0x" + sel + int(self.w["kya_id"]).to_bytes(32, "big").hex()}, "0x4d2"]}
        )
        words = [good[2 + 64 * i : 2 + 64 * (i + 1)] for i in range(8)]
        for i, bad in ((0, "f" * 64), (1, "0" * 63 + "9"), (2, "0" * 63 + "7"), (3, "0" * 63 + "9"), (4, "f" * 64), (5, "1" + "0" * 63)):
            ws = list(words)
            ws[i] = bad
            r = verify(live(self.o, credential="0x" + "".join(ws)))
            self.assertEqual(r["reason"], "INCONSISTENT_STATE", i)

    def test_input_validation_fails_closed(self) -> None:
        cases = [
            ({"chainId": 0}, "MALFORMED"),
            ({"chainId": True}, "MALFORMED"),
            ({"chainId": "84532"}, "MALFORMED"),
            ({"contract": "0x123"}, "MALFORMED"),
            ({"credentialId": "01"}, "MALFORMED"),
            ({"credentialId": 1.0}, "MALFORMED"),
            ({"credentialId": str(1 << 256)}, "MALFORMED"),
            ({"trustedIssuers": []}, "NO_TRUSTED_ISSUER"),
            ({"trustedIssuers": "0x" + "1" * 40}, "NO_TRUSTED_ISSUER"),
            ({"trustedIssuers": None}, "NO_TRUSTED_ISSUER"),
            ({"trustedIssuers": ["nope"]}, "MALFORMED"),
        ]
        for patch, reason in cases:
            o = {**self.o, **patch}
            self.assertEqual(verify(o)["reason"], reason, patch)
        o = dict(self.o)
        o.pop("trustedIssuers")
        self.assertEqual(verify(o)["reason"], "NO_TRUSTED_ISSUER")
        o = dict(self.o)
        o["provider"] = FakeProvider(self.w["snapshot"])
        self.assertEqual(verify(o)["detail"], "pass exactly one of provider or snapshot")
        o = dict(self.o)
        o.pop("snapshot")
        self.assertEqual(verify(o)["reason"], "MALFORMED")
        self.assertEqual(self.cred(subject="nope")["reason"], "MALFORMED")
        self.assertEqual(self.cred(kind="STATUS_REVOKED")["reason"], "MALFORMED")
        self.assertEqual(self.cred(kind=None)["reason"], "MALFORMED")
        self.assertTrue(self.cred()["valid"])

    def test_snapshot_validation(self) -> None:
        def with_snap(f: Any) -> Dict[str, Any]:
            s = copy.deepcopy(self.w["snapshot"])
            f(s)
            return verify({**self.o, "snapshot": s})

        self.assertEqual(with_snap(lambda s: s.update(spec="cas-2.0"))["reason"], "MALFORMED")
        self.assertEqual(with_snap(lambda s: s.update(chainId="84532"))["reason"], "WRONG_CHAIN")
        self.assertEqual(with_snap(lambda s: s.update(chainId=True))["reason"], "WRONG_CHAIN")
        self.assertEqual(with_snap(lambda s: s.update(contract="0x" + "1" * 40))["reason"], "MALFORMED")
        self.assertEqual(with_snap(lambda s: s.update(paused=0))["reason"], "MALFORMED")
        self.assertEqual(with_snap(lambda s: s.update(blockNumber=-1))["reason"], "MALFORMED")
        self.assertEqual(with_snap(lambda s: s.update(credentials=None))["reason"], "MALFORMED")
        self.assertEqual(with_snap(lambda s: s["credentials"].clear())["reason"], "NOT_FOUND")
        self.assertEqual(with_snap(lambda s: s["credentials"].update({self.w["kya_id"]: None}))["reason"], "MALFORMED")
        for field, bad in (("kind", "KYC"), ("status", "issued"), ("reason", 0), ("issuedAt", 1.5), ("issuedAt", True), ("ref", "0x12"), ("subject", "x"), ("issuer", None)):
            r = with_snap(lambda s, f=field, b=bad: s["credentials"][self.w["kya_id"]].update({f: b}))
            self.assertEqual(r["reason"], "MALFORMED", field)

    def test_snapshot_issued_at_must_be_a_uint64(self) -> None:
        # The same bound the live decoder applies.
        for bad in (-1, -(2**53 - 1)):
            s = copy.deepcopy(self.w["snapshot"])
            s["credentials"][self.w["kya_id"]]["issuedAt"] = bad
            r = verify({**self.o, "snapshot": s})
            self.assertEqual((r["reason"], r.get("detail")), ("MALFORMED", "snapshot credential record"), bad)
        s = copy.deepcopy(self.w["snapshot"])
        s["credentials"][self.w["kya_id"]]["issuedAt"] = 0
        self.assertTrue(verify({**self.o, "snapshot": s})["valid"])

    def test_checksum_insensitive_match_wrong_subject_and_kind_refused(self) -> None:
        self.assertTrue(verify({**self.o, "subject": self.w["agent"].address.lower(), "trustedIssuers": [self.w["issuer"].address.lower()]})["valid"])
        self.assertEqual(self.cred(subject=throwaway_key().address)["reason"], "SUBJECT_MISMATCH")
        self.assertEqual(self.cred(kind="TASK_MANDATE")["reason"], "WRONG_KIND")
        self.assertEqual(self.cred(kind="KYA_REGISTERED")["reason"], "VALID")

    def test_paused_is_paused_never_revoked(self) -> None:
        s = copy.deepcopy(self.w["snapshot"])
        s["paused"] = True
        for mode in ("snapshot", "live"):
            o = {**self.o, "snapshot": s}
            r = verify(o if mode == "snapshot" else live(o))
            self.assertEqual(r["reason"], "PAUSED", mode)
            self.assertNotIn("revokeReason", r)
        s["credentials"][self.w["kya_id"]].update(status="REVOKED", reason="MISUSE")
        r = verify({**self.o, "snapshot": s})
        self.assertEqual((r["reason"], r["revokeReason"]), ("REVOKED", "MISUSE"))

    def test_a_record_that_does_not_derive_to_its_id_is_invalid_id(self) -> None:
        s = copy.deepcopy(self.w["snapshot"])
        s["credentials"][self.w["kya_id"]]["ref"] = random_hash()
        for mode in ("snapshot", "live"):
            o = {**self.o, "snapshot": s}
            self.assertEqual(verify(o if mode == "snapshot" else live(o))["reason"], "INVALID_ID", mode)

    def test_id_for(self) -> None:
        a = self.w["agent"].address
        self.assertEqual(str(id_for(a, "TASK_MANDATE", self.w["digest"])), mandate_anchor_id(a, self.w["digest"]))
        self.assertEqual(id_for(a.lower(), 1, self.w["digest"]), id_for(a, "TASK_MANDATE", self.w["digest"]))
        for bad in ((a, 6, self.w["digest"]), (a, True, self.w["digest"]), (a, "NOPE", self.w["digest"]), ("x", 0, self.w["digest"]), (a, 0, "0x12")):
            with self.assertRaises(ValueError):
                id_for(*bad)


class StatusRecords(unittest.TestCase):
    """Spec 3.2 and 6.2: a status record (kind 4 or 5) read as a credential is NOT_A_CREDENTIAL, before revocation,
    trust, subject and kind are judged. The TypeScript reference does not implement this yet (spec section 10)."""

    def setUp(self) -> None:
        self.w = world()

    def status_world(self, kind: str, status: str = "ISSUED", issuer: Any = None, subject: Any = None) -> Dict[str, Any]:
        ref = random_hash()
        rec = self.w["rec"](kind, ref, status=status, subject=subject)
        if issuer:
            rec["issuer"] = issuer
        sid = str(id_for(rec["subject"], kind, ref))
        s = copy.deepcopy(self.w["snapshot"])
        s["credentials"][sid] = rec
        o = {**self.w["options"], "snapshot": s, "credentialId": sid}
        o.pop("mandate")
        o.pop("action")
        return o

    def test_status_kinds_are_not_a_credential_in_both_modes(self) -> None:
        for kind in ("STATUS_REVOKED", "STATUS_REINSTATED"):
            for status, issuer, subject in (("ISSUED", None, None), ("REVOKED", None, None), ("UNLINKED", None, None), ("ISSUED", throwaway_key().address, None), ("ISSUED", None, throwaway_key().address)):
                o = self.status_world(kind, status, issuer, subject)
                for mode in ("snapshot", "live"):
                    r = verify(o if mode == "snapshot" else live(o))
                    self.assertEqual((r["valid"], r["reason"], r["step"]), (False, "NOT_A_CREDENTIAL", "credential"), (kind, status, mode))
                    self.assertNotIn("revokeReason", r)

    def test_an_isvalid_true_for_a_status_record_is_inconsistent(self) -> None:
        o = self.status_world("STATUS_REVOKED")
        r = verify(live(o, isValid="0x" + (1).to_bytes(32, "big").hex()))
        self.assertEqual(r["reason"], "INCONSISTENT_STATE")

    def test_control_the_same_record_as_kind_0_is_valid(self) -> None:
        self.assertTrue(verify(self.w["options"])["valid"])


class Mandate(unittest.TestCase):
    def setUp(self) -> None:
        self.w = world()
        self.o = self.w["options"]

    def vm(self, td: Any = None, sig: Any = None, **opts: Any) -> Dict[str, Any]:
        base = {"chainId": CHAIN_ID, "contract": self.w["contract"], "at": 1800000000, **opts}
        return verify_mandate(self.w["td"] if td is None else td, self.w["sig"] if sig is None else sig, base)

    def resign(self, mutate: Any) -> Dict[str, Any]:
        td = copy.deepcopy(self.w["td"])
        mutate(td)
        try:
            sig = sign_typed(td, self.w["principal"])
        except ValueError:
            sig = self.w["sig"]  # not hashable at all: the shape check refuses it before any signature work
        return {"td": td, "sig": sig}

    def test_valid_mandate_signer_digest_anchor(self) -> None:
        r = self.vm(agent=self.w["agent"].address, action={"taskClass": "draft"})
        self.assertEqual((r["valid"], r["digest"], r["signer"]), (True, self.w["digest"], self.w["principal"].address.lower()))

    def test_malformed_shapes_refused(self) -> None:
        cases = [
            lambda m: m.update(principal="0x" + "0" * 40),
            lambda m: m.update(credentialId=5),
            lambda m: m.update(taskClasses=[]),
            lambda m: m.update(taskClasses=["Draft"]),
            lambda m: m.update(taskClasses=["a", "a"]),
            lambda m: m.update(taskClasses=["x"] * 65),
            lambda m: m.update(counterparties=[self.w["agent"].address, self.w["agent"].address.lower()]),
            lambda m: m.update(spendCap=0),
            lambda m: m.update(validBefore=m["validAfter"]),
            lambda m: m.update(validBefore=1 << 64),
            lambda m: m.update(validAfter=True),
            lambda m: m.update(validAfter=-1),
            lambda m: m.update(nonce="0x12"),
        ]
        for i, f in enumerate(cases):
            x = self.resign(lambda td, f=f: f(td["message"]))
            self.assertEqual(self.vm(x["td"], x["sig"])["reason"], "MALFORMED", i)
        x = self.resign(lambda td: td["message"].update(extra="1"))
        self.assertEqual(self.vm(x["td"], x["sig"])["reason"], "MALFORMED")
        # An integral float for a uint64 counts as the JavaScript number it is.
        x = self.resign(lambda td: td["message"].update(validAfter=1799990000.0))
        self.assertTrue(self.vm(x["td"], x["sig"])["valid"])

    def test_types_and_schema(self) -> None:
        x = self.resign(lambda td: td["types"].update(Extra=[{"name": "a", "type": "string"}]))
        self.assertEqual(self.vm(x["td"], x["sig"])["reason"], "UNSUPPORTED_VERSION")
        x = self.resign(lambda td: td["types"]["Mandate"].reverse())
        self.assertEqual(self.vm(x["td"], x["sig"])["reason"], "UNSUPPORTED_VERSION")
        for schema in ("cas-1.1", "cas-1.0 ", "cas-1.0\n", "x" * 1_000_000, None):
            td = copy.deepcopy(self.w["td"])
            td["message"]["schema"] = schema
            self.assertEqual(self.vm(td, self.w["sig"])["reason"], "UNSUPPORTED_VERSION", repr(schema)[:20])
        td = copy.deepcopy(self.w["td"])
        td["types"] = []
        self.assertEqual(self.vm(td)["reason"], "UNSUPPORTED_VERSION")
        td["primaryType"] = "Mail"
        self.assertEqual(self.vm(td)["reason"], "MALFORMED")

    def test_domain(self) -> None:
        for patch in ({"salt": random_hash()}, {"name": "CAS"}, {"version": "2"}, {"chainId": 1}, {"verifyingContract": throwaway_key().address}):
            x = self.resign(lambda td, p=patch: td["domain"].update(p))
            self.assertEqual(self.vm(x["td"], x["sig"])["reason"], "WRONG_DOMAIN", patch)
        td = copy.deepcopy(self.w["td"])
        td["domain"] = None
        self.assertEqual(self.vm(td)["reason"], "WRONG_DOMAIN")
        # A decimal chain id string over 78 digits is refused before any conversion (no unbounded int()).
        from commertize_cas_verify.mandate import _js_bigint

        with self.assertRaisesRegex(ValueError, "not an integer"):
            _js_bigint("1" * 79)
        with self.assertRaisesRegex(ValueError, "not an integer"):
            _js_bigint("-" + "1" * 79)
        self.assertEqual(_js_bigint("9" * 78), int("9" * 78))
        td = copy.deepcopy(self.w["td"])
        td["domain"]["chainId"] = "1" * 1_000_000
        self.assertEqual((self.vm(td)["reason"], self.vm(td)["detail"]), ("WRONG_DOMAIN", "chainId"))
        # A hex chain id is the same number (BigInt semantics) and the digest is unchanged.
        x = self.resign(lambda td: td["domain"].update(chainId=hex(CHAIN_ID)))
        self.assertTrue(self.vm(x["td"], x["sig"])["valid"])

    def test_signature_failures(self) -> None:
        self.assertEqual(self.vm(sig=high_s(self.w["sig"]))["reason"], "BAD_SIGNATURE")
        self.assertEqual(self.vm(sig="0x1234")["reason"], "BAD_SIGNATURE")
        self.assertEqual(self.vm(sig=5)["reason"], "BAD_SIGNATURE")
        self.assertEqual(self.vm(sig=sign_typed(self.w["td"], throwaway_key()))["reason"], "PRINCIPAL_MISMATCH")
        self.assertEqual(self.vm(agent=throwaway_key().address)["reason"], "SUBJECT_MISMATCH")

    def test_window_bounds(self) -> None:
        self.assertEqual(self.vm(at=1799990000 - 1)["reason"], "NOT_YET_VALID")
        self.assertTrue(self.vm(at=1799990000)["valid"])
        self.assertTrue(self.vm(at=1800090000 - 1)["valid"])
        self.assertEqual(self.vm(at=1800090000)["reason"], "EXPIRED")
        for bad in (1.5, None, "1800000000", -1, True, float("inf")):
            self.assertEqual(self.vm(at=bad)["reason"], "MALFORMED", repr(bad))

    def test_spend_cap(self) -> None:
        x = self.resign(lambda td: td["message"].update(spendCap="1"))
        self.assertEqual(self.vm(x["td"], x["sig"])["reason"], "UNSUPPORTED_SPEND_CAP")

    def test_allows(self) -> None:
        m = {"taskClasses": ["draft"], "assetClasses": [], "counterparties": [], "spendCap": "0"}
        self.assertEqual(allows(m, {"taskClass": "draft"}), {"ok": True})
        self.assertEqual(allows(m, {"taskClass": "draft", "amount": None}), {"ok": True})
        for action in ({"taskClass": "review"}, {"taskClass": "draft", "assetClass": "office"}, {"taskClass": "draft", "counterparty": throwaway_key().address}, {"taskClass": "draft", "amount": "1"}, {"taskClass": "draft", "amount": 0}, {"taskClass": "draft", "assetClass": None}, {"taskClass": "draft", "counterparty": "x"}, None, {}):
            self.assertFalse(allows(m, action)["ok"], action)
        for bad in ({**m, "taskClasses": "draft"}, {**m, "taskClasses": ["draft", 1]}, {**m, "spendCap": 0}, None):
            self.assertEqual(allows(bad, {"taskClass": "draft"}), {"ok": False, "detail": "not a CAS-1 mandate"})
        cp = throwaway_key().address
        self.assertTrue(allows({**m, "counterparties": [cp.lower()]}, {"taskClass": "draft", "counterparty": cp})["ok"])


class VerifyProcedure(unittest.TestCase):
    def setUp(self) -> None:
        self.w = world()
        self.o = self.w["options"]

    def test_input_step(self) -> None:
        for o, detail in (
            ({**self.o, "subject": None}, "subject is not an address"),
            ({**self.o, "mandate": None}, "mandate must be an object"),
            ({**self.o, "mandate": "x"}, "mandate must be an object"),
            ({k: v for k, v in self.o.items() if k != "mandate"}, "an action needs a mandate"),
        ):
            r = verify(o)
            self.assertEqual((r["reason"], r["step"], r["detail"]), ("MALFORMED", "input", detail))
        # Options that are not an object never throw. A list is a JavaScript object with no named keys, so it fails
        # later, at the first required option, exactly as in the reference.
        for bad, cred_reason, mandate_reason in ((None, "MALFORMED", "MALFORMED"), ("x", "MALFORMED", "MALFORMED"), (5, "MALFORMED", "MALFORMED"), ([], "NO_TRUSTED_ISSUER", "WRONG_DOMAIN")):
            self.assertEqual(verify(bad)["reason"], "MALFORMED")  # type: ignore[arg-type]
            self.assertEqual(verify_credential(CHAIN_ID, self.w["contract"], self.w["kya_id"], bad)["reason"], cred_reason)  # type: ignore[arg-type]
            self.assertEqual(verify_mandate(self.w["td"], self.w["sig"], bad)["reason"], mandate_reason)  # type: ignore[arg-type]

    def test_a_null_action_is_a_scope_request_and_is_denied(self) -> None:
        # JSON null is not "no action": the reference runs the scope check on it and denies it.
        r = verify({**self.o, "action": None})
        self.assertEqual((r["reason"], r["step"]), ("SCOPE_DENIED", "mandate"))
        o = {k: v for k, v in self.o.items() if k != "action"}
        self.assertTrue(verify(o)["valid"])

    def test_credential_mismatch_and_anchor_states(self) -> None:
        # A second, valid credential of the same agent: the mandate names the first, so it is CREDENTIAL_MISMATCH.
        ref = random_hash()
        other = str(id_for(self.w["agent"].address, "KYA_REGISTERED", ref))
        s = copy.deepcopy(self.w["snapshot"])
        s["credentials"][other] = self.w["rec"]("KYA_REGISTERED", ref)
        r = verify({**self.o, "snapshot": s, "credentialId": other})
        self.assertEqual((r["reason"], r["step"]), ("CREDENTIAL_MISMATCH", "mandate"))
        self.assertTrue(verify({**self.o, "snapshot": s})["valid"])
        s = copy.deepcopy(self.w["snapshot"])
        s["credentials"].pop(self.w["anchor_id"])
        r = verify({**self.o, "snapshot": s})
        self.assertEqual((r["reason"], r["step"]), ("MANDATE_NOT_ANCHORED", "anchor"))
        for status, reason in (("REVOKED", "MANDATE_REVOKED"), ("UNLINKED", "MANDATE_REVOKED")):
            s = copy.deepcopy(self.w["snapshot"])
            s["credentials"][self.w["anchor_id"]].update(status=status, reason="LEGAL_ORDER")
            r = verify({**self.o, "snapshot": s})
            self.assertEqual((r["reason"], r["step"]), (reason, "anchor"))
            self.assertEqual(r.get("revokeReason"), "LEGAL_ORDER" if status == "REVOKED" else None)

    def test_no_failure_path_is_valid_with_a_lying_provider_for_the_anchor(self) -> None:
        # The anchor read is a second verify_credential at the same block: a provider that fails only there fails the whole.
        o = live(self.o)
        prov = o["provider"]
        orig = prov.request
        anchor_hex = int(self.w["anchor_id"]).to_bytes(32, "big").hex()

        def req(args: Dict[str, Any]) -> Any:
            if args["method"] == "eth_call" and args["params"][0]["data"].endswith(anchor_hex):
                raise RuntimeError("anchor read failed")
            return orig(args)

        prov.request = req  # type: ignore[method-assign]
        r = verify(o)
        self.assertEqual((r["valid"], r["reason"], r["step"]), (False, "PROVIDER_ERROR", "anchor"))


if __name__ == "__main__":
    unittest.main()
