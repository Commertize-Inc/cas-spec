# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Commertize, Inc.

"""Pins the hand-written primitives to values published elsewhere (the same values the TypeScript tests pin)."""

from __future__ import annotations

import unittest

from commertize_cas_verify import SELECTORS, encode_type, hash_struct, keccak256, recover_address, typed_data_digest
from commertize_cas_verify.eip712 import domain_separator
from commertize_cas_verify.hex import bytes_to_hex, hex_to_bytes, is_address, to_checksum_address, utf8
from commertize_cas_verify.secp256k1 import G, address_of, mul

from .helpers import high_s, sign_digest, throwaway_key


def k(s: str) -> str:
    return bytes_to_hex(keccak256(utf8(s)))


class Keccak(unittest.TestCase):
    def test_published_values(self) -> None:
        self.assertEqual(k(""), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(k("abc"), "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
        self.assertEqual(k("transfer(address,uint256)")[:10], "0xa9059cbb")
        self.assertEqual(SELECTORS["paused"], "0x5c975abb")
        d = [k("a" * n) for n in (135, 136, 137, 272)]
        self.assertEqual(len(set(d)), 4)

    def test_rate_boundary_kat(self) -> None:
        # The Keccak team's ShortMsgKAT_256 (original padding, as Ethereum uses), Len 1080, 1088, 1096 bits.
        kat = [
            (
                1080,
                "B771D5CEF5D1A41A93D15643D7181D2A2EF0A8E84D91812F20ED21F147BEF732BF3A60EF4067C3734B85BC8CD471780F10DC9E8291B58339A677B960218F71E793F2797AEA349406512829065D37BB55EA796FA4F56FD8896B49B2CD19B43215AD967C712B24E5032D065232E02C127409D2ED4146B9D75D763D52DB98D949D3B0FED6A8052FBB",
                "BD6F5492582A7C1B116304DE28314DF9" "FFFE95B0DA11AF52FE9440A717A34859",
            ),
            (
                1088,
                "B32D95B0B9AAD2A8816DE6D06D1F86008505BD8C14124F6E9A163B5A2ADE55F835D0EC3880EF50700D3B25E42CC0AF050CCD1BE5E555B23087E04D7BF9813622780C7313A1954F8740B6EE2D3F71F768DD417F520482BD3A08D4F222B4EE9DBD015447B33507DD50F3AB4247C5DE9A8ABD62A8DECEA01E3B87C8B927F5B08BEB37674C6F8E380C04",
                "E717A7769448ABBE5FEF8187954A88AC" "56DED1D22E63940AB80D029585A21921",
            ),
            (
                1096,
                "04410E31082A47584B406F051398A6ABE74E4DA59BB6F85E6B49E8A1F7F2CA00DFBA5462C2CD2BFDE8B64FB21D70C083F11318B56A52D03B81CAC5EEC29EB31BD0078B6156786DA3D6D8C33098C5C47BB67AC64DB14165AF65B44544D806DDE5F487D5373C7F9792C299E9686B7E5821E7C8E2458315B996B5677D926DAC57B3F22DA873C601016A0D",
                "A95D50B50B4545F0947441DF74A1E9D7" "4622EB3BAA49C1BBFC3A0CCE6619C1AA",
            ),
        ]
        for bits, msg, md in kat:
            b = bytes.fromhex(msg)
            self.assertEqual(len(b) * 8, bits)
            self.assertEqual(bytes_to_hex(keccak256(b)), "0x" + md.lower(), f"Len {bits}")


MAIL = {
    "types": {
        "EIP712Domain": [
            {"name": "name", "type": "string"},
            {"name": "version", "type": "string"},
            {"name": "chainId", "type": "uint256"},
            {"name": "verifyingContract", "type": "address"},
        ],
        "Person": [{"name": "name", "type": "string"}, {"name": "wallet", "type": "address"}],
        "Mail": [{"name": "from", "type": "Person"}, {"name": "to", "type": "Person"}, {"name": "contents", "type": "string"}],
    },
    "primaryType": "Mail",
    "domain": {"name": "Ether Mail", "version": "1", "chainId": 1, "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"},
    "message": {
        "from": {"name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
        "to": {"name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
        "contents": "Hello, Bob!",
    },
}


class Eip712(unittest.TestCase):
    def test_mail_example_from_the_eip(self) -> None:
        self.assertEqual(encode_type(MAIL["types"], "Mail"), "Mail(Person from,Person to,string contents)Person(string name,address wallet)")
        self.assertEqual(bytes_to_hex(domain_separator(MAIL["domain"])), "0xf2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f")
        self.assertEqual(bytes_to_hex(hash_struct(MAIL["types"], "Mail", MAIL["message"])), "0xc52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e")
        digest = typed_data_digest(MAIL)
        self.assertEqual(bytes_to_hex(digest), "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2")
        sig = hex_to_bytes(
            "0x4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b915621c"
        )
        self.assertEqual(recover_address(digest, sig), "0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826")
        # The EIP's private key is keccak256("cow").
        cow = int.from_bytes(keccak256(utf8("cow")), "big")
        self.assertEqual(to_checksum_address(address_of(mul(G, cow))), "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826")

    def test_encode_type_sorts_dependencies_and_hash_struct_refuses_unknown_and_missing(self) -> None:
        types = {"Top": [{"name": "z", "type": "Zed"}, {"name": "a", "type": "Alpha[]"}], "Zed": [{"name": "v", "type": "uint8"}], "Alpha": [{"name": "w", "type": "bool"}]}
        self.assertEqual(encode_type(types, "Top"), "Top(Zed z,Alpha[] a)Alpha(bool w)Zed(uint8 v)")
        msg = {"z": {"v": 1}, "a": [{"w": True}]}
        hash_struct(types, "Top", msg)
        with self.assertRaisesRegex(ValueError, "unknown field extra"):
            hash_struct(types, "Top", {**msg, "extra": 1})
        with self.assertRaisesRegex(ValueError, "missing field a"):
            hash_struct(types, "Top", {"z": {"v": 1}})

    def test_multi_dimensional_struct_arrays(self) -> None:
        b = [{"name": "y", "type": "uint256"}]
        self.assertEqual(encode_type({"A": [{"name": "x", "type": "B[][]"}], "B": b}, "A"), "A(B[][] x)B(uint256 y)")
        self.assertEqual(encode_type({"A": [{"name": "x", "type": "B[2][]"}], "B": b}, "A"), "A(B[2][] x)B(uint256 y)")

        def h(x: bytes) -> bytes:
            return keccak256(x)

        def hb(y: int) -> bytes:
            return h(h(utf8("B(uint256 y)")) + y.to_bytes(32, "big"))

        want = h(h(utf8("A(B[][] x)B(uint256 y)")) + h(h(hb(1)) + h(hb(2) + hb(3))))
        got = hash_struct({"A": [{"name": "x", "type": "B[][]"}], "B": b}, "A", {"x": [[{"y": 1}], [{"y": 2}, {"y": 3}]]})
        self.assertEqual(got, want)

    def test_bool_is_not_an_integer_and_an_integer_is_not_a_bool(self) -> None:
        # Python's True == 1: the encoder must still refuse a bool for a uint and an int for a bool, as JavaScript does.
        with self.assertRaisesRegex(ValueError, "not an integer"):
            hash_struct({"A": [{"name": "x", "type": "uint8"}]}, "A", {"x": True})
        with self.assertRaisesRegex(ValueError, "bool: not a boolean"):
            hash_struct({"A": [{"name": "x", "type": "bool"}]}, "A", {"x": 1})
        # Python's \d accepts non-ASCII digits; an array length in Arabic-Indic digits is not an array type.
        with self.assertRaisesRegex(ValueError, "unsupported type"):
            hash_struct({"A": [{"name": "x", "type": "uint8[٢]"}]}, "A", {"x": [1, 2]})


class Secp256k1(unittest.TestCase):
    def test_known_addresses(self) -> None:
        self.assertEqual(to_checksum_address(address_of(mul(G, 1))), "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf")

    def test_recovery_refuses_malformed_and_malleable_signatures(self) -> None:
        key = throwaway_key()
        digest = keccak256(utf8("x"))
        good = sign_digest(digest, key)
        self.assertEqual(recover_address(digest, hex_to_bytes(good)), key.address.lower())
        with self.assertRaisesRegex(ValueError, "high s"):
            recover_address(digest, hex_to_bytes(high_s(good)))
        b = hex_to_bytes(good)
        with self.assertRaisesRegex(ValueError, "65 bytes"):
            recover_address(digest, b[:64])
        with self.assertRaisesRegex(ValueError, "32 bytes"):
            recover_address(digest[1:], b)
        for v in (2, 3, 26, 29):
            with self.assertRaisesRegex(ValueError, "recovery id"):
                recover_address(digest, b[:64] + bytes([v]))
        with self.assertRaisesRegex(ValueError, "r out of range"):
            recover_address(digest, bytes(32) + b[32:])
        with self.assertRaisesRegex(ValueError, "s out of range"):
            recover_address(digest, b[:32] + bytes(32) + b[64:])
        # v 0/1 is accepted as well as 27/28, and flipping v changes the signer.
        self.assertEqual(recover_address(digest, b[:64] + bytes([b[64] - 27])), key.address.lower())
        self.assertNotEqual(recover_address(digest, b[:64] + bytes([55 - b[64]])), key.address.lower())


class HexAndAddresses(unittest.TestCase):
    def test_utf8_matches_javascript_text_encoder(self) -> None:
        self.assertEqual(utf8("abc"), b"abc")
        self.assertEqual(utf8("€"), "€".encode("utf-8"))
        self.assertEqual(utf8("\U0001F600"), b"\xf0\x9f\x98\x80")
        # A surrogate pair held as two code points is one astral character, as a JavaScript string would be.
        self.assertEqual(utf8("😀"), b"\xf0\x9f\x98\x80")
        # Lone surrogates become U+FFFD.
        self.assertEqual(utf8("a\ud800b"), b"a\xef\xbf\xbdb")
        self.assertEqual(utf8("\udc00"), b"\xef\xbf\xbd")
        self.assertEqual(utf8("x\ud83d"), b"x\xef\xbf\xbd")

    def test_eip55_checksum_enforced_for_mixed_case(self) -> None:
        self.assertTrue(is_address("0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826"))
        self.assertTrue(is_address("0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"))
        self.assertFalse(is_address("0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD827"))
        self.assertFalse(is_address("0xCd2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"))
        self.assertFalse(is_address("0xcd2a3d9f938e13cd947ec05abc7fe734df8dd8"))
        # A trailing newline is not part of an address (Python's "$" would accept it).
        self.assertFalse(is_address("0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826\n"))
        self.assertFalse(is_address(None))


if __name__ == "__main__":
    unittest.main()
