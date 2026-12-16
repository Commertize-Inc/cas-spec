# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Commertize, Inc.

"""Keccak-256 (the original Keccak padding 0x01, as used by Ethereum; not NIST SHA3-256).

Python's hashlib offers only the NIST SHA3 padding, so Keccak-256 is written out here and the
verifier keeps no runtime dependencies. Tests pin it to published values.
"""

from __future__ import annotations

_MASK = (1 << 64) - 1

_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

# Rotation offsets r[x + 5y].
_ROT = (0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14)

_RATE = 136  # bytes, for a 256-bit output


def _rotl(v: int, n: int) -> int:
    return v if n == 0 else ((v << n) | (v >> (64 - n))) & _MASK


def _permute(s: list[int]) -> None:
    c = [0] * 5
    b = [0] * 25
    for rnd in range(24):
        for x in range(5):
            c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]
        for x in range(5):
            d = c[(x + 4) % 5] ^ _rotl(c[(x + 1) % 5], 1)
            for y in range(0, 25, 5):
                s[x + y] ^= d
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(s[x + 5 * y], _ROT[x + 5 * y])
        for x in range(5):
            for y in range(0, 25, 5):
                s[x + y] = b[x + y] ^ ((~b[((x + 1) % 5) + y] & _MASK) & b[((x + 2) % 5) + y])
        s[0] ^= _RC[rnd]


def keccak256(data: bytes | bytearray | memoryview) -> bytes:
    """Keccak-256 of ``data``: 32 bytes."""
    data = bytes(data)
    s = [0] * 25
    padded = bytearray((len(data) // _RATE + 1) * _RATE)
    padded[: len(data)] = data
    padded[len(data)] ^= 0x01
    padded[-1] ^= 0x80
    for off in range(0, len(padded), _RATE):
        for i in range(_RATE // 8):
            s[i] ^= int.from_bytes(padded[off + i * 8 : off + i * 8 + 8], "little")
        _permute(s)
    return b"".join(s[i].to_bytes(8, "little") for i in range(4))
