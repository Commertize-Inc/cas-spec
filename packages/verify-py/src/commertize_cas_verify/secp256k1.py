# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Commertize, Inc.

"""Public-key recovery on secp256k1 (verification only: this module never signs and holds no key)."""

from __future__ import annotations

from typing import Optional, Tuple

from .hex import bytes_to_big, bytes_to_hex
from .keccak import keccak256

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HALF_N = N >> 1
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

Point = Optional[Tuple[int, int]]  # None = point at infinity

G: Point = (_GX, _GY)


def _inv(a: int, m: int) -> int:
    # m is prime. Fermat, as the TypeScript reference does (0 maps to 0 rather than failing).
    return pow(a % m, m - 2, m)


def add(a: Point, b: Point) -> Point:
    if a is None:
        return b
    if b is None:
        return a
    ax, ay = a
    bx, by = b
    if ax == bx:
        if (ay + by) % P == 0:
            return None
        lam = (3 * ax * ax * _inv(2 * ay, P)) % P
    else:
        lam = ((by - ay) * _inv(bx - ax, P)) % P
    x = (lam * lam - ax - bx) % P
    return (x, (lam * (ax - x) - ay) % P)


def mul(p: Point, k: int) -> Point:
    r: Point = None
    q = p
    k %= N
    while k > 0:
        if k & 1:
            r = add(r, q)
        q = add(q, q)
        k >>= 1
    return r


def address_of(pub: Point) -> str:
    """Lower-case address of a public key point."""
    if pub is None:
        raise ValueError("point at infinity")
    raw = pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big")
    return bytes_to_hex(keccak256(raw)[12:])


def recover_address(digest: bytes, sig: bytes) -> str:
    """Recovers the lower-case signer address of a 65-byte r||s||v signature over a 32-byte digest.

    Refuses (ValueError) on: wrong lengths, r or s outside [1, n-1], high s (EIP-2), v not in
    {0, 1, 27, 28}, and an r that is not the x of a curve point. Only r < n is accepted as x.
    """
    digest = bytes(digest)
    sig = bytes(sig)
    if len(digest) != 32:
        raise ValueError("digest must be 32 bytes")
    if len(sig) != 65:
        raise ValueError("signature must be 65 bytes")
    r = bytes_to_big(sig[0:32])
    s = bytes_to_big(sig[32:64])
    v = sig[64]
    if v in (27, 28):
        v -= 27
    if v not in (0, 1):
        raise ValueError("bad recovery id")
    if r <= 0 or r >= N:
        raise ValueError("r out of range")
    if s <= 0 or s >= N:
        raise ValueError("s out of range")
    if s > HALF_N:
        raise ValueError("high s (malleable signature)")
    y_sq = (r * r * r + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise ValueError("r is not on the curve")
    if (y & 1) != v:
        y = P - y
    big_r: Point = (r, y)
    e = bytes_to_big(digest) % N
    r_inv = _inv(r, N)
    # Q = r^-1 (sR - eG)
    q = add(mul(big_r, (s * r_inv) % N), mul(G, (-e * r_inv) % N))
    return address_of(q)
