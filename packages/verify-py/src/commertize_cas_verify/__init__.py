# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Commertize, Inc.

"""Verifier for CAS-1 (Commertize Agent Standard, draft ``cas-1.0``), in Python.

CAS is a proposed standard; no standards body has adopted it. Follows the TypeScript verifier in
packages/verify-ts, except where the README lists a difference. Read-only: it never signs, holds no key and sends no
transaction.
"""

from .credential import (
    CREDENTIAL_INTERFACE,
    CREDENTIAL_KINDS,
    KINDS,
    REVOKE_REASONS,
    SELECTORS,
    STATUS_KINDS,
    STATUSES,
    CredentialReason,
    CredentialRecord,
    CredentialResult,
    Provider,
    VerifyReason,
    VerifyResult,
    id_for,
    verify,
    verify_credential,
)
from .eip712 import encode_type, hash_struct, typed_data_digest
from .hex import is_address, to_checksum_address
from .keccak import keccak256
from .mandate import (
    MANDATE_DOMAIN_NAME,
    MANDATE_DOMAIN_VERSION,
    MANDATE_TYPE,
    SPEC_VERSION,
    Action,
    MandateReason,
    MandateResult,
    allows,
    mandate_anchor_id,
    verify_mandate,
)
from .secp256k1 import recover_address

__version__ = "0.1.0"

__all__ = [
    "verify",
    "verify_credential",
    "verify_mandate",
    "allows",
    "mandate_anchor_id",
    "id_for",
    "CREDENTIAL_INTERFACE",
    "SELECTORS",
    "KINDS",
    "CREDENTIAL_KINDS",
    "STATUS_KINDS",
    "STATUSES",
    "REVOKE_REASONS",
    "MANDATE_TYPE",
    "MANDATE_DOMAIN_NAME",
    "MANDATE_DOMAIN_VERSION",
    "SPEC_VERSION",
    "Provider",
    "CredentialRecord",
    "CredentialReason",
    "CredentialResult",
    "VerifyReason",
    "VerifyResult",
    "Action",
    "MandateReason",
    "MandateResult",
    "typed_data_digest",
    "hash_struct",
    "encode_type",
    "recover_address",
    "keccak256",
    "to_checksum_address",
    "is_address",
    "__version__",
]
