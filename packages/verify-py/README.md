# commertize-cas-verify (Python)

A Python verifier for CAS-1 (Commertize Agent Standard, draft `cas-1.0`). CAS is a proposed standard; no standards body has adopted it. It checks a credential's live status, and a principal-signed EIP-712 mandate's signature, window, scope and on-chain anchor. It follows the TypeScript verifier in `packages/verify-ts` (the same steps, reason codes and fail-closed behaviour, except where listed under "Where it differs from the TypeScript package") and runs the same conformance vectors.

- **Read-only.** It never signs, holds no key and sends no transaction. The only RPC methods it calls are `eth_chainId`, `eth_blockNumber`, `eth_getCode` and `eth_call`.
- **Your provider, your issuers.** You pass a provider object and your own trusted-issuer list. It calls no Commertize service.
- **No runtime dependencies.** Python 3.10 or later, standard library only. Keccak-256 (the standard library has only the NIST SHA3 padding), secp256k1 recovery and EIP-712 hashing are written out in `src/` and pinned by tests to published values.
- **Fail closed.** A failure gives a reason code, never `VALID`.

## API

Options are dicts with the same key names as the TypeScript package and the conformance vectors (`chainId`, `contract`, `subject`, `credentialId`, `trustedIssuers`, `provider` or `snapshot`, `blockNumber`, `mandate`, `action`, `at`), so a JSON request maps onto them unchanged. Results are dicts with the same keys as the TypeScript results.

| Function | What it does |
|---|---|
| `verify(options)` | Parts of the procedure of spec section 6: credential, then mandate, then the mandate's anchor, all at one pinned block |
| `verify_credential(chain_id, contract, id, {"trustedIssuers", "provider" \| "snapshot", "subject"?, "kind"?, "blockNumber"?})` | One credential, live or from a snapshot |
| `verify_mandate(typed_data, signature, {"chainId", "contract", "agent"?, "action"?, "at"?})` | Offline mandate checks: type, domain, signer, window, spend cap, scope. Does not read the chain |
| `allows(mandate, action)` | The scope check alone |
| `mandate_anchor_id(agent, digest)` | The id of the anchor credential, `idFor(agent, TASK_MANDATE, digest)` |
| `CREDENTIAL_INTERFACE`, `SELECTORS` | The read interface this package calls |

A provider is any object with a `request({"method": ..., "params": [...]})` method that returns the JSON-RPC result (for example `"0x14a34"` for `eth_chainId`). Any exception it throws gives `PROVIDER_ERROR`.

```python
from commertize_cas_verify import verify

result = verify({
    "chainId": 84532,
    "contract": "0x...",
    "subject": "0x...",          # the agent wallet
    "credentialId": "1234...",   # decimal string
    "trustedIssuers": ["0x..."],
    "provider": my_provider,     # or "snapshot": {...}
    "mandate": {"typedData": typed_data, "signature": "0x..."},
    "action": {"taskClass": "draft"},
})
result["valid"], result["reason"], result["step"]
```

Offline mode: pass `snapshot` instead of `provider` (shape in spec section 6.4). The result says `"source": "snapshot"` and carries the snapshot's block number.

**Absent and None are different.** A key that is absent is not given. A key present with the value `None` is JSON `null` and is judged as the TypeScript package judges `null`: for example `"action": None` runs the scope check on nothing and is denied, and `"at": None` is `MALFORMED`.

## Limits

- **A draft for testing.** Do not rely on it for production decisions.
- **A snapshot decides its own answer.** A snapshot is unsigned and has no freshness check, so whoever supplies it decides the result. Treat a snapshot result as a record of that snapshot, not a decision to act (spec section 6.4).
- **Live mode relies on the provider.** By default it reads the latest block the provider reports, with no finality margin; pass `blockNumber` to pin an earlier block. A provider that lies controls every chain read, so it can turn any credential or anchor result into any other.
- **`verify_mandate` alone** checks a mandate's form, signature, window and, given an action, its scope. Any key can sign a mandate naming itself as principal, so a valid signature does not show that the signer is the agent's principal. Whether a mandate is in force (its anchor credential, and its revocation) is checked only by `verify`.
- **Send the action.** `verify` without `mandate` checks the credential only and returns `valid: True` and `VALID`, as a mandate-checked result does. To require a mandate, pass `action`: an action without a mandate is refused.
- **The scope check covers what the action names.** Without an action the scope is not checked at all, and an action that leaves out `counterparty` or `assetClass` is not checked against those lists (spec section 4.5). Fill the action in.
- **The mandate window uses the local clock** unless you pass `at` in whole unix seconds.
- **Synchronous.** The provider's `request` is called directly, one read at a time; an async provider needs a synchronous wrapper.
- **Subject revocation is not read.** The verifier does not call the subject-revocation read of spec section 3.3, so a revoked registration credential of the same subject does not change the result for another issued one. Spec section 6.2 does not require that read.

## Where it differs from the TypeScript package

Both fail closed in every case below; the differences are which reason code a failure gets.

- **Status records.** A record of kind 4 or 5 (spec section 3.1) gives `NOT_A_CREDENTIAL`, as spec section 6.2 says. The TypeScript package gives `INCONSISTENT_STATE` (live) or `MALFORMED` (snapshot) for these and lists that as a known gap.
- **`blockNumber`.** Live mode refuses a `blockNumber` that is not a whole non-negative number as `MALFORMED`, before any read. A `blockNumber` of `None` is read once from the provider and pinned for every read (spec section 6.2), as an absent one is.
- **Python types.** A Python `int` stands for both a JavaScript number and a bigint, so a credential id may be given as an `int` as well as a decimal string. A `bool` is never a number. `trustedIssuers` may be a list or a tuple.

## Install

Not published to any package index. From a clone:

```bash
cd packages/verify-py
python -m pip install .
```

with `from commertize_cas_verify import verify`. Or use the source tree directly with `PYTHONPATH=packages/verify-py/src`.

## Tests

Standard library only:

```bash
cd packages/verify-py
python -m unittest discover -s tests -t .
```

`tests/test_conformance.py` runs every case in `conformance/vectors/cas-1.0.json` in each of its modes (offline from the snapshot, and live behind a fake provider that answers as a credential contract does), one test per case and mode. It also checks that the credential ids and mandate digests the TypeScript generator wrote are the ones this package computes.

## Scope

It does not resolve registry aliases to wallets, evaluate attestations, validate receipts or verify contract-wallet (ERC-1271) signatures. Those are listed in the spec as later work or as out of scope.

## Licence

Apache-2.0. The licence text ships with the package as `LICENSE` and is the same as `LICENSE` at the repository root.
