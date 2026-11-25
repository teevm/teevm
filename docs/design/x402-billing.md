# Paying for teeVM with x402

Every teeVM operation is paid in USDC through [x402](https://www.x402.org/), the HTTP 402
payment protocol (version 2, `exact` scheme on EVM). The canister cannot speak HTTP, so an
off-chain gateway does: it quotes each request, has a facilitator check the payer's signed USDC
authorization, calls the canister under its own principal, and settles the payment once the
canister has charged the call. The canister accepts paid calls only from gateway principals,
so calling it directly is not a free way around the gateway.

This document covers HTTP access through the gateway. Paying for direct ICP canister calls is
[future work](#future-work-direct-paid-icp-calls).

## Decisions at a glance

| Question | Decision |
| --- | --- |
| MB | 10⁶ bytes. The size charge is $0.000001 per byte, exactly one USDC base unit, so nothing is rounded. |
| Run fuel | The caller declares a fuel limit, in whole mega-fuel from 1 to 300, and pays for all of it whether or not the guest uses it. No refunds, no credits. |
| Out of fuel | Charged in full, like any run whose guest started. |
| Extension base | From the current expiry while the module is live; from now once it has expired. |
| Horizon | A lease never reaches more than 730 days past now. |
| Expired module | `run`, `prepare`, and `public_key` refuse it with `ModuleExpired`, never charged. `extend_storage` or `deploy` renews it. |
| Deletion | 30 days after expiry. Deploying again afterwards restores the same keys. |
| Expiry query | `module_status`, a free query. |
| Verification | The facilitator's `/verify`, called by the gateway before the canister. |
| Settlement | The facilitator's `/settle`, called by the gateway after the canister has charged the call. |
| Canister trust | The canister trusts the gateway's principal to have verified the payment, and checks the amount, the request, and that the payment ID is unused. |
| Network | Base Sepolia only. No mainnet configuration exists. |

None of these departs from the storage defaults requested for this design. The points to review
are the [interface changes](#interface-changes) and the two [free queries](#what-is-free).

## Prices

Amounts are USDC base units. USDC has 6 decimals, so one base unit is $0.000001.

| Operation | Price | Base units |
| --- | --- | --- |
| `deploy` | $0.70 + $1.00 per MB of Wasm | 700,000 + module length in bytes |
| `prepare` | $0.01 | 10,000 |
| `public_key` | $0.01 | 10,000 |
| `run` | $0.10 + $0.01 per mega-fuel declared | 100,000 + 10,000 × `mega_fuel_limit` |
| `extend_storage` | $0.01 per day | 10,000 × `days` |

**MB is 10⁶ bytes**, the SI megabyte. With that definition, $1.00 per MB is exactly one base unit
per byte, so the deploy price is exact and needs no rounding: a 1,500,001-byte module costs
2,200,001 base units ($2.200001). A MiB (2²⁰ bytes) would have given 0.954 units per byte and
forced a rounding rule. The measured length is that of the `wasm_module` bytes, the same bytes
the VK hashes and the canister stores. The 2 MiB ingress limit caps a deploy at about $2.80.

A run costs at most $0.10 + 300 × $0.01 = $3.10, at the 300 million fuel cap (`GUEST_FUEL`).

`teevm::billing` holds the rate card. The canister and the gateway both call it, so the quote a
client sees and the minimum the canister enforces cannot drift apart.

## Fuel: a declared limit, charged in full

A run's request carries `mega_fuel_limit`. The guest gets exactly that much Wasmi fuel, and the
run is priced at the limit. The reply reports `fuel_used`.

We chose this over prepaying at the cap with a refund or a credit:

- **x402 `exact` settles a fixed amount.** The payer signs an EIP-3009 `transferWithAuthorization`
  for one value before the call runs. A price that depends on the fuel actually used would need a
  second transfer back.
- **Refunds would need a hot wallet.** Paying back unused fuel means a key that spends USDC, gas
  for every refund, and handling refunds that fail. That is a key that spends money, which this
  design avoids entirely: the gateway only receives.
- **Credits would make the operator a custodian.** A balance per payer needs accounts, an
  identity for the payer, expiry rules, and accounting for money held on someone's behalf.
- **The limit is easy to size.** A guest is deterministic: the same module on the same inputs
  always uses the same fuel, and `fuel_used` reports it. A caller who does not care pays the
  $3.10 cap. A caller who does runs once and declares `ceil(fuel_used / 10⁶)` from then on.
- **The price is known before the call.** The gateway can quote it in the 402, and the canister
  can check the payment against it, before any fuel burns.

The cost of this choice is that callers overpay by up to one mega-fuel ($0.01) when they size the
limit well, and by the unused remainder when they do not.

### What a run is charged for

A run is charged once its guest has started. Errors before that are free; errors after it are
not:

| Charged (guest started) | Not charged |
| --- | --- |
| success | `PaymentRequired`, `InsufficientPayment`, `PaymentAlreadyUsed` |
| `GuestFailed`: out of fuel, trap, non-zero exit | `InvalidArgument`, `ModuleNotFound`, `ModuleExpired` |
| `OutputTooLarge` | `NotReady`, `KeyDerivationFailed`, `DecryptionFailed` |
| `PublicInputMismatch` | `InvalidModule` |

So a run that runs out of fuel pays the base price plus every mega-fuel it declared: the guest
burned all of it. `Error::is_charged` encodes this table, with an exhaustive match, and both the
canister and the gateway use it. For every other operation, `Ok` means charged and `Err` means
not charged.

If a guest ever hit the IC's 40 billion instruction limit before its fuel ran out, the message
would trap. A trap rolls back the payment record with the rest of the call's state, so the run
would not be charged, and the canister would absorb the cycles. The fuel calibration keeps that
from happening: the costliest loops measured 33.2 and 26.6 billion instructions at the full
300 million fuel.

## Storage

Each deployed module has a lease: the time its paid storage runs out.

- **`deploy` buys 100 days.** Deploying a stored module again, live or expired, adds 100 days and
  keeps its keys.
- **Each paid `prepare` and `public_key` adds a day.** A `prepare` before the module is deployed
  is still charged, because it still returns the encryption key, but extends nothing.
- **`extend_storage(vk, days)` buys days at $0.01 each**, for a module that has not been deleted.
- **Extensions add to the current expiry while the module is live, and to now once it has
  expired.** A live module never loses prepaid days. A renewal after expiry buys usable days,
  not the days that already passed. The grace period is therefore free storage, at most 30 days.
- **The horizon is 730 days from now.** `extend_storage` that would pass it fails with
  `StorageHorizonExceeded { max_days }`, uncharged, and says how many days fit. The day that
  `deploy`, `prepare`, and `public_key` add is cut to what fits, since those calls are paid for
  their own result. The horizon bounds prepaid storage the operator owes, while the price list is
  young, and stops a busy module from accumulating years of storage one `prepare` at a time.
- **An expired module is refused.** `run`, `prepare`, and `public_key` return
  `ModuleExpired { expired_at, deleted_at }` and charge nothing. `deploy` and `extend_storage`
  still accept it.
- **Deletion comes 30 days after expiry.** From then on the module reads as not found, and an
  hourly sweep removes its Wasm, sealed keys, and lease, a few modules per batch. Deploying the
  same bytes again is the way back. The VK and every signing key come out the same, since vetKD
  derives them from the VK, but the module pays for vetKD again.
- **`module_status(vk)`** returns the state (`Live` or `Expired`), `expires_at`, and
  `deleted_at`, or `ModuleNotFound` once deleted. It is a query and free.

Leases live in their own stable map, apart from the Wasm, so an extension rewrites a few bytes
rather than the module. A second map keyed by `(expires_at, VK)` lets the sweep find expired
modules in order.

Modules that a canister without billing stored get a 100-day lease when the upgrade backfill
reaches them. Until then they answer `NotReady`, like a signing-key slot that is still filling.
The canister has never been deployed, so this only matters to the upgrade tests.

## Architecture

```
                     HTTP + x402 v2                       ICP update calls, signed
  client ──────────────────────────────▶ x402 gateway ─────────────────────────────▶ teeVM canister
  (payer)  ◀── 402 PAYMENT-REQUIRED ───  (off chain)        by the gateway's key     (gateways list,
           ── PAYMENT-SIGNATURE ──────▶       │                                       payment ledger,
           ◀── 200 + PAYMENT-RESPONSE ──      │ /verify, /settle                      leases)
                                              ▼
                                         facilitator ──────▶ USDC on Base Sepolia
                                                             transferWithAuthorization
```

One paid request:

1. The client sends the request without payment. The gateway parses it, computes the price
   with `teevm::billing`, and answers `402` with a `PAYMENT-REQUIRED` header: `exact` scheme,
   network `eip155:84532`, the USDC contract, `payTo`, the amount, and `maxTimeoutSeconds` of 300.
2. The client signs an EIP-3009 `TransferWithAuthorization` for exactly that amount to `payTo`
   and resends the request with a `PAYMENT-SIGNATURE` header.
3. The gateway checks that the payment accepts this request's offer and signs exactly its price,
   then asks the facilitator to **verify**: signature, balance, validity window, unused nonce.
4. The gateway calls the canister with the request and `Payment { id, amount }`.
5. The canister checks that the caller is a gateway, that `amount` covers its own price, and that
   the payment ID is unused, then does the work. If the call is charged, it records the payment ID
   in the same message that applies the call's effects.
6. If the canister charged the call, the gateway asks the facilitator to **settle**, which submits
   `transferWithAuthorization` on chain, and returns the answer with a `PAYMENT-RESPONSE` header.
   If the canister did not charge the call, the gateway returns the error and the authorization is
   never submitted. The payer's funds do not move.

This is x402's default `authorization` flow (verify, run, settle). We did not use the `upfront`
flow (settle, then run): a rejection that is never charged would then need a refund.

### Where verification and settlement happen

- **Verification:** at the facilitator, through `/verify`, which the gateway calls. The gateway
  first checks the cheap things itself: the header decodes, the offer matches, and the signed
  value is the price.
- **Settlement:** at the facilitator, through `/settle`, which broadcasts the transfer. The
  facilitator pays the gas. The gateway holds no key that spends money: `payTo` only receives.
- **The canister** neither verifies signatures nor sees the chain. It checks who is calling and
  keeps the ledger of consumed payments, which is the authority on whether a call was charged.

### How the canister knows a call was paid

The canister keeps a list of gateway principals, set at install (`InitArgs.gateways`) or by a
controller (`set_gateways`). A paid method called by any other principal, controllers included,
returns `PaymentRequired` and does nothing. The IC authenticates the caller: the gateway signs
each ingress message with its key. That signature is the gateway's proof of payment. A separate
gateway-signed voucher would add key management without changing whom the canister trusts.

Each paid method takes a `Payment` beside its request:

- `id`: 32 bytes naming the payment. The gateway derives it as
  `BLAKE3-derive_key("teevm/x402/v2/payment-id", chain ID ‖ USDC address ‖ payer ‖ EIP-3009 nonce)`.
  USDC accepts each `(payer, nonce)` once, so this is the identity the chain itself gives the
  transfer.
- `amount`: what the payer authorized. The canister recomputes the price and refuses
  `InsufficientPayment { required, paid }` if the amount is below it. A buggy or outdated
  gateway cannot undercharge.

### Trust assumptions

| Component | Trusted for | What it could do if dishonest or compromised | What bounds that |
| --- | --- | --- | --- |
| Payer (client) | Nothing | Sign authorizations it cannot cover, or drain its balance between verify and settle | Verify checks the balance and simulates; the window is seconds; the gateway withholds the answer if settlement fails |
| Gateway | By the canister: to forward only payments the facilitator verified. By the payer: to settle only charged calls and deliver the answer. By clients that take keys only from it: to relay the canister's keys faithfully | Get canister work for free, which burns cycles; settle an uncharged call; hand out its own keys (see [Keys the gateway relays](#keys-the-gateway-relays)) | It cannot redirect funds (the authorization names `payTo` and the amount) or reuse a payment (the canister ledger). Controllers can revoke it with `set_gateways`. A payer never risks more than the one authorization it signed. |
| Facilitator | By the gateway: to verify honestly and to broadcast settlement | Approve bad payments, so the operator works unpaid; fail to settle | It cannot change the amount or the recipient: the payer's EIP-712 signature binds both |
| Canister | As before (DESIGN.md): its code and a confidential subnet. Now also the price floor, the payment ledger, and leases | Nothing new: the controllers already decide its code | Same as today |
| Controllers | Choosing the gateways, as well as the code | Name a gateway that does not collect | Same trust they already hold |
| USDC on Base Sepolia | Each authorization settles at most once | n/a | EIP-3009 marks `(payer, nonce)` used |

### Keys the gateway relays

Over HTTP, a client gets the module's public keys (from `deploy` and `public_key`) and the input
encryption key (from `prepare`) through the gateway, and nothing yet lets it check them without
trusting the gateway. A compromised gateway could return its own encryption key, read the private
input, and seal it again to the canister's key before forwarding the run. It could also return
its own public keys and sign outputs itself. Until replies are authenticated end to end, clients
trust the gateway for the confidentiality of their inputs and for the keys they verify outputs
with, unless they get those keys another way, such as public keys published by whoever deployed
the module.

The fix is a reply the client can check against the IC itself. The IC certifies every update
call's reply in the subnet's certified state, so the gateway can pass the certificate through and
the client can verify it with the IC root key. This is not built yet.

### Replay protection and idempotency

One payment buys one request. Retrying that request is free.

- **On chain.** USDC rejects a second `transferWithAuthorization` with the same payer and nonce.
  An authorization also expires at `validBefore`, within the offer's `maxTimeoutSeconds` (300)
  of being signed.
- **In the canister.** The ledger maps payment ID to the operation, a digest of the request, the
  amount, and when it was consumed. A payment is consumed only when a call is charged, in the same
  message as the call's effects, so a trap rolls both back. Another call with the same ID:
  - for the same operation and request is a **retry**: it is answered again from the current
    state and applies nothing. A retried `prepare` adds no day, a retried `deploy` buys no days,
    and a retried `run` runs again, which is deterministic, and returns the same output and
    signature;
  - for anything else fails with `PaymentAlreadyUsed`, uncharged.

  The request digest is BLAKE3 over the operation and its length-prefixed fields: the VK, the
  nonce, the ciphertext, the public input, the algorithm, the fuel limit, or the days, as the
  operation has them. Records are kept 7 days, far longer than an authorization can stay valid,
  and then pruned by the sweep. `payment_status(id)` reads a record.
- **In the gateway.** Two requests with the same payment at once get `409` for the second. After
  settling, the gateway remembers the payment ID with a digest of the whole signed payload and
  the settlement response. For a day, a retry with the identical payload skips `/verify`, which
  would now refuse the spent nonce, and is answered by the canister without a second charge, with
  the original `PAYMENT-RESPONSE`. The same ID with any other payload is refused. The day ends
  well before the canister forgets the payment; after it, a retry is verified again and the spent
  nonce is refused, so a forgotten payment can never be taken as new.
- **When the canister's answer is lost.** If the call to the canister fails in transit, its
  outcome is unknown. The gateway asks `payment_status` as an update call, through consensus. If
  this request consumed the payment, meaning the receipt's operation, amount, and request digest
  are this request's, the gateway settles and returns `502` with the `PAYMENT-RESPONSE`, and the
  client retries with the same payment to get the answer. Otherwise nothing is settled.

### When settlement fails

Settling after the call means the call happens before the money moves. If settlement fails, the
payer has usually emptied the balance or used the nonce elsewhere between verify and settle. The
gateway then withholds the answer and returns `402` with the failed `PAYMENT-RESPONSE`. The
canister has still done the work, and a storage extension stays applied. The loss is bounded by
one call per failed authorization, and verify's balance check and transaction simulation make it
deliberate rather than accidental. A production gateway should refuse payers whose settlements
fail. If unpaid deploys become a problem, the gateway can settle `deploy` before calling the
canister, and refund the rare deploy the canister then refuses.

### What is free

`module_status` and `payment_status` are queries and cost nothing. A query cannot record a
payment, because its state changes are discarded, so it could not be paid with replay
protection. Both are cheap reads, and charging for "when does my module expire" would discourage
renewing on time. `set_gateways` is controller-only administration. These are the only
exceptions to "every operation is paid".

## Interface changes

The canister has never been deployed, so these need no migration. The upgrade tests from the
older canister still pass.

- `deploy`, `prepare`, `public_key`, and `run` take a second argument, `Payment`.
- `prepare` before deploy now returns `Ok` with `expires_at = null`, instead of an error that
  carried the key. That keeps "`Ok` means charged" true for every operation but `run`.
  `PrepareError` is gone.
- `RunRequest` has `mega_fuel_limit`. `RunResponse` has `fuel_used`. `DeployResponse` has
  `expires_at`. `InitArgs` has `gateways : opt vec principal`; on upgrade, null keeps the list.
- New methods: `extend_storage`, `module_status` (query), `payment_status` (query), and
  `set_gateways`.
- New errors: `PaymentRequired`, `InsufficientPayment`, `PaymentAlreadyUsed`, `ModuleExpired`,
  and `StorageHorizonExceeded`.

## The gateway's HTTP interface

`teevm-gateway` serves:

| Route | Body | Success |
| --- | --- | --- |
| `POST /v1/deploy` | the Wasm bytes | `{ vk, public_keys: [{ algorithm, public_key }], expires_at }` |
| `POST /v1/prepare` | `{ vk, nonce }` | `{ encryption_key, expires_at }` |
| `POST /v1/public-key` | `{ vk, algorithm }` | `{ public_key }` |
| `POST /v1/run` | `{ vk, nonce, encrypted_input, public_input?, algorithm, mega_fuel_limit }` | `{ committed, signature, fuel_used }` |
| `POST /v1/extend-storage` | `{ vk, days }` | `{ expires_at }` |
| `GET /v1/modules/{vk}` | none; free | `{ state, expires_at, deleted_at }` |

Binary fields are hex, algorithms use their path names (`ed25519`, `falcon-1024`, and so on),
and times are nanoseconds since the Unix epoch. A malformed request is refused with `400` before
any quote. A canister error comes back as `{ error: { code, ... }, charged }`, with `404` for
`ModuleNotFound`, `410` for `ModuleExpired`, `422` for guest failures and
`StorageHorizonExceeded`, and `503` for `NotReady`. A charged error carries a `PAYMENT-RESPONSE`
header.

Configuration is by environment variable (see `gateway/src/main.rs`): the canister ID, the
`payTo` address, the replica URL, an optional PEM identity, and the facilitator, which is either
a URL (`https://x402.org/facilitator` by default) or `mock`. The network is fixed to Base Sepolia
in code, with the USDC contract `0x036CbD53842c5426634e7929541eC2318f3dCF7e`. Without a PEM, the
gateway makes up an identity and prints its principal, for a controller to pass to `set_gateways`.

## What is implemented and what is stubbed

Implemented and tested without a chain:

- **Canister:** the rate card, payment checks (gateway caller, amount, ledger, request binding),
  charging rules, leases, extensions, the horizon, `ModuleExpired`, deletion by the sweep,
  `module_status`, `payment_status`, `set_gateways`, the declared fuel limit, and `fuel_used`.
- **Gateway:** x402 v2 quoting and headers, EIP-712 hashing and recovery for EIP-3009 (checked
  against the signed example in the x402 specification), the HTTP facilitator client, the
  `ic-agent` canister client, settle-after-charge, retries, reconciliation of lost answers, the
  HTTP server, and its binary.
- **Mock facilitator:** checks payments as a real one does (signature, recipient, amount, window,
  nonce, balance) against an in-memory ledger.

Stubbed or not exercised:

- **On-chain settlement.** Tests settle against the mock facilitator. The HTTP facilitator client
  speaks the x402 facilitator API and defaults to the public Base Sepolia facilitator, but no test
  calls it, because that needs network access and a funded testnet wallet.
- **Mainnet.** Not configured, deliberately: `evm::BASE_SEPOLIA` is the only network. Supporting
  Base mainnet is a new `Network` constant plus a review of everything in this document.
- **Durable gateway state.** The settled-payment cache is in memory. A production gateway needs
  it in durable storage, together with a log of authorizations whose outcome is unknown, so that a
  reconciler can settle the ones the canister consumed.
- **Authenticated keys over HTTP.** Clients cannot yet check relayed keys against the IC; see
  [Keys the gateway relays](#keys-the-gateway-relays).
- **Deployment.** Nothing was deployed.

## Tests

`./scripts/test.sh` runs all of them:

- **Unit:** prices and rounding, lease arithmetic and the horizon, request digests, the stable
  maps and the sweep, guest fuel limits and `fuel_used`, x402 encoding, payment IDs, and EIP-712.
- **Canister on PocketIC:** only gateways make paid calls and only controllers choose them,
  payments must cover the price, one payment buys one request and its retries, the lease
  lifecycle (extensions, expiry refusals that charge nothing, renewal from now, deletion after
  the grace period with the same keys on redeploy), the horizon, and fuel charging (a declared
  limit that fits, out of fuel charged, mismatch charged, an unreadable ciphertext not charged).
- **Gateway flow:** quoting, settle-once and free retries, uncharged rejections that move no
  funds, refused payments that never reach the canister, reuse with another signature, and lost
  answers.
- **Gateway end to end:** an HTTP client pays through the gateway, which calls the real canister
  on PocketIC with `ic-agent` and settles with the mock facilitator over HTTP.

## Future work: direct paid ICP calls

Today a direct canister call is refused unless it comes from a gateway. Paying for direct calls
needs the canister itself to see the payment. Options, roughly from simplest to least trusted:

- **ICRC-2 ckUSDC.** The caller approves the canister, and the canister pulls the price with
  `icrc2_transfer_from` before doing the work. It needs no gateway and no facilitator. Refusals
  that are never charged need the pull to come after the checks, or a refund.
- **Prepaid balance.** The caller tops up a balance once (in ckUSDC, or through the gateway) and
  each call draws from it. This adds accounts and custody.
- **x402 in the canister.** The canister verifies the EIP-3009 signature itself (secp256k1 and
  Keccak) and confirms settlement on Base through the EVM RPC canister's HTTPS outcalls. This
  removes the gateway from the trust model, at the cost of outcall cycles and RPC providers.

Whichever is chosen should reuse `teevm::billing` for prices and the same payment ledger, with
IDs from its own derivation context so the two routes never collide.
