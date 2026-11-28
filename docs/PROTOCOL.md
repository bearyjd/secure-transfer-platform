# Shared records and their encoding

**Status: contract version 1, synthetic data only.** This file is normative
for the ten shared records listed in section 16 of [HANDOFF.md](HANDOFF.md).
Changing it, `schemas/`, or `tests/fixtures/vectors/` is a contract change.

| Where | What |
| --- | --- |
| `schemas/*.cddl` | One schema per record, in CDDL (RFC 8610), read together with `schemas/common.cddl` |
| this file | Everything CDDL cannot say: canonical encoding, signing, limits, verification order, cross-field rules, error codes |
| `tests/fixtures/vectors/*.json` | Golden vectors: at least three valid and three invalid per record |
| `tests/fixtures/vectors/generate.py` | Writes the vectors, and with `--check` confirms each file and each expected result |

If a schema and this file disagree, this file wins and the schema is fixed.
If the vectors and this file disagree, that is a defect in the contract:
file a request, do not pick one.

## The records

| Type | Record | Schema | Signed by (key purpose) | Produced by |
| --- | --- | --- | --- | --- |
| 1 | Transfer authorization | `authorization.cddl` | `authorization-signing` | CONTROL |
| 2 | Five Ws provenance | `provenance.cddl` | inside record 1 | CONTROL |
| 3 | Source processing manifest | `manifest.cddl` | `manifest-signing` | SOURCE |
| 4 | Encrypted package descriptor | `package.cddl` | unsigned; its manifest is signed | SOURCE |
| 5 | CDS submission record | `submission.cddl` | unsigned, local | SOURCE |
| 6 | Gateway receipt | `gateway-receipt.cddl` | unsigned, local | HIGH-GATEWAY, LOW-GATEWAY |
| 7 | Cloud collection receipt | `collection-receipt.cddl` | `receipt-signing-high` or `receipt-signing-low` | HIGH-DROP, LOW-DROP |
| 8 | Promotion record | `promotion.cddl` | `promotion-signing` | LOW-DROP |
| 9 | Audit event | `audit-event.cddl` | unsigned, local | every role |
| 10 | Appliance identity and configuration | `appliance.cddl` | unsigned | installed with the image |
| 11 | Sealed package contents | `sealed.cddl` | inside record 4's ciphertext | SOURCE |

Type 11 is not an eleventh record. It is the plaintext inside a package's
ciphertext and is part of record 4. It has its own type code so that it
can never be mistaken for another map.

## Canonical encoding

Every record is one CBOR data item (RFC 8949) in the deterministic encoding
of RFC 8949 section 4.2.1, restricted further by this profile.

1. **Deterministic encoding.** Integers, lengths and tag numbers use the
   shortest form. All strings, arrays and maps have definite length. Map
   keys are sorted by the bytewise lexicographic order of their encodings.
   No map has a duplicate key.
2. **Allowed items.** Unsigned and negative integers, byte strings, UTF-8
   text strings, arrays, maps, and tag 18. Nothing else: no floating-point
   numbers, no simple values (`false`, `true`, `null`, `undefined`), no
   other tags.
3. **Exactly one item.** No bytes before or after it.
4. **Depth.** At most 8 levels of nested arrays, maps and tags.
5. **Keys.** Records use unsigned integer keys only. Key 0 is the record
   type and key 1 is the schema version, which is 1 for every record in
   this contract.
6. **Absent, not null.** An optional field that has no value is left out.
7. **Unknown fields are rejected.** A key not in the schema is an error,
   at every level. So is a text key where an integer key is expected.
8. **Text is exact.** Enumerations are case-sensitive and match exactly.
   Text is not normalized; it is compared byte for byte.

An implementation checks rule 1 by decoding the input and re-encoding the
decoded value deterministically: the result must be byte-identical to the
input. Anything else is `NON_CANONICAL`. A decoder must not repair input.

### Value types

| Type | Encoding |
| --- | --- |
| `time` | Unsigned integer, seconds since 1970-01-01T00:00:00Z, at most 253402300799 (9999-12-31T23:59:59Z). No fractions. |
| `uuid7` | 16-byte byte string, a UUIDv7 under RFC 9562: the high nibble of byte 6 is 7 and the top two bits of byte 8 are `10`. In text and in spool file names it is the 36-character lowercase form. |
| `digest` | 32-byte byte string, SHA-256. |
| `kid` | 16-byte byte string, the first 16 bytes of SHA-256 over the raw 32-byte public key. |
| `public-key` | 32-byte byte string, a raw Ed25519 or X25519 public key. |
| `size` | Unsigned integer from 1 to 67108864. |
| `appliance-id` | Text matching `[a-z][a-z0-9-]{0,31}`, for example `control-01`. |
| `operator-id` | Text matching `[a-z0-9][a-z0-9._-]{0,31}`. |
| `reason-code` | Text matching `[A-Z][A-Z0-9_]{0,47}`. A code, never a sentence, a path or content. |
| `text-128` | Text of 1 to 128 bytes of UTF-8 with no character from U+0000 to U+001F or U+007F to U+009F. |
| `route` | `"HIGH"` or `"LOW"`. |

Regular expressions match the whole value and only ASCII.

67108864 bytes (64 MiB) is the current value of D-08, which is
provisional. The constant is in this contract so that every parser has a
limit; changing D-08 changes it here, with a new contract version.

## Signed records

Records 1, 3, 7 and 8 are signed. A signed record is a `COSE_Sign1_Tagged`
structure (RFC 9052) with Ed25519:

```
18([ protected, {}, payload, signature ])
```

- `protected` is a byte string holding the deterministic encoding of
  exactly `{1: -8, 4: kid}`: algorithm EdDSA, and the signer's `kid`.
  Nothing else may be in it.
- The unprotected header is the empty map. A `kid` there is an error.
- `payload` is a byte string holding the deterministic encoding of the
  record.
- `signature` is the 64-byte Ed25519 signature over the deterministic
  encoding of `["Signature1", protected, h'', payload]`. External AAD is
  always empty.
- The envelope itself follows the canonical encoding above, tag included.

Where a signed record is embedded in another record (the manifest in a
package, the authorization in sealed contents), it is embedded as the CBOR
item itself, not wrapped in a byte string.

**Digest of a signed record.** `authorization_digest`, `manifest_digest`,
`low_receipt_digest`, `promotion_digest` and `evidence_digest` are SHA-256
of the complete encoded envelope, from the tag byte `0xd2` to the last
signature byte.

**Who may sign what.** A verifier holds a list of trusted keys, each with an
appliance id, a purpose, a `kid` and a public key (record 10's `trusted`).
A signature counts only if its `kid` is trusted for the record's purpose,
and the record names that same appliance in key 3 (`issuer`, `source`,
`receiver` or `promoter`). For record 7 the key's purpose must also match
`collection`: a `receipt-signing-low` key cannot sign a HIGH receipt.

Signing is done with the `internal/crypto` wrappers. Nothing here is a new
primitive.

## Verification order and error codes

A verifier runs these steps in order and stops at the first failure,
returning its code. Every invalid golden vector has one fault, and its
`error` is the code these steps produce. Implementations must reject every
invalid vector and should report the same code; the acceptance tests may
check the code.

| Step | Check | Code |
| --- | --- | --- |
| 1 | Input no longer than the record's limit (table below) | `TOO_LARGE` |
| 2 | Well-formed CBOR: not truncated, no reserved values, valid UTF-8, depth at most 8, exactly one item | `MALFORMED` |
| 3 | Canonical encoding and allowed items | `NON_CANONICAL` |
| 4 | Signed only: tagged four-item COSE_Sign1; protected exactly `{1: -8, 4: kid}`; unprotected empty; 64-byte signature | `ENVELOPE` |
| 5 | Signed only: `kid` trusted for this record's purpose | `UNTRUSTED_KEY` |
| 6 | Signed only: signature verifies | `BAD_SIGNATURE` |
| 7 | Signed only: payload passes steps 2 and 3 | `MALFORMED`, `NON_CANONICAL` |
| 8 | Map with key 0 equal to the expected record type | `WRONG_RECORD` |
| 9 | Key 1 equal to 1 | `UNSUPPORTED_VERSION` |
| 10 | No unknown key | `UNKNOWN_FIELD` |
| 11 | Every required key present | `MISSING_FIELD` |
| 12 | Each field's type and range, in ascending key order | `BAD_VALUE` |
| 13 | The record's cross-field rules | `INCONSISTENT` |
| 14 | Signed only: the key's appliance (and, for record 7, purpose) matches the record | `ISSUER_MISMATCH` |

The payload is not interpreted before its signature verifies (steps 5 and 6
come before step 7).

A field that holds an embedded record or entry (provenance, a signed
manifest or authorization, key and trust entries) is checked completely at
its place in step 12, with the same steps, and a failure inside it returns
the inner code. A field that must hold a signed record but holds something
else, such as a byte string, fails with `ENVELOPE`.

These codes are about the bytes. Checks that need the time or local state
(expiry, replay, the gateway's own route, duplicates) come after them and
are not part of this contract.

### Size limits

| Record | Limit in bytes |
| --- | --- |
| 1 authorization (whole envelope) | 1024 |
| 2 provenance | 1024 |
| 3 manifest (whole envelope) | 1024 |
| 4 package | 67108864 |
| 5 submission | 1024 |
| 6 gateway receipt | 1024 |
| 7 collection receipt (whole envelope) | 1024 |
| 8 promotion (whole envelope) | 1024 |
| 9 audit event | 1024 |
| 10 appliance | 65536 |
| 11 sealed contents | 67108864 |

## 1. Transfer authorization

Issued by CONTROL, printed in the QR label, scanned by SOURCE. The QR symbol
carries the signed envelope's bytes; how they are put into the symbol, and
whether 1024 bytes scan reliably, is for T-020 to prove.

| Key | Field | Type | |
| --- | --- | --- | --- |
| 2 | `transfer_id` | uuid7 | required |
| 3 | `issuer` | appliance-id | required |
| 4 | `issued_at` | time | required |
| 5 | `expires_at` | time | required |
| 6 | `route` | route | required |
| 7 | `provenance` | record 2 | required |
| 8 | `operator` | operator-id | optional |

Rules: `expires_at` is after `issued_at`.

The route is a field of its own, covered by the signature. Nothing about the
route is read from the transfer id. The authorization asks for a route;
SOURCE's own policy still decides whether to release it.

The signing key's identifier is the `kid` in the protected header, which the
signature covers. There is no separate key id field.

## 2. Five Ws provenance

Embedded in record 1 and covered by its signature. Vectors also give it on
its own.

| Key | Field | Type |
| --- | --- | --- |
| 2 | `who` | text-128 |
| 3 | `what` | text-128 |
| 4 | `when` | time |
| 5 | `where` | text-128 |
| 6 | `why` | text-128 |

All fields required.

## 3. Source processing manifest

Signed by SOURCE. The only cleartext, authenticated description of a
package, and what gateways and receivers check.

| Key | Field | Type |
| --- | --- | --- |
| 2 | `transfer_id` | uuid7 |
| 3 | `source` | appliance-id |
| 4 | `route` | route |
| 5 | `authorization_digest` | digest of the signed authorization |
| 6 | `processed_at` | time |
| 7 | `ciphertext_digest` | digest of record 4's ciphertext |
| 8 | `ciphertext_size` | size |
| 9 | `recipients` | `["HIGH"]`, `["LOW"]` or `["HIGH", "LOW"]`, in that order |

All fields required. Rules: `recipients` contains `route`; if `route` is
HIGH, `recipients` is `["HIGH"]`. A HIGH transfer is never encrypted to a
LOW recipient.

`recipients` records the recipient sets the ciphertext was encrypted to.
`["HIGH", "LOW"]` on a LOW transfer is how the provisional D-16 default
(encrypt promotable LOW packages to both sets) shows in a manifest. The
schema allows both D-16 outcomes and decides neither.

## 4. Encrypted package descriptor

The complete content of a `<transfer-id>.pkg` file in the CDS spool.

| Key | Field | Type |
| --- | --- | --- |
| 2 | `manifest` | signed record 3, embedded |
| 3 | `ciphertext` | byte string, 1 to 67108864 bytes |

Both required. Rules: `ciphertext` is `ciphertext_size` bytes long and its
SHA-256 is `ciphertext_digest`.

The whole file is at most 67108864 bytes, the clapet flow `max_size`. A
gateway accepts the file only if the manifest verifies, the manifest's
`transfer_id` equals the file name, and its `route` equals the gateway's
own (see [CDS-INTEGRATION.md](CDS-INTEGRATION.md)). These checks show the
ciphertext is the one SOURCE signed. They say nothing about the plaintext.

### 4a. Sealed package contents

The plaintext of `ciphertext`, which is age encryption of this map to the
manifest's `recipients`. Only a recipient private key holder sees it.

| Key | Field | Type |
| --- | --- | --- |
| 2 | `authorization` | signed record 1, embedded |
| 3 | `content_digest` | digest of `content` |
| 4 | `content` | byte string, 1 to 67108864 bytes: the collected file, never executed or rendered |

All required. Rules: SHA-256 of `content` is `content_digest`.

After decryption the holder also checks, outside this contract's error
codes: SHA-256 of the embedded authorization equals the manifest's
`authorization_digest`, and its `transfer_id` and `route` equal the
manifest's.

Keeping the authorization (with its five Ws) and the content digest inside
the ciphertext keeps them away from gateways and cloud services that only
handle packages.

## 5. CDS submission record

SOURCE's own record of writing a package into a clapet flow directory.
Unsigned and local.

| Key | Field | Type | |
| --- | --- | --- | --- |
| 2 | `transfer_id` | uuid7 | required |
| 3 | `source` | appliance-id | required |
| 4 | `route` | route | required |
| 5 | `flow` | `"route-high"` or `"route-low"` | required |
| 6 | `package_digest` | digest of the `.pkg` file | required |
| 7 | `package_size` | size | required |
| 8 | `submitted_at` | time | required |
| 9 | `attempt` | 1 to 16 | required |
| 10 | `status` | `"CDS_SUBMITTED"` or `"TRANSFER_FAILED"` | required |
| 11 | `reason` | reason-code | optional |

Rules: `flow` is `route-high` for HIGH and `route-low` for LOW; `reason`
only with `TRANSFER_FAILED`.

`CDS_SUBMITTED` means the file reached clapet's `sent/`. That is all SOURCE
can know. There is no delivered status, here or anywhere on SOURCE.
`attempt` counts copies under D-11 (provisional: each transfer sent twice).

## 6. Gateway receipt

A gateway's own record of a file it took from its CDS spool. Unsigned and
local. It is a local observation and never evidence of collection.

| Key | Field | Type | |
| --- | --- | --- | --- |
| 2 | `transfer_id` | uuid7, from the file name | required |
| 3 | `gateway` | appliance-id | required |
| 4 | `route` | the gateway's configured route | required |
| 5 | `package_digest` | digest | required |
| 6 | `package_size` | size | required |
| 7 | `received_at` | time | required |
| 8 | `outcome` | `"GATEWAY_RECEIVED"`, `"WRONG_ROUTE"`, `"DUPLICATE"`, `"QUARANTINED"` | required |
| 9 | `manifest_digest` | digest of the signed manifest | required unless `QUARANTINED` |
| 10 | `reason` | reason-code | only with `WRONG_ROUTE` or `QUARANTINED` |

A file whose name is not a UUIDv7 has no gateway receipt; it is quarantined
and recorded as an audit event without `transfer_id`.

## 7. Cloud collection receipt

Signed by HIGH-DROP or LOW-DROP. CONTROL treats a transfer as collected only
when it verifies one of these against the original authorization. Nothing
else, and certainly not elapsed time or a submission record, shows that.

| Key | Field | Type | |
| --- | --- | --- | --- |
| 2 | `transfer_id` | uuid7 | required |
| 3 | `receiver` | appliance-id | required |
| 4 | `collection` | route: which drop collected it | required |
| 5 | `ingest` | `"DIRECT"` or `"PROMOTED"` | required |
| 6 | `original_route` | route from the signed manifest | required |
| 7 | `authorization_digest` | from the manifest | required |
| 8 | `manifest_digest` | digest of the signed manifest | required |
| 9 | `ciphertext_digest` | from the manifest | required |
| 10 | `received_at` | time | required |
| 11 | `outcome` | `"COLLECTED"`, `"DUPLICATE"`, `"QUARANTINED"` | required |
| 12 | `promotion_digest` | digest of the signed promotion record | exactly when `PROMOTED` |
| 13 | `reason` | reason-code | only with `QUARANTINED` |

Rules:

- `collection` LOW means `ingest` DIRECT and `original_route` LOW.
- `ingest` DIRECT means `original_route` equals `collection`.
- `ingest` PROMOTED means `original_route` LOW. Promotion never hides that
  a transfer started as LOW.
- The signing key's purpose is `receipt-signing-high` for a HIGH receipt
  and `receipt-signing-low` for a LOW one (`ISSUER_MISMATCH` otherwise).

A receiver signs a receipt only after the manifest verified. `COLLECTED`
means the manifest verified, the ciphertext matched its digest and size, and
the package is stored. `DUPLICATE` means an identical package was already
collected. `QUARANTINED` means the manifest verified but the package was
held, for example conflicting content under the same id or a ciphertext
that does not match. A package whose manifest does not verify gets no
receipt, only an audit event. A receiver that cannot decrypt does not
claim anything about the plaintext.

For a LOW transfer that is promoted, final accountability is the HIGH
receipt with `ingest` PROMOTED.

## 8. Promotion record

Signed by LOW-DROP and sent to HIGH-DROP with the original package bytes,
unchanged, and LOW-DROP's signed collection receipt.

| Key | Field | Type | |
| --- | --- | --- | --- |
| 2 | `transfer_id` | uuid7 | required |
| 3 | `promoter` | appliance-id | required |
| 4 | `destination` | appliance-id | required |
| 5 | `mode` | `"AUTOMATIC"`, `"MANUAL"`, `"SELECTIVE"` | required |
| 6 | `promoted_at` | time | required |
| 7 | `authorization_digest` | from the manifest | required |
| 8 | `manifest_digest` | digest of the signed manifest | required |
| 9 | `low_receipt_digest` | digest of LOW-DROP's signed collection receipt | required |
| 10 | `approver` | operator-id | required for `MANUAL`, absent for `AUTOMATIC`, optional for `SELECTIVE` |

Rules: `promoter` differs from `destination`.

The chain of custody is the original package (manifest, ciphertext, and
inside it the authorization and five Ws), LOW-DROP's receipt, this record,
and HIGH-DROP's receipt with `promotion_digest`. Every link is by digest of
signed bytes, so nothing in the chain can be replaced without breaking a
signature or a digest. HIGH-DROP verifies the original manifest itself and
gives promoted content no more trust than it had.

`mode` records which of the D-17 modes was used. It does not choose one.

## 9. Audit event

One event of the lifecycle in section 23 of the handoff, recorded by one
appliance. Unsigned.

| Key | Field | Type | |
| --- | --- | --- | --- |
| 2 | `event_id` | uuid7 | required |
| 3 | `appliance` | appliance-id | required |
| 4 | `sequence` | 0 to 2^53-1, per appliance | required |
| 5 | `occurred_at` | time | required |
| 6 | `event` | one of the 25 names in `audit-event.cddl` | required |
| 7 | `evidence` | `"LOCAL"` or `"AUTHENTICATED"` | required |
| 8 | `transfer_id` | uuid7 | required when `AUTHENTICATED` |
| 9 | `evidence_digest` | digest of the signed record verified | exactly when `AUTHENTICATED` |
| 10 | `reason` | reason-code | optional |

Rules: `HIGH_COLLECTION_VERIFIED` and `ACCOUNTABILITY_COMPLETE` are always
`AUTHENTICATED`. `LOCAL` means the appliance saw it happen;
`AUTHENTICATED` means it verified the signed record named by
`evidence_digest`. Events may arrive out of order; `sequence` orders them
per appliance, and `event_id` makes processing idempotent. There is no
free-text field.

## 10. Appliance identity and configuration

Installed with an appliance's image. Public keys only; no field can hold a
private key.

| Key | Field | Type |
| --- | --- | --- |
| 2 | `appliance_id` | appliance-id |
| 3 | `role` | `CONTROL`, `SOURCE`, `HIGH-GATEWAY`, `LOW-GATEWAY`, `HIGH-DROP`, `LOW-DROP` |
| 4 | `environment` | `development`, `test`, `production` |
| 5 | `max_package_size` | size |
| 6 | `keys` | 0 to 16 key entries: this appliance's own public keys |
| 7 | `trusted` | 0 to 64 trust entries: keys it accepts from others |
| 8 | `issued_at` | time |

All required. A key entry is `{1: purpose, 2: alg, 3: kid, 4: public_key}`;
a trust entry is `{1: appliance_id, 2: purpose, 3: alg, 4: kid,
5: public_key}`. Both reject unknown keys.

Purposes and algorithms:

| Purpose | Alg |
| --- | --- |
| `authorization-signing`, `manifest-signing`, `receipt-signing-high`, `receipt-signing-low`, `promotion-signing` | `ed25519` |
| `recipient-high`, `recipient-low` | `x25519` |

Rules (`INCONSISTENT`): `alg` matches `purpose`; `kid` is derived from
`public_key`; no duplicate (purpose, kid) in either list; and each role
holds and trusts only these purposes:

| Role | Own keys | Trusted keys |
| --- | --- | --- |
| CONTROL | authorization-signing | receipt-signing-high, receipt-signing-low |
| SOURCE | manifest-signing | authorization-signing, recipient-high, recipient-low |
| HIGH-GATEWAY, LOW-GATEWAY | none | manifest-signing |
| HIGH-DROP | receipt-signing-high | manifest-signing, receipt-signing-low, promotion-signing |
| LOW-DROP | receipt-signing-low, promotion-signing | manifest-signing |

So LOW-DROP cannot be configured to trust HIGH-DROP's receipts, and a
gateway holds no signing key. Gateway mTLS identities are not in this
record. How keys are made, distributed, rotated and revoked is D-19, which
is open; this record only says how a public key is written down.

`environment` lets test-only components, such as the CDS mock, refuse to
start under `production`.

## Golden vectors

One JSON file per record in `tests/fixtures/vectors/`, named after its
schema. Each has:

- `trust`: for signed records and those embedding them, the trusted keys
  the vectors are checked against;
- `valid`: `hex` (the exact bytes), `sha256`, `diag` (CBOR diagnostic
  notation) and, for signed records, `payload_diag`;
- `invalid`: `hex`, `error` (the code from the table above), and `diag`
  when the bytes decode.

The valid vectors form three coherent transfers: transfer 1 is HIGH and
collected directly; transfer 2 is LOW, encrypted to both recipient sets,
collected by LOW-DROP and promoted; transfer 3 is LOW only. Digests in one
record match the bytes of the others.

**Keys.** Every key is derived as SHA-256 of
`"secure-transfer-platform golden vector test key: " + name` and the
public halves are in the files. They are published test keys, not secrets,
and must never be configured on an appliance, in development or
otherwise. Development keys are generated at test time.

**Ciphertext.** Package ciphertexts are placeholders of the right shape,
not age output: these vectors test structure, digests and signatures, not
decryption. Age vectors belong with the crypto wrappers (T-010).

Regenerate with `python3 -I tests/fixtures/vectors/generate.py`; check with
`--check`. It needs Python 3.11 or later and the `cryptography` package.
Output is deterministic.

## Open points this contract does not decide

- **Provenance on the label.** The five Ws travel in the QR payload in
  clear, so anyone who scans a label can read them. The handoff requires
  provenance to be protected where disclosure is a risk. For synthetic data
  this is accepted; a protected representation needs a decision before
  real use.
- **Expiry window and replay.** The contract only requires `expires_at`
  after `issued_at`. The maximum window and replay rules are SOURCE policy.
- **D-08, D-11, D-16, D-17, D-19** remain as recorded in
  [DECISIONS.md](DECISIONS.md). The fields above record their outcomes
  without choosing them, except that the 64 MiB limit is written as a
  constant.
