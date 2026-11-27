# Threat model

**Status: synthetic data only.** Nothing here is accredited, and a row in
this table is not a claim that the threat is handled. Real protected data
must not pass through this system.

## Provenance of this list, and a gap

The task brief asks for a row for every threat in the handoff's list. **That
list was not available in this repository or on the machine where this was
written.** The rows below are derived from three sources that are:

1. [ARCHITECTURE.md](ARCHITECTURE.md), its trust boundaries and the human
   feedback loop it says this document must cover;
2. `clapet/docs/ASSURANCE.md`, which states what the software CDS does not
   give;
3. `acceptance/matrix.toml`, the 25 required behaviours.

Someone holding the handoff must compare its list with the table and add any
missing row before T-001 is accepted. See "Open items".

## Scope and assets

Assets: confidentiality of HIGH content; integrity of what is released and
where it is routed; honesty of delivery status; availability of queued
transfers.

Roles are those in ARCHITECTURE.md: CONTROL, SOURCE, clapet, HIGH-GATEWAY,
LOW-GATEWAY, HIGH-DROP, LOW-DROP.

Attackers considered: an Internet attacker against the cloud and gateways;
a compromised single role; a malicious or careless operator; a person with
physical access to an appliance; a hostile file placed in the source
directory.

Not considered: nation-state supply chain, side channels beyond those
listed, and anything about physical enclosure or hardware, which are not
designed yet.

## Column key

- **Mitigation** is the design intent and where it lives. It is not
  evidence.
- **Test** is the acceptance id that must show the behaviour. `none` means
  there is no test yet, which is a gap and not a pass.
- **Residual** is what remains if the mitigation works.
- **Decision** is the register entry (`DECISIONS.md`) the row depends on.

## Threats

### Authorization and release

| ID | Threat | Mitigation | Test | Residual | Decision |
| --- | --- | --- | --- | --- | --- |
| TM-01 | Authorization forged or modified in transit on the printed QR | CONTROL signs; SOURCE verifies signature and canonical encoding, rejects anything else | AT-02, AT-03 | Depends on the signing key staying secret | D-19 |
| TM-02 | CONTROL compromised and issues authorizations the owner never intended | SOURCE applies its own local release policy, so CONTROL cannot choose arbitrary routes | AT-05 | A compromised CONTROL can still release anything SOURCE's policy permits | D-14 |
| TM-03 | Expired or replayed authorization accepted | Expiry checked by SOURCE with an injected clock; transfer id is an idempotency key | AT-04, AT-06 | Clock at SOURCE is trusted; no network time | none |
| TM-04 | Authorization from an issuer key that is not authorized | SOURCE holds the list of authorized issuers in its policy | AT-05 | Key rotation not designed | D-19 |
| TM-14 | A HIGH transfer sent on the LOW route, by error or fallback, or to the wrong gateway | SOURCE writes to exactly one flow directory chosen from the validated authorization; no fallback; gateway checks signed route against its own | AT-08, AT-09, AT-10 | A person with root on SOURCE can write any directory | D-02 |

### The cross-domain boundary

| ID | Threat | Mitigation | Test | Residual | Decision |
| --- | --- | --- | --- | --- | --- |
| TM-05 | A channel from the egress side back toward SOURCE | clapet receivers have no writable path to the sender; no acknowledgement path | AT-23 | Physical and electrical channels are not assessed here; needs independent evaluation | D-01, D-03 |
| TM-06 | A network path that bypasses the CDS | Roles with no network have none; every other path is listed in ARCHITECTURE.md | AT-24 | Nothing but configuration stops other software on a shared host opening sockets | D-05 |
| TM-07 | Host compromise defeats the software boundary | None beyond kernel and file permissions on the Linux build | AT-23 | Any kernel bug or root on the host defeats it; profile C or a separate device is the later answer | D-01 |
| TM-18 | Timing or load covert channel between co-hosted clapet components | None | none | Not limited; documented in ASSURANCE.md | D-01 |

### Delivery and status

| ID | Threat | Mitigation | Test | Residual | Decision |
| --- | --- | --- | --- | --- | --- |
| TM-08 | A transfer lost with no signal, because there is no acknowledgement path | Send twice; CONTROL notices a missing receipt | none | Both copies can be lost; the deadline for a missing receipt is undefined | D-11 |
| TM-09 | A false claim of delivery: CDS sender completion treated as receipt, or a forged receipt | `sent/` means CDS_SUBMITTED only; delivered requires a valid signed receipt from HIGH-DROP | AT-18, AT-25 | Receiver signing key compromise | D-18, D-19 |
| TM-10 | Duplicate packages processed twice | Transfer id is the idempotency key at gateway and receiver | AT-07, AT-13 | none known | D-11 |
| TM-13 | Same transfer id with different content | Quarantine; never overwrite | AT-14 | Needs a human to resolve | none |
| TM-15 | Corrupted or incomplete package accepted as complete | clapet releases a file only when complete and hash-verified; receiver verifies ciphertext | AT-11, AT-12 | none known | none |
| TM-19 | Cloud outage loses queued transfers | Gateway moves files into its own persistent queue before upload | AT-16 | Storage durability, see TM-16 | D-12 |

### Input, volume and storage

| ID | Threat | Mitigation | Test | Residual | Decision |
| --- | --- | --- | --- | --- | --- |
| TM-11 | Oversized input exhausts memory, queue or the CDS | `max_size` enforced at SOURCE, clapet flow and receiver | AT-15 | Limits not yet sized to real volume | D-08, D-09 |
| TM-12 | Hostile or malformed content in the source directory or collected files is executed or mis-parsed | Content is opaque bytes; never executed or rendered; untrusted input parsers have fuzz tests | AT-22 | Removable media handling undesigned | D-07 |
| TM-16 | Power loss corrupts state | Atomic state writes; recoverable queues | AT-17 | SD card wear and corruption | D-12 |
| TM-17 | Appliance storage lost or stolen | Payloads are encrypted; appliances hold no payload decryption keys | none | Queue contents and metadata are exposed; no retention policy | D-12, D-26 |
| TM-20 | Throughput exhaustion, queue growth, one route starving the other | Per-flow rate limit in the guard; separate queues per route | none | Volumes unknown | D-09, D-10 |

### Cloud and promotion

| ID | Threat | Mitigation | Test | Residual | Decision |
| --- | --- | --- | --- | --- | --- |
| TM-21 | A LOW credential reads HIGH content | Separate identities and endpoints; HIGH private keys stay off Internet-facing services | AT-20 | Cloud provider is commercial and unauthorized for real data | D-20 |
| TM-22 | A path that exports HIGH content outward | Promotion is upload-only on a dedicated endpoint; LOW can add but not list, read, change or delete | AT-21 | Logical control only, not physically enforced | D-15 |
| TM-23 | Promotion drops or forges provenance | Provenance fields are signed by SOURCE and checked by HIGH-DROP | AT-19 | none known | D-16, D-17 |
| TM-24 | A compromised LOW-DROP pushes hostile content into HIGH by promotion | HIGH-DROP treats promoted content as untrusted; verifies SOURCE signature, size and format | AT-19, AT-22 | Automatic promotion has no human review | D-17 |

### Keys and the human loop

| ID | Threat | Mitigation | Test | Residual | Decision |
| --- | --- | --- | --- | --- | --- |
| TM-25 | The CONTROL to SOURCE to cloud to CONTROL loop is used to carry content or covert data | CONTROL gets receipts and status only; fixed fields; no free text from the HIGH side | none | Even fixed fields can encode small amounts of data | D-18 |
| TM-26 | A development key used outside development, or a production key mishandled | Development keys generated at test time; no real secrets in the repository | none | Production key scheme not designed | D-19 |
| TM-27 | A gateway or CDS component reads payload plaintext | Payloads are encrypted at SOURCE; gateways and clapet never hold decryption keys | none | none known | none |

## Open items

1. **Reconcile with the handoff's threat list.** Add a row for anything
   missing. Unreconciled until a person does this.
2. Rows with Test `none`: TM-08, TM-17, TM-18, TM-20, TM-25, TM-26, TM-27.
   Each needs an acceptance test or a recorded reason one is not possible.
   Adding tests changes `acceptance/matrix.toml`, which is a contract and
   outside this task.
3. TM-05, TM-06 and TM-07 cannot be closed by software tests alone (AT-23
   and AT-24 are level L6, done by a person).
4. Open decisions that block rows: D-03, D-05, D-09, D-13, D-19, D-20, D-26.
   None is resolved here.
