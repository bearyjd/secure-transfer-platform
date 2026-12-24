# Threat model

**Status: synthetic data only.** Nothing here is accredited, and a row in
this table is not a claim that the threat is handled. Real protected data
must not pass through this system.

## Provenance of this list

The threat list is section 32 of [HANDOFF.md](HANDOFF.md), "The threat model
must address". Every item in it maps to at least one row; see "Coverage of
the handoff's list" below. Rows beyond that list come from
[ARCHITECTURE.md](ARCHITECTURE.md), `clapet/docs/ASSURANCE.md` and the 25
behaviours in `acceptance/matrix.toml`.

## Scope and assets

Assets: confidentiality of HIGH content; integrity of what is released and
where it is routed; honesty of delivery status; availability of queued
transfers.

Roles are those in ARCHITECTURE.md: CONTROL, SOURCE, clapet, HIGH-GATEWAY,
LOW-GATEWAY, HIGH-DROP, LOW-DROP, and the offline OPENER (not merged).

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
| TM-08 | A transfer lost with no signal, because there is no acknowledgement path | Send twice; CONTROL notices a missing receipt | none | Both copies can be lost; the deadline for a missing receipt is undefined; a compromised sync can withhold a receipt (TM-37) | D-11 |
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
| TM-21 | A LOW credential reads HIGH content | Separate identities and endpoints; HIGH private keys stay off Internet-facing services | AT-20 | Cloud provider is commercial and unauthorized for real data; the record of the cloud run that would show this is not authenticated (TM-38) | D-20 |
| TM-22 | A path that exports HIGH content outward | Promotion is upload-only on a dedicated endpoint; LOW can add but not list, read, change or delete | AT-21 | Logical control only, not physically enforced; the record of the cloud run that would show this is not authenticated (TM-38) | D-15 |
| TM-23 | Promotion drops or forges provenance | Provenance fields are signed by SOURCE and checked by HIGH-DROP | AT-19 | none known | D-16, D-17 |
| TM-24 | A compromised LOW-DROP pushes hostile content into HIGH by promotion | HIGH-DROP treats promoted content as untrusted; verifies SOURCE signature, size and format | AT-19, AT-22 | Automatic promotion has no human review | D-17 |
| TM-38 | The record of a cloud run (today the log of the L4 suite) is forged, altered, or written by a suite that was changed to expect less, and is read as proof of AT-20 or AT-21 | **Not covered.** PROVISIONAL (requests/T-130.md, choice 1): the suite in `deploy/digitalocean/l4/` judges its own probes and prints a log, and nothing signs or authenticates what it writes. Trust comes from who ran the suite and where the record is kept. A person reads `suite.py` and `probe.py` at the commit that ran, and checks the run against the two account listings `l4.sh` keeps beside the log and against the cloud account's own records. No signature is added: that would be cryptography, and whether and with which key is a person's choice (AGENTS.md rule 7) | none | A record cannot be told from a file that someone wrote. A log is not proof, so AT-20 and AT-21 stay unproven whatever a run printed. A later verifier of a report could check its form and contents, not that a run produced it. Whoever holds the operator's machine or the cloud token can write a record of a run that did not happen, and the account listings are files beside it with the same weakness | D-19, D-20 |

### Keys and the human loop

| ID | Threat | Mitigation | Test | Residual | Decision |
| --- | --- | --- | --- | --- | --- |
| TM-25 | The CONTROL to SOURCE to cloud to CONTROL loop is used to carry content or covert data | CONTROL gets receipts and status only; fixed fields; no free text from the HIGH side | none | Even fixed fields can encode small amounts of data | D-18 |
| TM-26 | A development key used outside development, or a production key mishandled | Development keys generated at test time; no real secrets in the repository | none | Production key scheme not designed | D-19 |
| TM-27 | A gateway or CDS component reads payload plaintext | Payloads are encrypted at SOURCE; gateways and clapet never hold decryption keys | none | none known | none |

### Retrieval: export and the offline opener

PROVISIONAL as a whole (requests/T-150.md, ACCEPTANCE.md sections 12 and 13).
`receiver export` is merged. The opener (`cmd/opener`) is written on PR #119
(branch `night/T-153-opener`) and is **not merged**: its rows describe what
that code is meant to do, not what main has. Their tests, AT-31 to AT-33, are
provisional ids that need the owner's yes (requests/T-150.md, section 2).
Everything here concerns synthetic data on profile A.

| ID | Threat | Mitigation | Test | Residual | Decision |
| --- | --- | --- | --- | --- | --- |
| TM-39 | Someone who should not takes ciphertext out of a drop with `receiver export` | The command is offline and adds no endpoint, so no identity of AT-29's rules can start it; it exports ciphertext and a signed receipt only, never plaintext; it reads no signing or recipient key | AT-31 | **No application identity and no record of who exported what.** Whoever can run the program and read the state can; that is host accounts and file permissions, which no test judges. Export writes no audit event (record 9 has none). HANDOFF.md section 12 asks for authorized retrieval and this meets it by host accounts only. Ciphertext that has left HIGH-DROP is outside every control here (compare TM-22, TM-32) | D-15, D-19 |
| TM-40 | A recipient private key is stolen, copied or left where the Internet-facing side can read it | Export and the receiver never read it; no appliance configuration, service or container with a network is given one; the opener refuses a file that is not exactly one identity | AT-33 (form only) | Development keys are unencrypted files, mode 0600, in `recipients/`. On the single-host appliance they and both drops are under one host account, and only that separation of services keeps them apart. TM-32's mitigation holds only where the key and the drop are on different machines. Production key scheme, passphrase or token: D-19, open. No revocation or rotation | D-19 |
| TM-41 | Plaintext left on the host that opens | Opener writes only after every check passes, only `content` and `authorization.cose`, mode 0600 in a 0700 directory, by one rename; prints no content or key; never executes, renders or unpacks content | AT-32, AT-33 | Plaintext is on that host with no retention, erasure or handling policy (D-13, D-26). A run killed while writing may leave a `.` directory with plaintext and nothing at `--out`; one killed or faulting after its rename leaves `--out` complete, though its exit status is not 0. Backups, swap and other users of the host are not assessed. Opening an export puts HIGH content on that machine | D-13, D-26 |
| TM-42 | The opener trusts the wrong keys, so a forged package or receipt is opened | It trusts only the two records it is given (the drop's receipt, manifest and size limit; CONTROL's authorization keys) and takes no key from the export; each record is verified with its own key and purpose; no flag skips a check; a `COLLECTED` receipt matching the package is required; the sealed authorization must match the manifest | AT-33 | **Whoever chooses the two files chooses what is trusted**, and the appliance files are trusted input. There is no record 10 role for a reader. The receipt shows collection, not that a package is wanted. Anyone with a recipient public key can make a ciphertext, so only SOURCE's and CONTROL's signatures show who made a package. A promoted package relies on HIGH-DROP having checked the chain; the opener does not check it again. Expiry is not checked at opening. `production` records are refused | D-14, D-16, D-19 |
| TM-43 | A compromised drop (or LOW-DROP, via promotion) or a compromised SOURCE attacks the opener through an export | The opener verifies before it decrypts; a drop cannot forge SOURCE's manifest signature or CONTROL's authorization; the size limit is the drop's record, not the export's; content is opaque bytes; no export names a file | AT-33 | A compromised drop can withhold, replay or substitute **valid** older exports, and hostile files are parsed before they are trusted (fuzz tests of the parsers apply, TM-12). A compromised SOURCE has a valid signature and key, so everything it signs opens and nothing downstream can tell (TM-28). The opener reads untrusted input on a machine holding a key, so a parser flaw there is worse than in the receiver. | D-14, D-17 |
| TM-44 | An export or an opening is read as delivery | Nothing the opener prints or writes says delivered; delivered needs a valid signed receipt at CONTROL (TM-09); opening sends nothing back to CONTROL | AT-32 | CONTROL does not learn that anyone opened a package, and a collection is not an opening. Receiver state that is partly bad stops every export, which is an availability cost | D-18 |

### Compromised roles, administration and disclosure

| ID | Threat | Mitigation | Test | Residual | Decision |
| --- | --- | --- | --- | --- | --- |
| TM-28 | SOURCE appliance compromised | SOURCE holds no payload decryption keys and has no inbound network; it can only submit to the CDS | none | SOURCE is the release authority (ADR 0007), so its compromise releases anything its signing key and policy allow, and nothing downstream can tell | D-14 |
| TM-29 | Operator selects the wrong protection level or route at CONTROL | The authorization names the destination explicitly; SOURCE applies its own policy; no automatic downgrade; clear level indicators on the kiosk | AT-08, AT-10 | A correctly signed but mistaken HIGH or LOW choice is accepted | D-13, D-14 |
| TM-30 | A gateway compromised | Gateways hold no payload decryption keys; each uses a route-specific mTLS identity; the receiver verifies signatures independently | AT-09, AT-11 | A gateway can drop or delay transfers and can see traffic metadata | D-19 |
| TM-31 | LOW VM compromised | LOW credentials are upload-only toward HIGH; LOW holds no HIGH private key; HIGH checks everything promoted | AT-20, AT-21 | All LOW content and LOW metadata are exposed | D-16, D-17 |
| TM-32 | HIGH VM compromised | HIGH private keys stay off the Internet-facing service; receipts are signed with a key separate from decryption keys; HIGH has no outbound path to LOW | none | HIGH content held or decrypted on that VM is exposed; commercial cloud, synthetic data only | D-15, D-20 |
| TM-33 | Cloud provider administrator access | Payloads encrypted to keys the provider does not hold; separate administrative accounts for LOW and HIGH where practical | none | The provider can see metadata, traffic and volume, delete or withhold data, and alter running images; not suitable for real data | D-20 |
| TM-34 | Shared administrative credentials let one identity span LOW and HIGH | Separate cloud administrative identities, firewalls, storage credentials and keys per domain; two droplets under one identity are not treated as separation | none | Configuration, not a tested control | D-20 |
| TM-35 | Storage failure other than power loss: disk or card fault, full disk, silent corruption | Hash-verified files; atomic writes; quotas and queue limits; failures stop and report, never skip | AT-12, AT-17 | Backup and retention not defined | D-12, D-26 |
| TM-36 | Disclosure through metadata, error messages, logs or receipts | Receipts and status carry fixed fields only; errors name a code, not content or paths; audit log stays on the egress side; metadata encrypted where it can be | none | Sizes, times and counts still leak | D-18 |
| TM-37 | CONTROL's networked part (the sync that asks HIGH-DROP for receipts) is compromised, and it tries to erase or repackage CONTROL's records of what was issued and received | PROVISIONAL (requests/F1.md): sync reads CONTROL's state read-only and writes only an inbox; an offline `control import` verifies each receipt again against CONTROL's own keys and the authorization it issued, refuses bad entries one by one, and records into state that sync cannot write; messages show file names quoted. A receipt is verified on every read, so nothing it writes makes a transfer `RECONCILED` without a valid signed HIGH receipt | AT-18 | **Not prevented:** withholding a receipt before import, so that a conflict is never seen and `RECONCILED` shows (a signed count or head from HIGH-DROP would be needed; not decided); junk in the inbox, which blocks later runs until a person empties it; a full disk; the host account, which runs every container and can change the state directly (D-19); a rollback of the state; reading issued records and misusing the management key until its certificate expires (no revocation); and what sync prints, which is untrusted | D-19, D-26 |

## Coverage of the handoff's list

Section 32 of the handoff, in its order.

| Handoff item | Rows |
| --- | --- |
| Compromised management terminal | TM-02 |
| Compromised SOURCE appliance | TM-28 |
| Incorrect operator protection selection | TM-29, TM-14 |
| Forged or reused QR labels | TM-01, TM-03 |
| Compromised gateway | TM-30 |
| Compromised LOW VM | TM-31, TM-24 |
| Compromised HIGH VM | TM-32 |
| Cloud provider administrative access | TM-33 |
| Shared administrative credentials | TM-34 |
| Malformed or malicious collected content | TM-12, TM-24 |
| Alternative communications interfaces | TM-06 |
| Loss of connectivity | TM-19 |
| Power interruption | TM-16 |
| Storage failure | TM-35, TM-17 |
| Key compromise | TM-26, TM-04 |
| Human-mediated feedback paths | TM-25 |
| Unintended disclosure through metadata, error messages or receipts | TM-36, TM-25 |

TM-39 to TM-44 (retrieval) are not from the handoff's list; they come from
ARCHITECTURE.md's retrieval paths.

The handoff also says the application and the physical CDS must be assessed
together before their combined security properties are relied on. Nothing
here does that; see open item 3.

## Open items

1. Rows with Test `none`: TM-08, TM-17, TM-18, TM-20, TM-25, TM-26, TM-27,
   TM-28, TM-32, TM-33, TM-34, TM-36, TM-38. TM-39 to TM-44 are covered by provisional ids AT-31 to AT-33 only in part (no test judges who can run export or where keys are held). Each needs an acceptance test or a
   recorded reason one is not possible. Adding tests changes
   `acceptance/matrix.toml`, which is a contract and outside this task.
2. TM-05, TM-06 and TM-07 cannot be closed by software tests alone (AT-23
   and AT-24 are level L6, done by a person).
3. The combined application and CDS assessment the handoff requires has not
   been done.
4. Open decisions that block rows: D-03, D-05, D-09, D-13, D-19, D-20, D-26.
   None is resolved here.
