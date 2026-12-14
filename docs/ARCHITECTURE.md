# Integrated architecture

This merges the application handoff with the cross-domain workstream. Where
the two disagreed, the resolution is stated here and logged in
[DECISIONS.md](DECISIONS.md).

**Status of everything below: synthetic data only.** Nothing here is
accredited. Do not put classified or otherwise protected real data through
it, and note that the cloud appliances run on a commercial provider.

## What changed when the two designs met

| Topic | Handoff assumed | Integrated position |
| --- | --- | --- |
| Cross-domain device | A physical data diode, designed separately | Start with **clapet**, a software one-way device, then evaluate. No diode hardware is bought now. |
| Meaning of HIGH and LOW | Protection levels and routes | Unchanged. clapet's two sides are called **ingress** and **egress** so direction is never confused with level. |
| Routes through the device | One or two physical paths, undecided | One clapet instance, one ingress interface (`source`), two egress interfaces (`high`, `low`), two flows (`route-high`, `route-low`). |
| Integration boundary | File spool, socket or CLI, undecided | File spool, fixed in [CDS-INTEGRATION.md](CDS-INTEGRATION.md). |
| Mock CDS | Required for development | The real `clapet-sim` is light enough to be the development CDS. A mock exists only inside unit tests and refuses production configs. |
| Appliance form | Four Raspberry Pis | Every role is a container image first. Pis, VMs and a single host are deployment targets of the same images. |
| Cloud LOW to HIGH | Logical one-way push | Unchanged: an upload-only application path. It is not physically one-way and is never described as such. |

## Roles

| ID | Role | Runs | Network |
| --- | --- | --- | --- |
| 01 | CONTROL | `control` | Internet, to HIGH-DROP only |
| 02 | SOURCE | `source` | None |
| CDS | clapet | `clapet-sim` | None |
| 03 | HIGH-GATEWAY | `gateway` (HIGH config) | Internet, to HIGH-DROP only |
| 04 | LOW-GATEWAY | `gateway` (LOW config) | Internet, to LOW-DROP only |
| 05 | HIGH-DROP | `receiver` (HIGH config) | Public ingest endpoint |
| 06 | LOW-DROP | `receiver` (LOW config), `promotion` | Public ingest endpoint; outbound to HIGH-DROP promotion endpoint only |
| 07 | OPENER | `opener` (not merged; PR #119, branch `night/T-153-opener`) | None. Offline. Holds a recipient private key; never on the Internet-facing side; never CONTROL (D-18, provisional) |

The `receiver export` command (ACCEPTANCE.md section 12) is not a role. It is
a second command of the `receiver` program on a drop host, run offline by a
person with access to that drop's files.

## Data paths

```
CONTROL --printed QR--> SOURCE
SOURCE --spool--> clapet ingress:source
                     guard --route-high--> egress:high --spool--> HIGH-GATEWAY --mTLS--> HIGH-DROP
                     guard --route-low---> egress:low  --spool--> LOW-GATEWAY  --mTLS--> LOW-DROP
LOW-DROP --upload-only--> HIGH-DROP            (promotion)
HIGH-DROP --receipts--> CONTROL                (accountability metadata only)
HIGH-DROP | LOW-DROP --receiver export--> export directory   (offline; ciphertext and its signed receipt)
export directory --carried by a person--> OPENER            (offline; verify, then decrypt)
OPENER --> content and authorization.cose, on the opener's host
```

The last three lines are the retrieval paths (ACCEPTANCE.md sections 12 and
13, provisional, requests/T-150.md):

- **`receiver export`** reads one drop's state directory and writes a new
  directory holding `package.pkg` (the collected package, still ciphertext) and
  `receipt.cose` (its `COLLECTED` receipt). It opens no connection, adds no
  endpoint, reads no signing or recipient key and decrypts nothing. It writes
  nothing under the state and records no audit event. No identity of the
  receiver's API can start it; whoever can run it and read the state can.
- **The offline opener** (`opener run-once`) takes one export, verifies the
  receipt with the drop's own receipt key, the package with the drop's trusted
  manifest keys and the sealed authorization with CONTROL's authorization keys,
  and only then decrypts with a recipient identity and writes `content` and
  `authorization.cose`. It opens no connection. It is not run by CONTROL, the
  gateways, the receivers or any service with a network, and is not placed where
  the Internet-facing HIGH-DROP service can reach the key. The program cannot see
  where it runs; this is the deployment's to hold.
- Nothing carries an export between the two: a person does. No program sends
  it and none takes it back in. Opening sends nothing to CONTROL. A receipt
  shows that a drop collected a package, not that anyone opened it, so neither
  path makes a transfer delivered.

Nothing returns from a gateway to SOURCE. SOURCE learns only that a package
was submitted. Delivery is confirmed to CONTROL by signed receipts from
HIGH-DROP, never inferred.

## Trust boundaries

1. **CONTROL to SOURCE** is a printed, signed QR label carried by a person.
   No network. SOURCE applies its own release policy, so a compromised
   CONTROL cannot choose arbitrary routes.
2. **SOURCE to gateways** is clapet. Enforced in software for now. Its
   limits are in clapet's `docs/ASSURANCE.md` and they are real: on one
   Linux host the boundary is only as strong as that host's kernel and its
   directory permissions.
3. **Gateways to cloud** is mutually authenticated TLS with separate
   identities per route. Gateways hold no payload decryption keys.
4. **LOW-DROP to HIGH-DROP** is an upload-only credential on a dedicated
   endpoint. LOW can add; it cannot list, read, change or delete.
5. **HIGH-DROP to CONTROL** carries receipts and status. CONTROL does not
   receive HIGH content (provisional, D-18).

6. **Drop to opener** is a directory carried by a person. The export is
   ciphertext and a signed receipt. The opener trusts only two records chosen by
   whoever runs it: the drop's (receipt key, manifest keys, size limit) and
   CONTROL's (authorization keys). It takes no key from the export. It opens
   a package only if a `COLLECTED` receipt from that drop matches it. All of
   it is provisional (requests/T-150.md).

The human loop CONTROL to SOURCE to cloud to CONTROL is a deliberate
feedback path. The threat model (T-001) must cover it.

## Deployment profiles

The same images serve all three. Choose per environment.

| Profile | Where things run | Boundary strength | Use |
| --- | --- | --- | --- |
| A. Single host | All roles as containers on one machine, sharing spool volumes with clapet | Container and file permissions on one kernel | Development, CI, the first milestone |
| B. Appliances, CDS co-located | Four Pis; clapet runs on the SOURCE Pi and pushes to gateways over a send-only wire leg | One kernel on the SOURCE side plus a firewall that drops all inbound | First physical bring-up, if no fifth device |
| C. Appliances, dedicated CDS | Four Pis plus one CDS device with three network ports | A separate machine whose only job is the boundary; candidate for the seL4 image | The target if evaluation supports continuing in software |

Profiles B and C need a wire leg that does not exist yet: clapet cells sent
as datagrams in one direction, with all inbound traffic dropped at the
sender. That is clapet work, tracked as D-05, and it is not needed for the
first milestone.

A hardware diode can replace the wire leg in profile C later without
changing any application, because applications only see spool directories.

## Encryption

- Payloads are encrypted at SOURCE to recipient public keys. Gateways and
  clapet never see plaintext.
- A LOW package eligible for promotion is encrypted at SOURCE to both the
  LOW and HIGH recipient sets, so HIGH can read it after promotion and LOW
  never holds a HIGH private key (provisional, D-16).
- HIGH private keys stay off the Internet-facing HIGH-DROP service. The
  drop only copies ciphertext out (`receiver export`); decryption happens in
  the offline opener, on a machine that holds a recipient key. For synthetic
  data, `transferctl dev init` writes development recipient keys unencrypted,
  mode 0600, in a `recipients/` directory of their own (provisional). The
  production scheme is D-19, which is open.
- The opener's plaintext (`content`, `authorization.cose`) is on the opener's
  host in files under the host's permissions. Nothing in this design protects
  it after that.
- Signatures: CONTROL signs authorizations, SOURCE signs manifests,
  receivers sign receipts. Each key is separate.

## Software stack

As selected in the handoff: Go services, SQLite on appliances, PostgreSQL in
cloud, Svelte and TypeScript front ends in a Chromium kiosk, OpenAPI,
Server-Sent Events, Podman, OpenTofu, Ansible. clapet is C and lives in its
own directory, `clapet/`, which is a protected path.

## Repository layout

The handoff's proposed tree is adopted, with these changes:

- `integration/cds/mock/` is test-only and build-tagged.
- `tests/acceptance/` holds one test per acceptance id, written before the
  code it tests.
- `acceptance/`, `tasks/`, `tools/`, `scripts/` hold the plan and the gate.
  They are protected paths.

## What is deliberately not here yet

Final label layout, enclosure design, kiosk images, cloud provisioning, and
anything physical. They follow the first milestone and are sequenced in
`tasks/tasks.toml`.
