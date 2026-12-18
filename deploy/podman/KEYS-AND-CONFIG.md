# Keys and configuration in containers: a design note

**PROVISIONAL guidance. It decides nothing.** How keys are made, stored,
rotated and revoked is D-19 in `docs/DECISIONS.md`, which is open, and this
note does not close it or any part of it. Section 1 says what is built and is
held to `appliance.py` by `tests/test_appliance.py`. Sections 2 to 5 are a
design to build toward, with the questions a person must answer, which are also
in [docs/requests/T-120.md](../../docs/requests/T-120.md) section 9. Nothing in
sections 2 to 5 is built. Every key here is synthetic. Approving this design is
not approving any code: the handling of keys and certificates still needs a
person's cryptographic review.

Not in this note: volumes and what an upgrade keeps, and the command that
retires CONTROL's inbox. They are separate work.

## 1. What is built today

`appliance.py init` makes every key once, puts each role's files in
`$ROOT/config/<role>` (directory 0700, files 0600), and each container is given
its own role's directory and no other, read-only, at `/config`. The programs
take every file as a path in a flag, so nothing below depends on that place.

| Directory | Public files | Private keys | Given to |
| --- | --- | --- | --- |
| `config/control` | `appliance` | none | `control label`, `control status`, `control import` |
| `config/control-issue` | `appliance` | `signing.seed` | `control issue` |
| `config/control-sync` | `appliance`, `ca.pem`, `drop.pem`, `client.pem` | `client.key` | `control-sync` |
| `config/source` | `appliance` | none | `source status` |
| `config/source-send` | `appliance`, `source-policy.json` | `signing.seed` | `source send` |
| `config/source-retry` | `appliance`, `source-policy.json` | none | `source retry` |
| `config/gateway-high` | `appliance`, `ca.pem`, `drop.pem`, `client.pem` | `client.key` | `gateway-high` |
| `config/gateway-low` | `appliance`, `ca.pem`, `drop.pem`, `client.pem` | `client.key` | `gateway-low` |
| `config/drop-high` | `appliance`, `ca.pem`, `tls.pem`, `gateway.pem`, `management.pem`, `promotion.pem` | `signing.seed`, `tls.key` | `drop-high` |
| `config/drop-low` | `appliance`, `ca.pem`, `tls.pem`, `gateway.pem`, `management.pem` | `signing.seed`, `tls.key` | `drop-low` |
| `config/promotion` | `appliance`, `ca.pem`, `drop.pem`, `client.pem` | `signing.seed`, `client.key` | `promotion` |
| `config/management-low` | `ca.pem`, `drop.pem`, `client.pem` | `client.key` | no service; the demonstration's own tool |

- `signing.seed` is a raw Ed25519 seed. `*.key` is an unencrypted PEM key of a
  TLS certificate. `appliance` is the role's record: its own public keys and the
  public keys it trusts. Nothing in a record is secret.
- Among these directories each private key is in one directory: no seed and no
  TLS key is copied to a second role. `clapet` is given no configuration.
- The certificate authority's private key is never written to the appliance: it
  is made in the memory file system of the container that signs the
  certificates and goes with it. The directory in which `init` makes the keys
  is removed before `init` reports success. It is deleted, not wiped.
- The private keys of the recipients, which would decrypt a package, are kept
  only by an appliance built with `--demo`, which records the opener's image,
  and then in `recipients/` under the appliance's root, mode 0700, each key a
  file of mode 0600, unencrypted: neither under `config` nor under `data`, and
  in no role's directory. The only container given one is `appliance.py open`,
  which has no network and is given the key of one drop's side
  (docs/ACCEPTANCE.md section 13.5, PROVISIONAL, D-19 open). On this host
  whoever can read `$ROOT` holds both keys: that is all that separates them from
  the drops' state. How a real recipient key is made, held and destroyed is not
  answered here. An appliance built without `--demo` keeps none, and a release
  that must read what it collects has one more kind of key than this table.

### On a host of a topology

Where a topology file places the roles on several hosts
([README.md](README.md#roles-on-more-than-one-host), PROVISIONAL), the
directories and files are those of the table, and a host holds the directories
of its own roles alone:

| Role | Directories its host holds |
| --- | --- |
| `CONTROL` | `config/control`, `config/control-issue`, `config/control-sync` |
| `SOURCE` | `config/source`, `config/source-send`, `config/source-retry` |
| `CDS` | none |
| `HIGH-GATEWAY` | `config/gateway-high` |
| `LOW-GATEWAY` | `config/gateway-low` |
| `HIGH-DROP` | `config/drop-high` |
| `LOW-DROP` | `config/drop-low`, `config/promotion` |

`config/management-low` is held by one host with every role only. The
provisioning machine holds every key while it makes them, and each bundle holds
its host's private keys until a person removes it. A person carries a bundle;
no program sends one. `init` on the host copies it, checks each pinned file
against `pins.json` and keeps `pins.json`, whose digest is checked again, with
every pin it lists, before each container of a role is started. That shows that
the files are the ones the list names. That the list is the provisioning
machine's is for the person to compare. No recipient private key is kept. How
real keys are made and carried is D-19, which is open.

What that does not give:

- **One host account.** Every container runs as that account's user, and the
  directories are that account's. What keeps `gateway-low` from HIGH-DROP's
  receipt seed is that it is not mounted there, and nothing else. Whoever has
  the account, or leaves a container, reads every key.
- **No rotation and no revocation.** The certificates are valid for 30 days.
  `init` overwrites nothing, so after that a new appliance is made and every
  key changes at once. A certificate stops being accepted only when it expires
  or is no longer a configured file.
- **Nothing is read again.** No program has a way to load a changed file while
  it runs. The run-once programs read their files at each run; the two drops
  read theirs when they start.
- **File permissions are not checked** by the programs that read a key
  (`docs/requests/T-060.md`, `docs/requests/T-100.md`), and nothing wipes a key
  from memory.

## 2. The shape to build toward

The owner gave this direction on 2026-12-04. It is guidance for building and is
not a decision record; D-19 stays open.

| # | Direction | What it needs that is not there |
| --- | --- | --- |
| 1 | A separate offline issuing authority for each role | Today one authority signs both drops and every client, and a role is set by which file holds a certificate. A drop would then need an authority file for each client role, for example. A tool and a procedure for a person to issue with, away from the appliance |
| 2 | A certificate is refused when its validity is longer than about 90 days, at each connection | A check in `internal/crypto/mtls` (T-011) and a line of `docs/ACCEPTANCE.md` section 5 (lead). The number is not fixed |
| 3 | Two pinned certificates for each role, so that an old and a new one overlap, and a way to load them without a stop | Each pin is one file and one flag today. Contract, `mtls` and every program that takes a pin |
| 4 | A key is readable only by its own service, by secrets given to each container, not by one shared account | Section 3 |
| 5 | Keys held in hardware, later | Not designed here |

The direction is about TLS. It does not yet say how a signing seed or a
recipient key is rotated, and those are the harder ones: a verifier trusts a
signing key because its own record lists it, so a new seed means a new record
at every verifier, and CONTROL refuses its whole state when a key that signed an
old receipt is no longer in its record (`docs/requests/T-100.md`).

## 3. How a secret reaches a container

All of these keep what is built in one respect: a container is given the files
of its own role only, read-only, and a private key is given to one role.

| Option | Who can read a key | Cost |
| --- | --- | --- |
| A. A directory for each role, mounted read-only (today) | The one host account, and so every role's keys | None; it is what the demonstration runs |
| B. `podman secret`, one for each private file, given with `--secret` as a file of mode 0400 owned by the container's user; public files stay in a mounted directory | With podman's default store, the host account that owns the secret: the store keeps it unencrypted under that account. Under one account this is the same as A | `init` and the units change. A changed secret reaches only a container made after the change, so a rotation is always a new start of the container, and a unit can name what it was started with |
| C. One host account for each role, each with its own rootless podman, with A or B inside it | That role's account, and root | The roles share directories today (a gateway and clapet its spool; promotion reads LOW-DROP's outbox and must be the receiver's user, T-080 and T-090; `control-sync` and `control import` the inbox), so those need a group and modes the programs do not set. A rootless network belongs to one account, so a gateway and its drop in two accounts need another way to reach each other (to be shown by a run; not tried). One user manager holds one appliance today |
| D. Rootful podman with a user for each container | Root | Not rootless, which is the requirement |

Option B has not been tried here. What it says of podman comes from podman's
documentation and must be shown by a run before anything rests on it, with the
read-only root file system the containers have.

**Recommended, provisional:**

1. Keep A for the single-host demonstration and say plainly, as the README does,
   that one account reads every key.
2. For a release, B for private keys, with one account for each machine's
   roles. In profiles B and C of `docs/ARCHITECTURE.md` the roles are on
   separate machines, and there a machine holds only its own roles' keys
   without option C. On one host the direction's point 4 is met only by C, and
   its cost is high. Whether a single host must meet point 4 is question 1
   below.
3. A secret is named for the role, the file and a number that grows
   (`stp-drop-high-tls-key-3`), and is never changed in place. A unit names the
   number, so what a container holds can be read from its unit, and going back
   is naming the old number.
4. Keys are made away from the appliance by the role's authority (point 1) and
   brought as files. `init` as it is today stays the development path and is
   marked as that.

## 4. Rotation

Not built, and it cannot be built on what the programs take today. With two
pins for each role (point 3), a TLS certificate would change in four steps, and
either end can stop after any of them without a refused connection:

1. the role's authority issues the new certificate; the old one is still valid;
2. each peer is given the new certificate as its second pin and is started
   again, or loads it;
3. the holder is given the new key and certificate and is started again;
4. each peer drops the old pin.

Until a program can load a file while it runs, steps 2 to 4 are each a new
start of a container. The run-once programs take that at their next run. A drop
that starts again answers no connection for that moment. What a gateway run
does with a package then is the gateway's contract, and no test runs a rotation
today.

A key that may have been read by someone else is not rotated but removed: step
4 first, at every peer, and no overlap. There is no revocation other than that
(`internal/crypto/mtls`), so how fast it can be done on every peer is part of
the answer to D-19.

Signing seeds and recipient keys: no procedure is proposed here (section 2).

## 5. Questions for a person

1. Must a single host keep one role from reading another's keys (option C), or
   is that asked only where the roles are on separate machines?
   **Recommended:** only on separate machines; the single host stays a
   development profile and says so.
2. May a release use `podman secret` with the default store, which keeps the
   secret unencrypted in the account's own storage? **Recommended:** yes for
   synthetic keys; for real keys it waits for D-19 and for point 5.
3. Is a new start of a container enough as the way to load a new key or pin,
   or is loading while running required? **Recommended:** a new start first; it
   needs no new code path in the programs and each start is a line in the
   journal.
4. Who may hold a role's issuing authority, and where? Not answered here.
5. How are signing seeds and recipient keys rotated, and what does CONTROL do
   with receipts signed by a retired key? Not answered here; it needs a
   contract change (lead) and a person's review.
