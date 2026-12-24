# Roles on more than one host: the topology file

**PROVISIONAL, all of it, and synthetic data only.** No person has confirmed any
choice made here; they are listed in [requests/T-260.md](requests/T-260.md).
The certificate and pin rules are cryptographic choices that need a person's
review, and how production certificates and keys are made, stored, rotated and
revoked is D-19, which is open.

This is the contract that four later tasks build against: the loader (T-261,
`deploy/hosts/topology.py`), the certificate and pin program (T-262,
`deploy/hosts/certs/`), the appliance (T-263, `deploy/podman/appliance.py`) and
the units (T-264, `deploy/systemd/hosts/`). Only the tasks that have been merged
exist. `appliance.py` reads a topology file only where T-263 is merged and
`--topology` is given; with no file it runs every role on one host, as it always
has. Where the code and this text differ, one of them is wrong and the text is
the one to be read first.

**D-05 stays provisional: assign nothing yet.** Nothing here names an address, a
subnet or a network interface, or designs the wire leg of profiles B and C in
[ARCHITECTURE.md](ARCHITECTURE.md). A topology file has no field for an
interface. The addresses in a file are the ones its writer puts there for the
ordinary TLS connections to the two drops.

## 1. The file

One JSON object, at most 65536 bytes, in which no object names a member twice.
Its form is [schemas/topology/topology.schema.json](../schemas/topology/topology.schema.json),
and section 4 adds what a schema cannot say.

| Member | Content |
| --- | --- |
| `version` | `1` |
| `name` | The deployment's name: a small letter, then at most 30 small letters, digits and hyphens |
| `hosts` | One entry for each machine |
| `hosts[].name` | The host's name, in the same form. A person gives it to the tools on that machine; no program looks it up |
| `hosts[].roles` | The roles this host runs |
| `hosts[].clock_source` | A note, printable ASCII, at most 200 characters: where this host's clock comes from |
| `drops` | `HIGH-DROP` and `LOW-DROP`, each with `listen` and `peer`. Required with more than one host |
| `drops.*.listen` | `address` (IPv4) and `port`: where the drop's host accepts connections |
| `drops.*.peer` | `host` (IPv4 address or DNS name) and `port`: what a client's URL holds, `https://<host>:<port>` |
| `connections` | Which role connects to which drop: the four of section 3, written out |

`listen` and `peer` are separate because a client may reach a drop by another
name or port than the one its host accepts on. Ports are 1024 to 65535, since
rootless podman takes no lower one by default. Only the drops listen. No other
role accepts a connection, so no other role has an address in the file.

### Roles

| Role | Runs | Configuration directories of `appliance.py` |
| --- | --- | --- |
| `CONTROL` | `control`, and its receipt sync | `control`, `control-issue`, `control-sync` |
| `SOURCE` | `source` | `source`, `source-send`, `source-retry` |
| `CDS` | `clapet-sim` | none |
| `HIGH-GATEWAY` | `gateway`, HIGH | `gateway-high` |
| `LOW-GATEWAY` | `gateway`, LOW | `gateway-low` |
| `HIGH-DROP` | `receiver`, HIGH; `receiver export` | `drop-high` |
| `LOW-DROP` | `receiver`, LOW; `promotion`; `receiver export` | `drop-low`, `promotion` |

The names are those of record 10 (`schemas/appliance.cddl`), with `CDS` added.
The opener is not a role of this file and `OPENER` is an unknown role: it is a
command a person runs where a recipient key is kept
([ACCEPTANCE.md](ACCEPTANCE.md) section 13).

Every role is on exactly one host. A file that leaves a role out is refused:
there is no partial deployment.

### What stays on one host

`CDS`, `SOURCE`, `HIGH-GATEWAY` and `LOW-GATEWAY` are on one host. So are
`clapet-sim` and its three spool directories:

| Directory | Written by | Read by |
| --- | --- | --- |
| `data/cds-ingress` (SOURCE's spool) | `source` | `clapet-sim` |
| `data/high-side/spool` | `clapet-sim` | HIGH gateway |
| `data/low-side/spool` | `clapet-sim` | LOW gateway |

The spool is the integration boundary ([CDS-INTEGRATION.md](CDS-INTEGRATION.md)),
and no leg exists that carries it to another machine. These directories are on a
local file system of that host. They are not put on a network file system or
copied to another host: that would be a wire leg nobody has designed. A loader
cannot check this.

So the hosts that can be separated are CONTROL's and the two drops'. On the host
that keeps the four roles together, what separates them is what
[ARCHITECTURE.md](ARCHITECTURE.md) says of profile A: containers and file
permissions on one kernel. SOURCE's containers are given no network there, and
the gateways' containers are.

### Clock

Certificate validity is judged by the system clock and an authorization's expiry
by the clock of the program that checks it (ACCEPTANCE.md sections 2.5 and 5.1),
with no tolerance. `clock_source` records what a person set up on each host. No
program sets a clock, checks one or reads the note. A clock that is wrong enough
refuses a good certificate or authorization, and one set back can accept an
expired one (THREAT-MODEL.md, TM-03).

## 2. The single host, the default

With no topology file, the appliance does what it does today, unchanged.

[schemas/topology/single-host.json](../schemas/topology/single-host.json) says
the same as a file: one host with all seven roles and no `drops`. Without
`drops`, the appliance makes its two internal podman networks as `init` does
now, records each network's subnet in `appliance.json` and derives each drop's
address from it. So the default names no address. With no topology file
`init --name` names the appliance, as today; with one, `name` does. A file with one host may also give `drops`; a file
with more than one must.
`appliance.py` does not make a one-host file with `drops` (PROVISIONAL): each
drop would share a routed network with its clients (section 3), so HIGH-DROP
would have a way out. The loader still accepts the file.

The roles of one host need not be all of them. A host runs the containers of its
own roles and no other, and is given their configuration directories and no
other.

## 3. Connections

| Client | Drop | Identity it shows | What goes over it |
| --- | --- | --- | --- |
| `HIGH-GATEWAY` | `HIGH-DROP` | `gateway-high` | HIGH packages |
| `LOW-GATEWAY` | `LOW-DROP` | `gateway-low` | LOW packages |
| `CONTROL` | `HIGH-DROP` | `management-high` | receipt requests |
| `LOW-DROP` | `HIGH-DROP` | `promotion` | promotion bundles |

These are all of them. `connections` must hold exactly these four, in any order,
so that a file that sends a role to the other drop is refused and not merely
ignored. No program takes a route from this list: a gateway takes its drop from
its own appliance record, and the certificate rules below hold it to that drop.
HIGH-DROP connects to nothing.

A person who sets up firewalls on several hosts can read this table as what must
be allowed. This repository configures no firewall.

### Networks where `drops` is given

The single host's two networks are podman `--internal` networks with no published
port. A connection to another machine cannot use one. Where `drops` is given, a
drop's container needs its `listen` address and port published by its host, and a
client's container needs a network that reaches the other host. T-263 chooses how,
and must say in the README what follows:

- a container of a gateway, of promotion or of CONTROL's sync can then reach
  whatever its host can reach, not one drop only;
- the drop's port is reachable by whoever can reach the `listen` address; what it
  answers is still decided by pinned mutual TLS (ACCEPTANCE.md section 5);
- no container that has no network today gets one.

**What T-263 builds (PROVISIONAL; requests/T-263.md, choice 1).** A host's
network is routed, not `--internal`, only on a side where a client of a drop is:
a gateway, promotion or CONTROL's sync. A network that holds a drop alone stays
`--internal`, and the drop's port is published on its `listen` address; rootless
podman 5.7 with netavark 1.16 forwarded a published port of an internal network
when tried once, on a loopback address, by one container. So:

| Host | Routed networks | Internal networks, with the drop's port published |
| --- | --- | --- |
| the transfer host | `high` (HIGH-GATEWAY, CONTROL's sync) and `low` (LOW-GATEWAY) | none |
| HIGH-DROP's host | none | `high` (HIGH-DROP) |
| LOW-DROP's host | `high` (promotion) | `low` (LOW-DROP) |

**What a LOW gateway container can reach.** At the level of the network: any
IPv4 address that its host can reach, including HIGH-DROP's `listen` address and
port, and the other machines and services of the host's network. It is a
rootless podman network with no firewall rule: this repository sets up none and
never opens a port on a host's firewall. Whether it can reach the host's own
addresses was not tried. What stops it from using HIGH-DROP is not the network:
the program connects to the one URL it is given; it holds the `gateway-low`
client key and the LOW drop's pin, no HIGH key; and HIGH-DROP, which pins no
`gateway-low` certificate, refuses its handshake (ACCEPTANCE.md section 5). A
HIGH transfer is never sent by it: its spool is the LOW side's. A person who
wants the network to refuse as well adds a rule to the host's firewall, which
is the person's choice and not in this contract. The same reach holds for the
HIGH gateway, promotion and CONTROL's sync on their routed networks. A drop's
container on an internal network can reach nothing outside its host, though a
connection to its port can come from whoever reaches the `listen` address.

## 4. What a loader refuses

The loader reads the file once, applies the schema and then these rules, and
either returns the whole topology or nothing. There is no default for a missing
member and no unknown member is skipped.

1. The file is larger than 65536 bytes, is not one JSON object, or names a member
   twice.
2. Anything the schema refuses. Among it: another version; an unknown member; an
   unknown role; a role on two hosts, twice on one, or on none; `CDS`, `SOURCE`
   and the two gateways not together; more than one host without `drops`;
   `connections` that are not the four, a HIGH gateway pointed at a LOW drop
   among them.
3. Two hosts have one name.
4. A `listen.address` is a multicast, broadcast, reserved or link-local address.
5. The two drops have the same `listen.address` and `listen.port`, or the same
   `listen.address` while their hosts differ, or the same `peer.host` and
   `peer.port`.
6. A `peer.host` of numbers and dots alone is not an IPv4 address that rule 4
   and the schema allow, or a `peer.host` that is a name whose last label is a
   number (`host.5`). `internal/crypto/mtls` takes such a name for a mistyped
   address, so no client could use it.
7. A drop's `peer.host` is the other drop's name,
   `high-drop.synthetic.invalid` or `low-drop.synthetic.invalid`.
8. A file of more than one host, which is a file with `drops`, has a host that
   holds a drop and any other role. A host of `HIGH-DROP` holds that role alone,
   and so does a host of `LOW-DROP`. So `CONTROL`, which holds the signing seed
   of the authorization and the management client key for HIGH-DROP, is never on
   a drop's host, and the two drops are never on one host. A file of one host
   holds every role, as section 2 says.
9. A drop's `peer.host` is the other drop's `listen.address` where the two
   `listen.address` differ, or where it also has the other drop's `listen.port`
   (the two drops may share an address on one host and differ in port): the
   drops' addresses are swapped, and a LOW client would be sent to HIGH-DROP.
10. In a file of more than one host, a `peer.host` is `localhost`, a name ending
    in `.localhost`, or an address of `127.0.0.0/8`: a client on another host
    would connect to its own loopback.

The loader cannot see that two names or two addresses lead to one machine, or
that the two drops' addresses were exchanged. The certificate rules refuse those
at each connection (section 7).

## 5. Certificates

Development certificates for synthetic data, made once for a deployment on one
machine that a person chooses (the provisioning machine). They are made as
`appliance.py init` makes them today: `openssl` from the pinned toolchain base
image, with no network, ECDSA P-256, SHA-256, one new key for each certificate,
valid 30 days, under one self-signed authority whose private key is destroyed
when the certificates are signed. There is no renewal: a changed name or address,
or an expired certificate, means making all of them again. What T-262 adds is
that the names come from the topology and that `internal/crypto/mtls` loads the
result before anything is delivered (requests/T-260.md, item 9).

| Certificate | Usage | Subject alternative names | Its private key goes to the host of |
| --- | --- | --- | --- |
| authority | signs certificates, `pathlen:0` | none | nobody |
| `drop-high` | server | HIGH-DROP's `peer.host`, and DNS `high-drop.synthetic.invalid` | `HIGH-DROP` |
| `drop-low` | server | LOW-DROP's `peer.host`, and DNS `low-drop.synthetic.invalid` | `LOW-DROP` |
| `gateway-high` | client | URI `urn:stp:synthetic:drop:high` | `HIGH-GATEWAY` |
| `gateway-low` | client | URI `urn:stp:synthetic:drop:low` | `LOW-GATEWAY` |
| `management-high` | client | URI `urn:stp:synthetic:drop:high` | `CONTROL` |
| `management-low` | client | URI `urn:stp:synthetic:drop:low` | nobody (below) |
| `promotion` | client | URI `urn:stp:synthetic:drop:high` | `LOW-DROP` |

- `peer.host` is written as an IP name if it is an IPv4 address and as a DNS name
  otherwise, once. `listen.address` is in no certificate unless it is also the
  `peer.host`. A drop certificate has no other name.
- Without `drops`, the `peer.host` of each is the address `init` takes from that
  drop's network, as today.
- The drop names and URIs are those of ACCEPTANCE.md section 5.1, which is
  provisional.
- LOW-DROP will not start without a management certificate, and no service
  connects with it. With more than one host its key is destroyed with the
  authority's. The single host keeps it, for the demonstration.

**The role URIs are a rule of the contract that the code does not apply yet.**
`internal/crypto/mtls` does not read them, and `appliance.py` writes client
certificates without them (requests/T-005.md, item 25). T-262 writes them.
Until the check is built, a role certificate is bound to a drop only by which
file holds it.

## 6. Pins and how they reach a host

A pin is a certificate file that a program is given and compares byte for byte.
Each role has its own copy in its configuration directory:

| Directory | Authority | Pinned peers |
| --- | --- | --- |
| `gateway-high` | `ca.pem` | `drop.pem` = `drop-high` |
| `gateway-low` | `ca.pem` | `drop.pem` = `drop-low` |
| `control-sync` | `ca.pem` | `drop.pem` = `drop-high` |
| `promotion` | `ca.pem` | `drop.pem` = `drop-high` |
| `drop-high` | `ca.pem` | `gateway.pem` = `gateway-high`, `management.pem` = `management-high`, `promotion.pem` = `promotion` |
| `drop-low` | `ca.pem` | `gateway.pem` = `gateway-low`, `management.pem` = `management-low` |

The provisioning machine makes, for each host, one bundle:

- `config/<directory>/` for the directories of that host's roles (section 1),
  each holding what `CONFIG` in `appliance.py` lists for it: the appliance
  record, seeds, certificates, keys and pins;
- `pins.json`, the host's one list of pins:

  ```json
  {"version": 1, "host": "<host name>", "topology_sha256": "<64 hex>",
   "pins": [{"directory": "<directory>", "file": "<file>", "sha256": "<64 hex>"}]}
  ```

  with one entry for each authority and pinned peer of those directories and
  nothing else. The digests are SHA-256, lowercase hexadecimal, of the file's
  bytes and of the topology file's bytes;
- a copy of the topology file.

A bundle holds no private key of another host's role, no recipient private key
and nothing of the authority's key. Section 4 rule 8 puts no other role on a
drop's host, so each of the two drops' hosts holds:

- **HIGH-DROP's host**: HIGH-DROP's server key and certificate, the authority
  certificate, and the public certificates of the three clients it accepts
  (`gateway-high`, `management-high`, `promotion`). It holds no client key.
- **LOW-DROP's host**: LOW-DROP's server key and certificate, the authority
  certificate, and the public certificates of the two clients it accepts
  (`gateway-low`, `management-low`); and, in the `promotion` directory,
  **the promotion client key and certificate, with HIGH-DROP's public
  certificate**. HIGH-DROP pins the promotion certificate, so a person or
  program that holds this key on LOW-DROP's host can open the `promotion` route
  to HIGH-DROP, which is the route that leg exists for. That is the one
  credential of the HIGH side that LOW-DROP's host holds. It holds no HIGH
  signing seed, no `gateway-high` or `management-high` key and no recipient key.
  Whether LOW-DROP's host should hold it is a choice for a person
  (requests/T-260.md).

The host of the two gateways holds both drops' certificates, each in the directory
of its own gateway.

**A person carries each bundle** to its host, by removable media or by a copy the
person starts over a session the person has already authenticated. No program of
this repository sends or fetches a certificate, a key or a pin. A bundle holds
private keys and is kept from others on the way; the copy on the provisioning
machine and the one carried are removed once the host has it (removed, not
wiped).

`pins.json` travels with the files it lists, so by itself it shows only that they
are whole. The person compares the SHA-256 of `pins.json` shown by the
provisioning machine with the one computed on the host, read over another path
than the bundle took. No program can tell that this was done.

Before it starts a role, the appliance on a host refuses unless the host's name
is in the topology, `pins.json` names that host, its `topology_sha256` is that of
the topology it was given, every pin of the role's directories is listed, and
every listed file is there with the listed digest.

The recipient keys are made with the other keys and not kept, as `init` does
without `build --demo`, so no package of such a deployment can be opened. Keys
for an opener on another machine are D-19's and are not designed here.

## 7. What fails closed

A refusal starts nothing and sends nothing. A transfer that cannot take its own
route stays where it is; a HIGH transfer is never sent by a LOW path.

| Case | Refused by | Result |
| --- | --- | --- |
| Unknown role or member, a role twice or missing | loader | nothing is started |
| A role of another host asked for, or a host name not in the file | appliance (T-263) | that container is not started |
| `pins.json` of another host or topology; a pin missing, unlisted or changed | appliance (T-263) | that role is not started |
| A certificate or key file missing or not in its form | the program, today | `CONFIG_INVALID` |
| A drop certificate without its drop's name, or with the other's | the receiver at start and the client at each connection, today | `CONFIG_INVALID`; `SERVER_UNTRUSTED` |
| A drop certificate not valid for the URL's host (a name not in the certificate) | the client, today | `SERVER_UNTRUSTED`; no request is sent |
| A server certificate that is not the pinned one, or expired | the client, today | `SERVER_UNTRUSTED` |
| A client certificate that is not a pinned role of this drop, or expired | the drop, today | the handshake fails |
| A role certificate that names no drop, or the other | **contract only today** (section 5) | `CONFIG_INVALID` once built |
| A HIGH gateway pointed at a LOW drop | loader, for `connections`; for exchanged addresses, the gateway, which requires HIGH-DROP's name and pinned certificate, and LOW-DROP, where `gateway-high` is no role | the file is refused; or `SERVER_UNTRUSTED` and the package stays pending |
| A drop that cannot be reached | the client | the transfer stays pending; no other drop is tried |

Nothing of this makes a transfer delivered. Only a valid signed receipt shows
that a drop collected it, and `control status` shows it only after `import`.

## 8. Not here

The wire leg and interface assignments (D-05); any physical device; firewalls,
name resolution and time synchronisation on the hosts; rotation and revocation
(D-19); more than one deployment on a host; two hosts for one role, for example
for availability; and the opener's machine.
