# Software design

## Components

```
ingress spool --> [ingress] --ring--> [guard] --ring--> [egress:high] --> egress spool
                                         |
                                         +------ring--> [egress:low]  --> egress spool

every component --log ring--> [audit] --> standard output
```

| Component | Trusted | Reads | Writes |
| --- | --- | --- | --- |
| ingress, one per ingress interface | No | Its spool directory | Its ingress ring, its log ring |
| guard | Yes | Every ingress ring | Every egress ring, its log ring |
| egress, one per egress interface | No | Its egress ring | Its output directory, its log ring |
| audit | No | Every log ring | Standard output |

"Not trusted" means the one-way property must hold even if that component is
fully compromised. A hostile ingress can only write cells, which the guard
checks. A hostile egress has no writable ring toward ingress. The file system
and signals are a second matter: on Linux that depends on the kernel and on how
the spools are mounted, and it is not complete (see "Process isolation on Linux"
and `ASSURANCE.md`).

## The ring (`core/src/ring.c`)

A ring is 1,024 fixed cells of 2,048 bytes plus a header holding one
counter, `write_seq`. Only the sender writes any of it.

- **Put.** The sender marks the next cell's version odd, fills it, marks the
  version even, then advances `write_seq`. It never waits and never reads
  anything the receiver controls, because nothing of that kind exists.
- **Get.** The receiver keeps a private cursor. It copies the cell at the
  cursor into private memory, then confirms the version did not change and
  the cell's sequence number is the one expected. Otherwise the cell is
  counted as lost.
- **Lapping.** If the sender is a full ring ahead, the receiver skips to the
  middle of the valid window and counts the gap.
- **Hostile sender.** Lengths are clamped on copy, and all checks run on the
  private copy, so the sender cannot change data between check and use.

Rule for callers: validate the private `struct clapet_msg`, never the ring.

## Transfer framing (`core/src/chunk.c`)

Each data cell carries a 72-byte header and up to 1,944 bytes of file data.
The header holds a magic value, the transfer id, the total length, the chunk
index and count, and the SHA-256 of the whole file. `clapet_chunk_valid`
accepts a payload only if every field is consistent and the payload is
exactly the length that chunk must have.

Putting the length and hash in every chunk means there is no separate
manifest to lose and the receiver can start from any chunk.

## The guard (`core/src/guard.c`)

For each cell, in order:

1. it is a data cell;
2. its flow id is in the policy;
3. that flow's ingress interface is the ring the cell arrived on;
4. the payload is a valid chunk;
5. the transfer's total length is within the flow's `max_size`;
6. the flow's token bucket has a token.

A cell that passes is written to the egress ring named by the policy for
that flow. The destination is never taken from the cell. Failures are
counted by reason and dropped; nothing is reported back to ingress.

The ingress interface is identified by which ring the cell came from. That
is why each ingress interface has its own ring and its own ingress process.

## Reliability without acknowledgement

- Ingress paces itself below the flow's rate so the guard does not drop.
- Ingress sends each transfer `repeat` times. Within a flow, files go one after
  the other. Flows of one ingress interface that have files waiting take turns
  cell by cell, and together keep the pace of the fastest of them, so with two
  equal flows busy each gets half. A file in one flow waits for no more than the
  directory scan (every 100 ms) and the reading and hashing of one file of each
  other flow, not for their backlog. After that work a flow pauses for as long
  as it took, times the number of other flows that have files, so files that are
  spoiled before they are sent do not take the turns of the others.
- Egress tracks received chunks in a bitmap, ignores repeats, and on the
  last chunk re-reads the file, checks the hash, and renames it into place.
- A transfer with no progress for the timeout is deleted and logged as
  incomplete. Partial files are also cleared at start-up.
- Finishing a file waits for the disk. A separate thread of the egress keeps
  copying cells from the ring to private memory meanwhile, up to 32,768 cells
  (64 MiB, about ten seconds of traffic at the example policy's pace).

This has a limit. The two copies of a small file cross directly after one
another, so what loses one can lose the other. If small files arrive faster
than the disk can finish them for so long that the private memory fills, the
rest is lost in both copies, and the ingress side still sees every file in
`sent/`. Nothing can tell the sender to slow down, because that would be a path
from egress to ingress. The egress log then shows `backlog=<name> lost=<cells>`,
which names no transfer. Cells still in memory when the egress stops are lost
too.

## Policy (`tools/policyc.py`)

The policy file lists interfaces and flows. The compiler rejects anything
doubtful: unknown keys, duplicate ids or names, a name used on both sides,
rates above the device total. It emits a constant table and the SHA-256 of
the policy source. `clapet-sim --policy` prints both.

For seL4, `tools/sysgen.py` generates the system description from the same
file, so the memory mappings and the flow table cannot disagree.

## Process isolation on Linux (`sim/main.c`)

Rings are sealed anonymous memory files. The launcher opens a second,
read-only description of each. Each child maps exactly what its role needs,
then closes every ring descriptor, sets `no_new_privs`, and makes itself
non-dumpable. A receiver therefore holds a read-only mapping and no
descriptor from which to make another.

Each child then gives up the file system, with Landlock:

| Component | Files it can still open, make, rename or remove |
| --- | --- |
| ingress | Below its spool directory: read, rename and remove, not write |
| guard, audit | None |
| egress | Below its output directory: read, write, rename and remove |

From version 6 on, `kill` and similar calls on a process outside itself are
refused, and so are connections to abstract UNIX sockets there, but not to UNIX sockets
with a name in a directory. That does not
protect the other components: all run as one user, so each can still change the
resource limits, priority and CPU set of the others, and have the kernel kill
them that way. From version 4 on it cannot bind or connect a TCP socket; UDP is
not refused.

This needs version 2 or later. If the kernel has none, or the container does not
let it be used, `clapet-sim` says so and exits with status 1 before it starts any
component. If applying it fails in a component, that component exits and the
launcher stops all. A version before 6 does not refuse signals, and clapet starts
all the same: every component says at its start what it got, as `confined
files=yes signals=yes landlock=<version>`, or `signals=no`. `ASSURANCE.md` lists
the paths between components that are known to stay open even then; there may be
others.

If any component exits, the launcher stops all of them. The ingress side can see
that, so an egress that exits on purpose has a slow path back (see
`ASSURANCE.md`). Restarting the
device never releases a half-received file, and files not yet sent are still in
the ingress spool. Files already in `sent/` that the egress had not finished are
lost and must be submitted again.

## Differences from the earlier design specification

- Sides are named ingress and egress, not low and high, so that a
  deployment's HIGH and LOW protection routes are not confused with
  direction.
- There can be several egress interfaces; the guard routes between them.
- One ingress process and ring per ingress interface, so the guard knows a
  cell's origin without trusting the cell.
- Transfers are files handed over through directories. UDP and TCP proxies
  are not built.
- The same core runs on Linux today, with Linux-kernel isolation, so the
  surrounding system can be built before the seL4 target is complete.

## Not built yet

1. A wire leg so ingress and egress can be on different machines.
2. Egress reassembly and storage on seL4.
3. A real clock, fixed domain schedule and cache flushing on seL4.
4. Measured boot and attestation.
5. Erasure coding in place of whole-transfer repeats.
6. Per-component restart in place of stop-all, so that an egress exit is not
   visible on the ingress side.
7. A user and mounts of its own for each component.
