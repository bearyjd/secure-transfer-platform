# Integration contract

This is the interface between clapet and the applications on either side of
it. It is a directory convention. Any language can use it.

Version: 1. Changes to this file are contract changes.

## Terms

- **Transfer**: one opaque file. clapet never interprets its content.
- **Transfer id**: a UUID in canonical lowercase form, 36 characters. UUIDv7
  is expected but any UUID is accepted.
- **Flow**: a named, policy-defined path from one ingress interface to one
  egress interface, such as `route-high`.
- **Ingress / egress**: directions. Nothing moves from egress to ingress.

## Submitting (ingress side)

Each ingress interface has a spool directory with one subdirectory per flow:

```
<ingress-spool>/<flow-name>/
    <transfer-id>.pkg      submit by renaming a finished file to this name
    sent/                  clapet moves the file here after writing it to the one-way path
    rejected/              clapet moves the file here if it will not send it
```

Rules for the submitter:

1. Write the file under a name that starts with `.` or ends with `.tmp`, in
   the same directory, then `rename()` it to `<transfer-id>.pkg`. clapet
   ignores temporary names and never sees a half-written file.
2. The flow directory chosen **is** the routing request. clapet does not read
   a route from the file. The policy decides where that flow goes.
3. Size must be from 1 byte to the flow's `max_size` (64 MiB in the example
   policy).
4. A file in `sent/` has been **submitted**. That is all the ingress side can
   ever know. It is not evidence of delivery, and no such evidence will ever
   arrive through clapet. Confirmation of delivery must come by another,
   deliberately designed path.
5. A file in `rejected/` was not sent: bad name, not a regular file, empty,
   or too large. Or it was not sent whole, because its end could no longer be read
   (`reason=cut_short`). The reason is in the audit log. Do not change a file after
   the rename. One that is cut short after it has been written to the one-way path
   whole at least once goes to `sent/`, and the log shows `cut_short`. A disk fault
   while the file is sent counts as cut short too, with its `errno`. `rejected/`
   speaks only of this submission, not of an earlier one of the same id.
6. The submitter may delete files from `sent/` and `rejected/` at will.
   clapet itself replaces a file there when it moves another of the same name in.
   Do not remove or replace the two directories themselves, and do not make them or
   the flow directory links. clapet does not start if a flow directory is a link. A
   file that it cannot move to `sent/` or `rejected/`, because a link or a flow
   directory is in its place or nothing is, is removed from the flow directory, and
   the log shows `not_kept`. clapet makes the two directories only when it starts.
   They must be on the same mount as the flow directory.
   clapet must be able to write to the flow directory and to read the files. If it
   can neither move nor remove a file, the log shows `stuck`, and clapet sends
   nothing more of that flow until it can or the file is gone (`unstuck`). It does not
   send the file again meanwhile, but a restart does. A file that it cannot read stays
   where it is, and the others are sent. `unreadable` gives the number of such files
   and the name of one, whenever their names have changed, but not while the flow is
   stuck.
7. Do not rename a second file to a `<transfer-id>.pkg` that is still in the flow
   directory. If one arrives while clapet sends the first, clapet logs
   `replaced`, leaves the second in place and sends it in a later turn. One that replaces
   a file not yet looked at, or that arrives at the very moment the first is moved
   to `sent/`, can take its place without a record. The egress side treats the two
   as "Same id, different content" below says.

## Receiving (egress side)

Each egress interface has an output directory:

```
<egress-spool>/
    <transfer-id>.pkg      complete, hash-verified, appears atomically
    .partial/              clapet's working area; do not read
```

Rules for the receiver:

1. A `<transfer-id>.pkg` that exists is complete and matches the SHA-256 the
   sender computed. It appears by atomic rename.
2. clapet never replaces or modifies a released file.
3. Take ownership by renaming the file out of the directory or by copying
   then deleting it.
4. **Be idempotent on transfer id.** Transfers are sent more than once for
   reliability, and a transfer resubmitted after a restart may be released
   again if the receiver already removed the first copy.
5. Verify the package's own signatures and inner transfer id. clapet's hash
   check shows the bytes crossed intact, not that they are authentic.
6. A transfer that is never completed is never released. There is no
   notification of that on the egress side beyond the audit log.

## Same id, different content

If content arrives with the id of a file that is still present in the egress
directory:

- identical content is ignored;
- different content is refused and a `conflict` record is logged. The first
  file stays as it was.

Different content is also refused while the egress still holds part of another
file with that id, until that times out (30 s unless set otherwise). So a corrected
file sent soon after one that was cut short can be lost, although it goes to
`sent/`. Use a new id.

## Audit log

`clapet-sim` prints one record per line on standard output:

```
<unix-seconds.millis> <component> <key=value ...>
```

Components are `ingress:<name>`, `guard`, `egress:<name>`. Records include
`submitted`, `replaced`, `rejected`, `cut_short`, `not_kept`, `stuck`,
`unstuck`, `unreadable`, `delivered`, `incomplete`, `conflict`, `corrupt`,
`write_failed`, `confined`, per-flow guard counters, and `lost=` if any ring was overrun.

`write_failed` means that the egress could not make, write or read back its
partial file. `reason=disk_full` is a full disk or quota, or a write that stopped
part way. The record is not final: a repeat may still complete the transfer, and
it does not say whether the transfer was released. The submitter is not told.

Treat the log
as the egress side's information: it includes egress events, so it must not
be made readable to the ingress side.

## Limits in this version

- `clapet-sim` needs a Linux kernel with Landlock version 2 or later (5.19), switched
  on, and a container that lets it be used. Otherwise it does not start.
- The ingress spool must be on a file system that keeps the inode number of an
  open file, as local ones do. On another, a file could be sent again and again.
- One machine. Ingress and egress applications reach clapet through local
  directories or mounted volumes. There is no network leg yet.
- Throughput about 6 MB/s per flow with the example policy.
- Up to 32 transfers in progress per egress interface.
- A long backlog of small files can be lost in both copies if the egress disk
  finishes files much more slowly than they arrive. The egress holds 32,768
  cells in memory; after that the log shows `backlog=<name> lost=<cells>`.

## Conformance

`tests/e2e.py` exercises every rule above against the real binary. An
application adapter is conformant if it follows the submitter or receiver
rules and its own tests pass against `clapet-sim`, not against a mock.
