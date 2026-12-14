# The milestone demonstration

`TestMilestoneDemo` runs the sixteen steps of docs/HANDOFF.md section 30 for
one HIGH and one LOW transfer, then two rejection cases (invalid
authorizations, wrong-route packages), with no manual input. From the
repository's root:

    make demo

The target is in the root Makefile and is provisional
(docs/requests/T-003.md). It shows the demonstration's output and fails unless
the test's PASS line is printed. `make verify` runs the demonstration too,
without showing its output.

It builds `transferctl`, `control`, `source`, `gateway`, `receiver`,
`promotion` and `clapet-sim`, makes new synthetic keys and certificates, and
runs every program on loopback, in the pinned toolchain image.

## What it does not show

- CONTROL has no screen here: its command line stands for step 1.
- The label is read back from the picture in software. No printer or scanner is
  used, and the symbol's place in the picture is not searched for.
- The CDS is `clapet-sim` on one machine. This says nothing about a physical
  cross-domain device.
- The receivers are processes on loopback, not cloud services.
- Nothing is decrypted.
- The certificates come from the acceptance tests' kit
  (`tests/acceptance/netkit`); `transferctl` makes none.
