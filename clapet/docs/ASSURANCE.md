# What is and is not guaranteed

## Claims and the evidence in this repository

| Claim | Linux build | seL4 build | Evidence here |
| --- | --- | --- | --- |
| A receiver cannot write the ring it reads | Kernel refuses writable mapping, `mprotect`, `write` and `ftruncate` on a read-only descriptor | Kernel raises a write permission fault | `tests/test_readonly.c`, `tests/sel4_check.py` |
| The ring has no receiver-written state | By construction of `struct clapet_ring` | Same code | `core/include/clapet/ring.h`, `tests/model_ring.py` |
| A receiver never accepts a torn or wrong cell | Same code | Same code | `tests/model_ring.py` (all interleavings, small instance), stress test in `tests/test_core.c` |
| Only policy flows cross, and only to their own egress | Guard checks against the compiled table | Same code | `tests/test_core.c`, `tests/e2e.py`, `tests/sel4_check.py` |
| A file is released only when complete and hash-verified | Egress process | Not built on seL4 yet | `tests/e2e.py` |
| The policy cannot change at run time | Constant data in the binary | Constant data in the image | `tools/policyc.py` |

## What the Linux build does not give you

The Linux build is the same logic with weaker walls.

- **The walls are the Linux kernel.** Any kernel bug, or anything running as
  root on the host, defeats the isolation.
- **The components share a host.** They share a file system namespace, CPU
  caches and a scheduler. A compromised egress process cannot write a ring,
  but it can modulate CPU load or disk use that a compromised ingress process
  could measure. Nothing here limits those timing channels.
- **The spool directories are ordinary directories.** If the same user or
  container can read the egress spool and write the ingress spool, the
  one-way property is only as strong as that file permission setup.
- **There is no measured boot or attestation.** Nothing proves which binary
  or policy is running beyond the hash it prints.
- **There is no network isolation.** `clapet-sim` opens no sockets, but
  nothing stops other software on the host from doing so.

Use it to build and test everything around it, and to decide whether the
approach is worth hardening. Do not use it to protect real sensitive data.

## What the seL4 build adds, and what it still lacks

It adds a kernel with a machine-checked proof of isolation in place of
Linux, and a system description generated from the policy in which no
protection domain has any channel to another.

It still lacks network drivers, file reassembly on the target, a real
clock for the guard's rate limit, a fixed domain schedule with cache
flushing, measured boot, and attestation. The Microkit SDK builds the
mixed-criticality kernel, whose proofs were still in progress when this was
written, so this image is a functional demonstration, not a verified
configuration.

## Not established by anything here

No part of this has been independently assessed. It is not accredited for
any classification or regulatory regime, and a passing test suite is not
evidence that it is suitable for one.
