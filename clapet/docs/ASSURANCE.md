# What is and is not guaranteed

## Claims and the evidence in this repository

| Claim | Linux build | seL4 build | Evidence here |
| --- | --- | --- | --- |
| A receiver cannot write the ring it reads | Kernel refuses writable mapping, `mprotect`, `write` and `ftruncate` on a read-only descriptor | Kernel raises a write permission fault | `tests/test_readonly.c`, `tests/sel4_check.py` |
| The ring has no receiver-written state | By construction of `struct clapet_ring` | Same code | `core/include/clapet/ring.h`, `tests/model_ring.py` |
| A receiver never accepts a torn or wrong cell | Same code | Same code | `tests/model_ring.py` (all interleavings, small instance), stress test in `tests/test_core.c` |
| A component cannot open, make, rename or remove files outside its own directory | By Landlock, version 2 or later; without it `clapet-sim` does not start. Not other changes to a file, and not other ways to reach a component, see below | It has no file system | `tests/test_confine.c` |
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
- **An egress can signal the ingress side by exiting.** The launcher stops every
  component when one exits, so files stop moving to `sent/`, which the submitter
  sees. If a supervisor starts clapet again, as `deploy/systemd` does, a
  compromised egress can repeat this and send a cooperating submitter a few bits
  a minute. Nothing here prevents it.
- **The spool directories are ordinary directories.** `clapet-sim` runs every
  component as one user, and in one container if it is run in one, with all
  spools writable. The deployment in `deploy/podman` is that case. There, only
  Landlock keeps a compromised egress out of the ingress spool and the other
  route's spool, so `clapet-sim` does not start without it.
- **Landlock does not cover everything.** A compromised
  egress can look up names, sizes and times of files in the ingress spool, and
  change their mode, times and extended attributes. A cooperating process on the
  ingress side can see that, so it is a path from egress to ingress.
- **Any component can stop or disturb any other.** All run as one user, and
  even with `signals=yes` Linux lets such processes change each
  other's resource limits, scheduling priority and CPU set. `signals=yes` means
  only that `kill` and the like are refused: with a CPU time limit of zero, a
  compromised egress still has the kernel kill the ingress, the guard or the
  other route's egress, and clapet then stops. The other process can read these
  settings, so they are also a path from egress to ingress. With `signals=no`,
  `kill` works too.
- **Two compromised components can exchange data directly.** UDP over loopback
  works, also in a container without a network, and so do System V shared memory
  and message queues. With Landlock before version 4, TCP works too, and so does a
  UNIX socket that one of them binds under a name in its own directory. This goes
  past the rings and the guard, in any direction.
- **Every component holds the standard input, output and error of clapet.** A
  compromised one can write lines there that look like audit records, and change
  flags that the others see.
- **This list may not be complete.** It is what was looked for and found.
  Closing the four points above needs a separate user, separate mounts, and
  separate network and IPC namespaces for each component, and closed standard
  descriptors. None of that is built.
- **A receiver can signal the writer of its ring.** It can wait on the ring's
  memory with a futex, which needs no write, and a compromised writer can count
  the waiters it wakes. The points above do not close this: the ring is shared by
  design.
- **There is no measured boot or attestation.** Nothing proves which binary
  or policy is running beyond the hash it prints.
- **There is no network isolation.** `clapet-sim` opens no sockets, but
  nothing stops other software on the host from doing so, and a compromised
  component can open UDP sockets, to other machines too if its container or host
  has a network.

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
