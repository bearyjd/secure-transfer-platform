# clapet

A software one-way transfer device. Files go from an ingress side to one or
more egress sides under a compiled-in flow policy, and nothing, not data, not
an acknowledgement, not a status bit, comes back.

*Clapet* is French for a non-return valve.

## What you get

| Part | Path | Status |
| --- | --- | --- |
| Core: one-way ring, transfer framing, guard, SHA-256 (freestanding C11) | `core/` | Built and tested |
| Policy compiler (TOML to a constant C table) | `tools/policyc.py` | Built and tested |
| Linux appliance: every component its own process, read-only mappings | `sim/` | Built and tested |
| Container image definition | `Containerfile` | Written, not yet built on a container engine |
| seL4 image (Microkit) with stand-in interfaces, runs in QEMU | `target/microkit/` | Built, booted and tested |
| Network drivers and wire protocol between separate machines | none | Not started |

## Quick start

```sh
make            # build build/clapet-sim from policy/example.toml
make test       # unit tests, protocol model check, policy tests, end-to-end test

build/clapet-sim --in source=/tmp/spool/source --out high=/tmp/spool/high --out low=/tmp/spool/low &

# Hand a file over: write under a temporary name, then rename.
id=$(python3 -c "import uuid; print(uuid.uuid4())")
cp some-file /tmp/spool/source/route-high/.$id.tmp
mv /tmp/spool/source/route-high/.$id.tmp /tmp/spool/source/route-high/$id.pkg

ls /tmp/spool/high/        # $id.pkg appears once complete and verified
```

It needs Linux 5.19 or later with Landlock switched on, and does not start without.

The spool directories are the whole interface. See
[docs/CDS-INTEGRATION.md](docs/CDS-INTEGRATION.md).

## seL4

```sh
make sel4-test MICROKIT_SDK=/path/to/microkit-sdk-2.1.0
```

Needs `clang`, `ld.lld`, `qemu-system-aarch64` and the seL4 Microkit SDK.
The test boots the image, checks each transfer reaches only its own sink,
then boots a second image in which each sink tries to write to its ring and
checks that the kernel stops it with a write permission fault.

## How it works, in one paragraph

Components share memory regions called rings. The sender of a ring has it
mapped read-write and the receiver has it mapped read-only, and the ring has
no field the receiver writes: no read index, no acknowledgement, no wake-up.
The sender therefore cannot learn anything about the receiver, and the ring
is lossy by design, like an optical diode. Files are cut into chunks that
each carry the whole file's length and SHA-256; the egress side releases a
file only when every chunk is present and the hash matches. The guard is the
only component mapped to both sides. It checks every chunk against the
compiled policy and decides which egress ring, if any, it may enter.

Read [docs/DESIGN.md](docs/DESIGN.md) for the detail and
[docs/ASSURANCE.md](docs/ASSURANCE.md) for exactly what is and is not
guaranteed. The short version of the second: the Linux build is enforced by
the Linux kernel and is suitable for development and evaluation, not for
protecting real sensitive data.

## Layout

```
core/            freestanding C11 shared by every target
sim/             Linux processes: ingress, guard, egress, audit, launcher
target/microkit/ seL4 protection domains and build
tools/           policyc.py (policy to C), sysgen.py (policy to seL4 system description)
policy/          example flow policy
tests/           unit, model, policy, end-to-end and seL4 checks
docs/            design, integration contract, assurance
```

## License

AGPL-3.0-or-later (D-25). The text of the license is in [LICENSE](../LICENSE).
