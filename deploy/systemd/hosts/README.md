# systemd user units of one host of a topology

**PROVISIONAL, and synthetic data only**
([docs/MULTIHOST.md](../../../docs/MULTIHOST.md)). The units have been
generated and checked as text. They have been enabled on three temporary servers
(Debian 13, systemd 257) with the roles placed as in the example, and started
them again after reboots and power cuts. The exception was a drop whose host
started with a full disk, which is why `stp-networks.service` is now tried
again. No test here starts systemd.

On each host, after `appliance.py build` and `init` have made its appliance
([../../podman/README.md](../../podman/README.md#roles-on-more-than-one-host)):

```sh
python3 -I -B deploy/systemd/hosts/generate.py --topology topology.json \
    --host high-drop-example --root $HOME/stp-appliance --out $HOME/.config/systemd/user
systemctl --user daemon-reload
systemctl --user enable --now stp.target
loginctl enable-linger                          # to run without a login session
```

It writes the units of that host's roles and no other, and `stp.target`, which
wants those that start by themselves. It overwrites nothing: remove the units of
an earlier topology or of the single host first. One user manager holds one
appliance.

| Role | Units |
| --- | --- |
| `CDS` | `stp-clapet.service` |
| `HIGH-GATEWAY`, `LOW-GATEWAY` | `stp-gateway-{high,low}.service`, `.path`, `.timer` |
| `HIGH-DROP` | `stp-drop-high.service` |
| `LOW-DROP` | `stp-drop-low.service`; `stp-promotion.service`, `.path`, `.timer` |
| `CONTROL` | `stp-control-sync.service`, which a person starts |
| `SOURCE` | none: a person runs its commands |

`stp-networks.service` is written for a host that needs a network. What each
unit does is in [../README.md](../README.md). A unit orders itself after units
of its own host only: a gateway does not wait for a drop on another host, and a
run that cannot reach it leaves its package pending for a later run.

The units hold no address. `appliance.py` reads the addresses from the topology
file that `init` copied, and refuses a role that is not this host's. Give
`generate.py` the same file, host and root as `init`: it does not look at the
appliance.
