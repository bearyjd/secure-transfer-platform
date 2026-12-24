# systemd user units of the single-host appliance

The units start containers through
[../podman/appliance.py](../podman/README.md), the same command the
demonstration runs. They are written for the user manager of the account that
owns the appliance, with rootless podman. They have been enabled on one temporary
server, with lingering, and came back after a reboot and after a power cut.
What was run before that is in
[../../docs/requests/T-120.md](../../docs/requests/T-120.md), section 6.

```sh
A="python3 -I -B deploy/podman/appliance.py"
ROOT=$HOME/stp-appliance                        # made with `build` and `init`
$A render-systemd --root $ROOT --out $HOME/.config/systemd/user
systemctl --user daemon-reload
systemctl --user enable stp-clapet.service stp-drop-high.service stp-drop-low.service \
    stp-gateway-high.path stp-gateway-high.timer \
    stp-gateway-low.path stp-gateway-low.timer \
    stp-promotion.path stp-promotion.timer
systemctl --user enable --now stp.target
loginctl enable-linger                          # to run without a login session
```

The units hold the paths of this checkout and of `$ROOT`; render them again
after moving either. `render-systemd` overwrites no file. One user manager holds
one appliance.

| Unit | What it does |
| --- | --- |
| `stp-networks.service` | makes a missing network; fails on one that differs from what `init` recorded. Tried again every 5 s until it succeeds |
| `stp-clapet.service`, `stp-drop-{high,low}.service` | long running, restarted on failure |
| `stp-gateway-{high,low}.service` | one run, started by its `.path` unit on a change of the spool and by its `.timer` every minute |
| `stp-promotion.service` | likewise, for LOW-DROP's outbox |
| `stp-control-sync.service` | one receipt sync, which leaves the receipts in CONTROL's inbox; a person starts it, and then runs `appliance.py control import`, which takes them into CONTROL's state, and from time to time `appliance.py control retire`, which moves what was taken out of the inbox. No unit runs either |

While `stp-networks.service` is tried again, the services that require it wait,
and so does a `systemctl --user start` of one or of `stp.target`, `enable --now`
included. `stp-networks.service` is `activating` then and not `failed`, so
`systemctl --user --failed` does not list it: the reason is in `journalctl
--user -u stp-networks.service`, which gets a few lines at each attempt. A full disk passes when there is space; a network that
differs needs a person. A start that was given up with Ctrl-C still runs later.
`systemctl --user stop <service>` cancels that of one service; stopping
`stp.target` does not cancel those of its services, and a timer starts its own
again. The waiting needs systemd 254 or newer
(`RestartMode=`): with an older one a drop is given up at the first failure.

The three services a `.path` unit starts have no start limit. With systemd's
default of 5 starts in 10 s, a few changes in a row failed the path unit, and it
stayed failed until a person reset it. A change made while a run is under way may
start no further run; the timer takes what is left.

A gateway or promotion run that quarantines, holds or refuses something exits 3
and leaves its unit failed, to be read with `journalctl --user -u <unit>`. Later
runs still start, and a later run that finds nothing wrong clears the state, so
the journal is the record.
