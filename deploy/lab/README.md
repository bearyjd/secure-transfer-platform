# Lab runner

Runs one fixed, seeded synthetic workload through the
[container appliance](../podman/README.md) on a device and keeps a history per
device. Synthetic data and synthetic keys only. A transfer is counted as
delivered only if CONTROL shows it RECONCILED, which takes a valid signed HIGH
receipt. It runs the single-host appliance; it does not run roles on several
hosts.

    python3 -I -B deploy/lab/runner.py \
        --inventory <devices.toml> --device <name> --history <directory> \
        [--runs 3] [--sizes 4096,1048576,16777216] [--per-size 2] [--seed 1]
        [--limit bytes] [--timeout 3600] [--dev-deps] [--source <checkout>]

Without `--limit` the appliance is made with the largest package limit clapet's
policy takes, 64 MiB (D-08, provisional), because the workload goes past the
appliance's own default.

The machine the runner is on needs `python3` 3.11 or newer, `git` and, for a
remote device, `ssh`.

## What the device needs

`python3`, `tar`, `make`, rootless `podman`, and the Go modules and the pinned
toolchain image that `make dev-deps` fetches. `--dev-deps` runs that on the
device from the shipped checkout, and it uses the device's network; the workload
itself uses none. Over ssh, the user's systemd session must be there for
rootless podman (lingering). Nothing needs root.

## The inventory

See [examples/devices.toml](examples/devices.toml). Unknown keys are refused.
`transport = "local"` runs on the machine the runner is on. `transport = "ssh"`
uses the system `ssh` with no configuration file, `BatchMode=yes`,
`StrictHostKeyChecking=yes` against the lab's own `known_hosts`, and only the key
named. The runner neither makes keys nor adds a host key.

`gate_lock`, optional, is a file on the device that the machine's gate holds
locked; `gate_running` then says whether a run was made beside a gate.

## A run

1. The checkout is pinned: `git archive` of HEAD. A checkout with changes or
   unknown files is refused, so the commit in a record is what ran.
2. The device is asked for its facts. A run is `refused` if podman does not
   answer or runs a container without the appliance's label.
3. The archive is sent, its SHA-256 checked on the device, and unpacked into a
   new directory `run-<id>` under `workdir`.
4. `device.py` of that commit builds the images, makes an appliance with new
   synthetic keys, runs the workload, removes what it made and writes a result.
5. The result is fetched and checked. It must name this run and this commit.
6. The run's directory is removed if the run passed, and kept otherwise; the
   record names it in `remote_dir`.

## Records

One JSON line per run in `<history>/<device>/<yyyymm>.jsonl` (the month is in
UTC). Lines are only appended. `status` is one of:

| status | meaning |
| --- | --- |
| `passed` | every transfer asked for is reported delivered by the device, with no error and nothing left behind. The device reports RECONCILED from CONTROL's own status on it; this runner does not see a receipt, and checks only the shape of the result, the run, the commit, the workload and the limit it asked for |
| `failed` | the run did not do that, or its result cannot be believed |
| `refused` | nothing was sent or started |
| `lost-contact` | ssh failed or a command did not end in time; nothing is known about the run, and it is never counted as passed |

The other members: `at`, `commit`, `device`, `run`, `host`, `arch`, `model`,
`mem_mb`, `cpus`, `kernel`, `os`, `podman`, `page_size`, `load_before`,
`gate_running`, `workload`, `overhead`, `transfers`, `batch`, `answers`,
`error`, `build_seconds`, `workload_seconds`, `not_cleaned`,
`throttled_before`, `throttled_after`, `temp_c_max`,
`sd_sectors_written_delta`, `ambient_note`, `link`, `runner_version`,
`remote_dir`. A value the device does not give is null.

`temp_c_max` is the highest of the readings taken between stages, not
continuously. `sd_sectors_written_delta` counts the sectors everything wrote to
the device that holds `workdir` during the run; it is null where that cannot be
read, and it says nothing about how long a card lasts.

## Limits

- After lost contact the device may go on: `device.py` ends and cleans up at its
  own deadline, a little before the runner's `--timeout`. Its run directory
  stays. A person looks before the next run.
- A device that loses power leaves its containers and temporary directory
  (`stp-lab-*`) behind.
- The runner switches no power and starts no soak (`tests/soak`), and there is
  no report across devices.
