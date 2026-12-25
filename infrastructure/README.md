# Infrastructure

OpenTofu for the [virtual test environment](../deploy/digitalocean/README.md):
three droplets for one run. It is driven by `deploy/digitalocean/up.sh`, which
copies the definition into that run's directory. It has been applied to a real
account; what those runs did and did not show is in that README and
[the roadmap](../docs/ROADMAP.md).

| Path | What |
| --- | --- |
| `opentofu/` | The definition, its provider lock file and mocked-provider tests |
| `tofu-image.env` | The OpenTofu image, pinned by digest |
| `check.sh` | Format, validate and test in that image; no token, no DigitalOcean call |

The provider version is pinned in `versions.tf` and its checksums in
`.terraform.lock.hcl`, for Linux and macOS on amd64 and arm64. `init` runs with
`-lockfile=readonly`. To change the version:

```sh
tofu providers lock -platform=linux_amd64 -platform=linux_arm64 \
    -platform=darwin_amd64 -platform=darwin_arm64
```

## What is restricted

The image is a variable: `ubuntu-24-04-x64` unless
`deploy/digitalocean/l4.sh` asks for `debian-13-x64`.

Inbound traffic, by one cloud firewall per droplet:

| Droplet | TCP 22 from | TCP 443 from |
| --- | --- | --- |
| bench | the operator range | nobody |
| HIGH-DROP | the operator range | bench, LOW-DROP |
| LOW-DROP | the operator range | bench |

Everything else inbound is dropped by the provider. The operator range must be
IPv4 and /24 or narrower. Each firewall applies to a tag made for that droplet,
and is created before the droplet. Droplets have no IPv6 address, backups,
monitoring agent or console agent.

## What is not restricted

- **Outbound traffic is open to any address** on TCP 80 and 443, DNS (53) and
  NTP (123), on all three droplets, for the whole life of the run. Installing
  packages and pulling images needs it. So LOW-DROP can reach far more than the
  HIGH-DROP promotion endpoint, and any droplet can send data anywhere on 443.
  The rules are not narrowed after provisioning.
- **Traffic between the droplets uses their public addresses.** The firewalls
  match on those addresses. The separate VPCs only mean there is no shared
  private network between the three; they do not restrict the public path, and
  are not what keeps one droplet from another.
- **Source addresses are all the firewalls check.** Mutual TLS and the route
  identities are the services', which only a run of `l4.sh` deploys.
- **On each droplet** nothing further is hardened: root accepts the run's SSH
  key, there is no host firewall, and user data, including that droplet's
  private host key, is readable from the metadata service. A run of `l4.sh`
  gives the containers that have a network their host's network, and lets every
  unprivileged process on a drop host listen from port 443 up.
- **One team and one token** can change any of this. HIGH and LOW are not
  administratively separate.
- **Nothing caps cost.** The expiry is a tag; something has to act on it.
- **The longest life** (8 hours) is enforced when droplets are planned, by
  `up.sh` and by preconditions here. Anyone with the token can create or retag
  droplets directly.

## Left behind by design

The environment, run and expiry tags are created along with the droplets and
not managed here (`deploy/digitalocean/leftovers.py` removes an unused run and
expiry tag after a run of `l4.sh`): deleting the shared environment tag in one run would remove it
from another run's droplets and hide them from the reaper. They remain in the
account after a destroy. The region's default VPC, made once by hand, also
stays.
