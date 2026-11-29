# Three droplets for one run of the virtual test environment: a bench host,
# and two empty hosts standing where HIGH-DROP and LOW-DROP will run. Each has
# its own VPC and its own firewall. See ../README.md for what is and is not
# restricted.

locals {
  name = "${var.environment}-${var.run_id}"

  # The longest life up.sh may ask for. Keep equal to MAX_TTL_SECONDS in
  # deploy/digitalocean/lib.sh.
  max_ttl = "8h"

  image = "ubuntu-24-04-x64"
  nodes = toset(["bench", "high-drop", "low-drop"])

  # Created by DigitalOcean with the droplet. Not managed as resources: the
  # environment tag is shared by every run, and deleting it in one run would
  # strip it from the droplets of another, hiding them from the reaper.
  run_tags = [
    "stp-env:${var.environment}",
    "stp-run:${var.run_id}",
    "stp-expires:${formatdate("YYYYMMDD'T'hhmmss'Z'", var.expires_at)}",
  ]

  # Outbound traffic. Not limited to the architecture's paths: installing
  # packages and pulling images needs these to any address. DigitalOcean
  # blocks all outbound traffic that no rule allows.
  provisioning_egress = {
    http    = { protocol = "tcp", port = "80" }
    https   = { protocol = "tcp", port = "443" }
    dns-udp = { protocol = "udp", port = "53" }
    dns-tcp = { protocol = "tcp", port = "53" }
    ntp     = { protocol = "udp", port = "123" }
  }
  anywhere = ["0.0.0.0/0", "::/0"]

  # cloud-init: password logins off, and the SSH host key generated for this
  # run installed in place of any the image would make.
  base_config = {
    for node in local.nodes : node => {
      ssh_pwauth     = false
      ssh_deletekeys = true
      ssh_keys = {
        ed25519_private = var.host_keys[node].private
        ed25519_public  = var.host_keys[node].public
      }
    }
  }

  # The bench runs under rootless podman, so it needs an unprivileged user.
  bench_config = {
    users = [
      "default",
      {
        name                = "bench"
        shell               = "/bin/bash"
        lock_passwd         = true
        ssh_authorized_keys = [trimspace(var.ssh_public_key)]
      },
    ]
    package_update = true
    # netavark calls iptables to set up the bench's internal network.
    packages = [
      "podman", "uidmap", "slirp4netns", "passt", "netavark", "aardvark-dns", "iptables",
    ]
    runcmd = [["loginctl", "enable-linger", "bench"]]
  }

  user_data = {
    bench       = "#cloud-config\n${yamlencode(merge(local.base_config["bench"], local.bench_config))}"
    "high-drop" = "#cloud-config\n${yamlencode(local.base_config["high-drop"])}"
    "low-drop"  = "#cloud-config\n${yamlencode(local.base_config["low-drop"])}"
  }
}

# Fails the plan, before anything is created, if the region has no default VPC.
# DigitalOcean makes the first VPC in a region its default, and a default VPC
# cannot be deleted, so a run must never create the first one.
data "digitalocean_vpc" "region_default" {
  region = var.region
}

resource "digitalocean_vpc" "bench" {
  name   = "${local.name}-bench"
  region = var.region

  lifecycle {
    precondition {
      condition     = data.digitalocean_vpc.region_default.default
      error_message = "The region needs a default VPC before the first run; see deploy/digitalocean/README.md."
    }
  }
}

resource "digitalocean_vpc" "high_drop" {
  name   = "${local.name}-high-drop"
  region = var.region

  lifecycle {
    precondition {
      condition     = data.digitalocean_vpc.region_default.default
      error_message = "The region needs a default VPC before the first run; see deploy/digitalocean/README.md."
    }
  }
}

resource "digitalocean_vpc" "low_drop" {
  name   = "${local.name}-low-drop"
  region = var.region

  lifecycle {
    precondition {
      condition     = data.digitalocean_vpc.region_default.default
      error_message = "The region needs a default VPC before the first run; see deploy/digitalocean/README.md."
    }
  }
}

resource "digitalocean_ssh_key" "run" {
  name       = local.name
  public_key = trimspace(var.ssh_public_key)
}

# One tag per droplet of this run; each firewall applies to its tag, so the
# firewall exists before the droplet that it covers.
resource "digitalocean_tag" "node" {
  for_each = local.nodes
  name     = "stp-node:${local.name}-${each.key}"
}

# -- bench: SSH from the operator, nothing else inbound ----------------------

resource "digitalocean_firewall" "bench" {
  name = "${local.name}-bench"
  tags = [digitalocean_tag.node["bench"].name]

  inbound_rule {
    protocol         = "tcp"
    port_range       = "22"
    source_addresses = [var.operator_cidr]
  }

  dynamic "outbound_rule" {
    for_each = local.provisioning_egress
    content {
      protocol              = outbound_rule.value.protocol
      port_range            = outbound_rule.value.port
      destination_addresses = local.anywhere
    }
  }
}

resource "digitalocean_droplet" "bench" {
  name              = "${local.name}-bench"
  region            = var.region
  size              = "s-8vcpu-16gb"
  image             = local.image
  vpc_uuid          = digitalocean_vpc.bench.id
  ssh_keys          = [digitalocean_ssh_key.run.fingerprint]
  tags              = concat(local.run_tags, [digitalocean_tag.node["bench"].name])
  user_data         = local.user_data["bench"]
  backups           = false
  monitoring        = false
  ipv6              = false
  droplet_agent     = false
  graceful_shutdown = false

  depends_on = [digitalocean_firewall.bench]

  lifecycle {
    precondition {
      condition     = timecmp(var.expires_at, plantimestamp()) > 0
      error_message = "expires_at is not in the future."
    }
    precondition {
      condition     = timecmp(var.expires_at, timeadd(plantimestamp(), local.max_ttl)) <= 0
      error_message = "expires_at is further away than the longest allowed life of ${local.max_ttl}."
    }
  }
}

# -- LOW-DROP: SSH from the operator, 443 from the bench ---------------------

resource "digitalocean_firewall" "low_drop" {
  name = "${local.name}-low-drop"
  tags = [digitalocean_tag.node["low-drop"].name]

  inbound_rule {
    protocol         = "tcp"
    port_range       = "22"
    source_addresses = [var.operator_cidr]
  }

  inbound_rule {
    protocol         = "tcp"
    port_range       = "443"
    source_addresses = ["${digitalocean_droplet.bench.ipv4_address}/32"]
  }

  dynamic "outbound_rule" {
    for_each = local.provisioning_egress
    content {
      protocol              = outbound_rule.value.protocol
      port_range            = outbound_rule.value.port
      destination_addresses = local.anywhere
    }
  }
}

resource "digitalocean_droplet" "low_drop" {
  name              = "${local.name}-low-drop"
  region            = var.region
  size              = "s-2vcpu-4gb"
  image             = local.image
  vpc_uuid          = digitalocean_vpc.low_drop.id
  ssh_keys          = [digitalocean_ssh_key.run.fingerprint]
  tags              = concat(local.run_tags, [digitalocean_tag.node["low-drop"].name])
  user_data         = local.user_data["low-drop"]
  backups           = false
  monitoring        = false
  ipv6              = false
  droplet_agent     = false
  graceful_shutdown = false

  depends_on = [digitalocean_firewall.low_drop]

  lifecycle {
    precondition {
      condition     = timecmp(var.expires_at, plantimestamp()) > 0
      error_message = "expires_at is not in the future."
    }
    precondition {
      condition     = timecmp(var.expires_at, timeadd(plantimestamp(), local.max_ttl)) <= 0
      error_message = "expires_at is further away than the longest allowed life of ${local.max_ttl}."
    }
  }
}

# -- HIGH-DROP: SSH from the operator, 443 from the bench and LOW-DROP -------

resource "digitalocean_firewall" "high_drop" {
  name = "${local.name}-high-drop"
  tags = [digitalocean_tag.node["high-drop"].name]

  inbound_rule {
    protocol         = "tcp"
    port_range       = "22"
    source_addresses = [var.operator_cidr]
  }

  inbound_rule {
    protocol   = "tcp"
    port_range = "443"
    source_addresses = [
      "${digitalocean_droplet.bench.ipv4_address}/32",
      "${digitalocean_droplet.low_drop.ipv4_address}/32",
    ]
  }

  dynamic "outbound_rule" {
    for_each = local.provisioning_egress
    content {
      protocol              = outbound_rule.value.protocol
      port_range            = outbound_rule.value.port
      destination_addresses = local.anywhere
    }
  }
}

resource "digitalocean_droplet" "high_drop" {
  name              = "${local.name}-high-drop"
  region            = var.region
  size              = "s-2vcpu-4gb"
  image             = local.image
  vpc_uuid          = digitalocean_vpc.high_drop.id
  ssh_keys          = [digitalocean_ssh_key.run.fingerprint]
  tags              = concat(local.run_tags, [digitalocean_tag.node["high-drop"].name])
  user_data         = local.user_data["high-drop"]
  backups           = false
  monitoring        = false
  ipv6              = false
  droplet_agent     = false
  graceful_shutdown = false

  depends_on = [digitalocean_firewall.high_drop]

  lifecycle {
    precondition {
      condition     = timecmp(var.expires_at, plantimestamp()) > 0
      error_message = "expires_at is not in the future."
    }
    precondition {
      condition     = timecmp(var.expires_at, timeadd(plantimestamp(), local.max_ttl)) <= 0
      error_message = "expires_at is further away than the longest allowed life of ${local.max_ttl}."
    }
  }
}
