# Run with infrastructure/check.sh. The provider is mocked: no token is used,
# nothing is contacted and nothing is created. This shows what the definition
# asks for, not what DigitalOcean does with it.

mock_provider "digitalocean" {
  mock_data "digitalocean_vpc" {
    defaults = {
      default = true
    }
  }
}

variables {
  run_id         = "0a1b2c3d"
  expires_at     = run.clock.in_one_hour
  operator_cidr  = "203.0.113.7/32"
  ssh_public_key = "ssh-ed25519 AAAAplaceholder operator"
  host_keys = {
    bench       = { private = "placeholder-not-a-key-bench", public = "ssh-ed25519 AAAAbench" }
    "high-drop" = { private = "placeholder-not-a-key-high", public = "ssh-ed25519 AAAAhigh" }
    "low-drop"  = { private = "placeholder-not-a-key-low", public = "ssh-ed25519 AAAAlow" }
  }
}

run "clock" {
  module {
    source = "./tests/clock"
  }
}

run "three_droplets_as_designed" {
  command = apply

  # Distinct documentation addresses, so firewall sources can be told apart.
  override_resource {
    target = digitalocean_droplet.bench
    values = { ipv4_address = "198.51.100.10" }
  }
  override_resource {
    target = digitalocean_droplet.high_drop
    values = { ipv4_address = "198.51.100.20" }
  }
  override_resource {
    target = digitalocean_droplet.low_drop
    values = { ipv4_address = "198.51.100.30" }
  }
  # The mock gives every resource of a type the same id; keep the VPCs apart.
  override_resource {
    target = digitalocean_vpc.bench
    values = { id = "vpc-bench" }
  }
  override_resource {
    target = digitalocean_vpc.high_drop
    values = { id = "vpc-high-drop" }
  }
  override_resource {
    target = digitalocean_vpc.low_drop
    values = { id = "vpc-low-drop" }
  }

  assert {
    condition = (
      digitalocean_droplet.bench.size == "s-8vcpu-16gb" &&
      digitalocean_droplet.high_drop.size == "s-2vcpu-4gb" &&
      digitalocean_droplet.low_drop.size == "s-2vcpu-4gb"
    )
    error_message = "droplet sizes differ from the priced ones"
  }

  assert {
    condition = alltrue([
      for d in [digitalocean_droplet.bench, digitalocean_droplet.high_drop, digitalocean_droplet.low_drop] :
      d.image == "ubuntu-24-04-x64" && d.backups == false
    ])
    error_message = "every droplet is Ubuntu 24.04 without backups"
  }

  assert {
    condition = alltrue([
      for d in [digitalocean_droplet.bench, digitalocean_droplet.high_drop, digitalocean_droplet.low_drop] :
      contains(d.tags, "stp-env:stp-vtest") &&
      contains(d.tags, "stp-run:0a1b2c3d") &&
      contains(d.tags, "stp-expires:${formatdate("YYYYMMDD'T'hhmmss'Z'", var.expires_at)}")
    ])
    error_message = "every droplet carries the environment, run and expiry tags"
  }

  assert {
    condition = alltrue([
      for t in output.run_tags : can(regex("^[A-Za-z0-9_:-]{1,255}$", t))
    ])
    error_message = "tags use only the characters DigitalOcean allows"
  }

  assert {
    condition = alltrue([
      for t in output.run_tags :
      !startswith(t, "stp-expires:") || can(regex("^stp-expires:[0-9]{8}T[0-9]{6}Z$", t))
    ])
    error_message = "the expiry tag has the form the reaper parses"
  }

  # Each droplet in its own VPC.
  assert {
    condition = (
      digitalocean_droplet.bench.vpc_uuid == digitalocean_vpc.bench.id &&
      digitalocean_droplet.high_drop.vpc_uuid == digitalocean_vpc.high_drop.id &&
      digitalocean_droplet.low_drop.vpc_uuid == digitalocean_vpc.low_drop.id &&
      digitalocean_droplet.bench.vpc_uuid == "vpc-bench" &&
      digitalocean_droplet.high_drop.vpc_uuid == "vpc-high-drop" &&
      digitalocean_droplet.low_drop.vpc_uuid == "vpc-low-drop"
    )
    error_message = "each droplet is in a VPC of its own"
  }

  # Each droplet covered by its own firewall, through a tag of its own.
  assert {
    condition = (
      length(distinct([for t in digitalocean_tag.node : t.name])) == 3 &&
      digitalocean_firewall.bench.tags == toset([digitalocean_tag.node["bench"].name]) &&
      digitalocean_firewall.high_drop.tags == toset([digitalocean_tag.node["high-drop"].name]) &&
      digitalocean_firewall.low_drop.tags == toset([digitalocean_tag.node["low-drop"].name]) &&
      contains(digitalocean_droplet.bench.tags, digitalocean_tag.node["bench"].name) &&
      contains(digitalocean_droplet.high_drop.tags, digitalocean_tag.node["high-drop"].name) &&
      contains(digitalocean_droplet.low_drop.tags, digitalocean_tag.node["low-drop"].name) &&
      !contains(digitalocean_droplet.bench.tags, digitalocean_tag.node["high-drop"].name) &&
      !contains(digitalocean_droplet.bench.tags, digitalocean_tag.node["low-drop"].name) &&
      !contains(digitalocean_droplet.high_drop.tags, digitalocean_tag.node["bench"].name) &&
      !contains(digitalocean_droplet.high_drop.tags, digitalocean_tag.node["low-drop"].name) &&
      !contains(digitalocean_droplet.low_drop.tags, digitalocean_tag.node["bench"].name) &&
      !contains(digitalocean_droplet.low_drop.tags, digitalocean_tag.node["high-drop"].name)
    )
    error_message = "each firewall applies to exactly one droplet of the run"
  }

  # A firewall also covers any droplet it names by id: none does.
  assert {
    condition = alltrue([
      for f in [digitalocean_firewall.bench, digitalocean_firewall.high_drop, digitalocean_firewall.low_drop] :
      try(length(f.droplet_ids), 0) == 0
    ])
    error_message = "a firewall is attached to a droplet by id"
  }

  # The complete inbound rule sets. Anything added shows up here.
  assert {
    condition = toset([
      for r in digitalocean_firewall.bench.inbound_rule :
      "${r.protocol}/${r.port_range} ${join(",", sort(tolist(r.source_addresses)))}"
    ]) == toset(["tcp/22 203.0.113.7/32"])
    error_message = "bench accepts SSH from the operator and nothing else"
  }

  assert {
    condition = toset([
      for r in digitalocean_firewall.high_drop.inbound_rule :
      "${r.protocol}/${r.port_range} ${join(",", sort(tolist(r.source_addresses)))}"
      ]) == toset([
      "tcp/22 203.0.113.7/32",
      "tcp/443 198.51.100.10/32,198.51.100.30/32",
    ])
    error_message = "HIGH-DROP accepts 443 only from bench and LOW-DROP, and SSH only from the operator"
  }

  assert {
    condition = toset([
      for r in digitalocean_firewall.low_drop.inbound_rule :
      "${r.protocol}/${r.port_range} ${join(",", sort(tolist(r.source_addresses)))}"
      ]) == toset([
      "tcp/22 203.0.113.7/32",
      "tcp/443 198.51.100.10/32",
    ])
    error_message = "LOW-DROP accepts 443 only from bench, and SSH only from the operator"
  }

  # No inbound source other than listed addresses.
  assert {
    condition = alltrue(flatten([
      for f in [digitalocean_firewall.bench, digitalocean_firewall.high_drop, digitalocean_firewall.low_drop] : [
        for r in f.inbound_rule : [
          try(length(r.source_tags), 0) == 0,
          try(length(r.source_droplet_ids), 0) == 0,
          try(length(r.source_load_balancer_uids), 0) == 0,
          try(length(r.source_kubernetes_ids), 0) == 0,
        ]
      ]
    ]))
    error_message = "inbound rules name sources by address only"
  }

  # Outbound is open for provisioning, and no further than that list.
  assert {
    condition = alltrue([
      for f in [digitalocean_firewall.bench, digitalocean_firewall.high_drop, digitalocean_firewall.low_drop] :
      toset([for r in f.outbound_rule : "${r.protocol}/${r.port_range}"]) ==
      toset(["tcp/80", "tcp/443", "udp/53", "tcp/53", "udp/123"])
    ])
    error_message = "outbound rules differ from the documented provisioning list"
  }

  assert {
    condition = (
      yamldecode(digitalocean_droplet.bench.user_data).ssh_keys.ed25519_public == "ssh-ed25519 AAAAbench" &&
      yamldecode(digitalocean_droplet.high_drop.user_data).ssh_keys.ed25519_public == "ssh-ed25519 AAAAhigh" &&
      yamldecode(digitalocean_droplet.low_drop.user_data).ssh_keys.ed25519_public == "ssh-ed25519 AAAAlow"
    )
    error_message = "each droplet is given its own host key"
  }

  assert {
    condition = alltrue([
      for d in [digitalocean_droplet.bench, digitalocean_droplet.high_drop, digitalocean_droplet.low_drop] :
      startswith(d.user_data, "#cloud-config\n") && yamldecode(d.user_data).ssh_pwauth == false
    ])
    error_message = "user data is cloud-config with password logins off"
  }

  assert {
    condition = (
      yamldecode(digitalocean_droplet.bench.user_data).users[1].name == "bench" &&
      contains(yamldecode(digitalocean_droplet.bench.user_data).packages, "podman") &&
      !can(yamldecode(digitalocean_droplet.high_drop.user_data).users) &&
      !can(yamldecode(digitalocean_droplet.low_drop.user_data).packages)
    )
    error_message = "only the bench gets the unprivileged user and packages"
  }
}

# -- operator_cidr ------------------------------------------------------------

run "debian_for_an_l4_run" {
  command = plan

  variables {
    image = "debian-13-x64"
  }

  assert {
    condition = alltrue([
      for d in [digitalocean_droplet.bench, digitalocean_droplet.high_drop, digitalocean_droplet.low_drop] :
      d.image == "debian-13-x64"
    ])
    error_message = "every droplet takes the image asked for"
  }
}

run "refuses_another_image" {
  command = plan

  variables {
    image = "fedora-42-x64"
  }

  expect_failures = [var.image]
}

run "narrow_range_accepted" {
  command = plan
  variables { operator_cidr = "203.0.113.0/24" }
}

run "refuses_any_ipv4" {
  command = plan
  variables { operator_cidr = "0.0.0.0/0" }
  expect_failures = [var.operator_cidr]
}

run "refuses_any_ipv6" {
  command = plan
  variables { operator_cidr = "::/0" }
  expect_failures = [var.operator_cidr]
}

run "refuses_zero_prefix_on_an_address" {
  command = plan
  variables { operator_cidr = "203.0.113.7/0" }
  expect_failures = [var.operator_cidr]
}

run "refuses_half_the_internet" {
  command = plan
  variables { operator_cidr = "128.0.0.0/1" }
  expect_failures = [var.operator_cidr]
}

run "refuses_wider_than_24" {
  command = plan
  variables { operator_cidr = "203.0.113.0/23" }
  expect_failures = [var.operator_cidr]
}

run "refuses_address_without_prefix" {
  command = plan
  variables { operator_cidr = "203.0.113.7" }
  expect_failures = [var.operator_cidr]
}

run "refuses_impossible_address" {
  command = plan
  variables { operator_cidr = "999.0.113.7/32" }
  expect_failures = [var.operator_cidr]
}

run "refuses_impossible_prefix" {
  command = plan
  variables { operator_cidr = "203.0.113.7/33" }
  expect_failures = [var.operator_cidr]
}

run "refuses_ipv6_range" {
  command = plan
  variables { operator_cidr = "2001:db8::1/128" }
  expect_failures = [var.operator_cidr]
}

run "refuses_two_ranges" {
  command = plan
  variables { operator_cidr = "203.0.113.7/32,0.0.0.0/0" }
  expect_failures = [var.operator_cidr]
}

run "refuses_empty_range" {
  command = plan
  variables { operator_cidr = "" }
  expect_failures = [var.operator_cidr]
}

# -- other inputs -------------------------------------------------------------

run "refuses_bad_environment" {
  command = plan
  variables { environment = "Prod Environment" }
  expect_failures = [var.environment]
}

run "refuses_bad_run_id" {
  command = plan
  variables { run_id = "../x" }
  expect_failures = [var.run_id]
}

run "refuses_bad_region" {
  command = plan
  variables { region = "anywhere" }
  expect_failures = [var.region]
}

run "refuses_other_key_types" {
  command = plan
  variables { ssh_public_key = "ssh-rsa AAAAplaceholder" }
  expect_failures = [var.ssh_public_key]
}

run "refuses_missing_host_key" {
  command = plan
  variables {
    host_keys = {
      bench = { private = "placeholder-not-a-key-bench", public = "ssh-ed25519 AAAAbench" }
    }
  }
  expect_failures = [var.host_keys]
}

run "refuses_malformed_expiry" {
  command = plan
  variables { expires_at = "tomorrow" }
  expect_failures = [var.expires_at]
}

run "refuses_impossible_date" {
  command = plan
  variables { expires_at = "2030-13-45T00:00:00Z" }
  expect_failures = [var.expires_at]
}

run "refuses_expiry_in_the_past" {
  command = plan
  variables { expires_at = "2020-01-01T00:00:00Z" }
  expect_failures = [digitalocean_droplet.bench]
}

run "refuses_expiry_beyond_the_longest_life" {
  command = plan
  variables { expires_at = run.clock.in_nine_hours }
  expect_failures = [digitalocean_droplet.bench]
}

run "refuses_region_without_default_vpc" {
  command = plan
  override_data {
    target = data.digitalocean_vpc.region_default
    values = { default = false }
  }
  expect_failures = [
    digitalocean_vpc.bench,
    digitalocean_vpc.high_drop,
    digitalocean_vpc.low_drop,
  ]
}
