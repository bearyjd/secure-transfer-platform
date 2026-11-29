# Read by deploy/digitalocean/up.sh to write the run's known_hosts file.

output "ipv4" {
  description = "Public IPv4 address of each droplet."
  value = {
    bench       = digitalocean_droplet.bench.ipv4_address
    "high-drop" = digitalocean_droplet.high_drop.ipv4_address
    "low-drop"  = digitalocean_droplet.low_drop.ipv4_address
  }
}

output "run_tags" {
  description = "Tags every droplet of this run carries."
  value       = local.run_tags
}
