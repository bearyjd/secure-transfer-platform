terraform {
  # The version in the pinned container (infrastructure/tofu-image.env).
  required_version = "~> 1.13.0"

  required_providers {
    digitalocean = {
      source  = "digitalocean/digitalocean"
      version = "2.109.0"
    }
  }
}

# No arguments: the provider reads DIGITALOCEAN_TOKEN from the environment.
# There is deliberately no token variable, so no token can end up in a file.
provider "digitalocean" {}
