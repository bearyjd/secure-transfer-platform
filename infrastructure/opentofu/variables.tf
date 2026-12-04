# Every value is supplied per run by deploy/digitalocean/up.sh. Only the
# environment name and region have defaults; nothing secret does.

variable "environment" {
  description = "Environment name. Droplets are tagged stp-env:<name>, and the reaper acts on that tag."
  type        = string
  default     = "stp-vtest"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,22}[a-z0-9]$", var.environment))
    error_message = "environment must be 3 to 24 lower-case letters, digits and dashes, starting with a letter."
  }
}

variable "run_id" {
  description = "Identifier of this run, unique among runs."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{8}$", var.run_id))
    error_message = "run_id must be 8 lower-case hexadecimal characters."
  }
}

variable "region" {
  description = "DigitalOcean region slug. It must already have a default VPC."
  type        = string
  default     = "nyc3"

  validation {
    condition     = can(regex("^[a-z]{3}[0-9]$", var.region))
    error_message = "region must be a region slug such as nyc3."
  }
}

# The window (in the future, at most local.max_ttl away) is checked by the
# droplets' preconditions, not here: a variable validation would also run on
# destroy, and an expired environment must still be destroyable.
variable "expires_at" {
  description = "When the reaper may delete the droplets, as YYYY-MM-DDTHH:MM:SSZ."
  type        = string

  validation {
    condition = (
      can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$", var.expires_at)) &&
      can(formatdate("YYYY", var.expires_at))
    )
    error_message = "expires_at must be a real UTC time written YYYY-MM-DDTHH:MM:SSZ."
  }
}

variable "operator_cidr" {
  description = "The only IPv4 range allowed to reach SSH. /24 or narrower."
  type        = string

  validation {
    condition     = !contains(["0.0.0.0/0", "::/0"], var.operator_cidr)
    error_message = "operator_cidr must not be 0.0.0.0/0 or ::/0."
  }

  validation {
    condition = (
      can(regex("^([0-9]{1,3}[.]){3}[0-9]{1,3}/[0-9]{1,2}$", var.operator_cidr)) &&
      can(cidrhost(var.operator_cidr, 0)) &&
      try(tonumber(split("/", var.operator_cidr)[1]) >= 24, false)
    )
    error_message = "operator_cidr must be an IPv4 CIDR with a prefix of /24 to /32; your own address followed by /32 is the usual value."
  }
}

# The first slice's bench runs on the default. An L4 run (l4.sh) asks for
# Debian 13, whose podman is new enough for deploy/podman.
variable "image" {
  description = "Image of the three droplets."
  type        = string
  default     = "ubuntu-24-04-x64"

  validation {
    condition     = contains(["ubuntu-24-04-x64", "debian-13-x64"], var.image)
    error_message = "image must be ubuntu-24-04-x64 or debian-13-x64."
  }
}

variable "ssh_public_key" {
  description = "Public half of the SSH key generated for this run."
  type        = string

  validation {
    condition     = can(regex("^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [^\n]*)?\n?$", var.ssh_public_key))
    error_message = "ssh_public_key must be one ssh-ed25519 public key."
  }
}

variable "host_keys" {
  description = "SSH host key pair generated for this run, per droplet (bench, high-drop, low-drop), so host keys are known before first contact."
  type = map(object({
    private = string
    public  = string
  }))
  sensitive = true

  validation {
    condition     = toset(keys(var.host_keys)) == toset(["bench", "high-drop", "low-drop"])
    error_message = "host_keys must have exactly the entries bench, high-drop and low-drop."
  }

  validation {
    condition = alltrue([
      for k in values(var.host_keys) :
      startswith(k.public, "ssh-ed25519 ") && length(k.private) > 0
    ])
    error_message = "every host key needs a private part and an ssh-ed25519 public part."
  }
}
