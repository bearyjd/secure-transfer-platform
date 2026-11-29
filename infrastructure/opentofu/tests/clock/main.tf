# A test helper: fixes "now" once, so the tests can write expiry times relative
# to it. A time computed inside a test's variables stays unknown during apply.

terraform {
  required_providers {
    digitalocean = {
      source = "digitalocean/digitalocean"
    }
  }
}

resource "terraform_data" "now" {
  input = timestamp()
}

output "in_one_hour" {
  value = timeadd(terraform_data.now.output, "1h")
}

output "in_nine_hours" {
  value = timeadd(terraform_data.now.output, "9h")
}
