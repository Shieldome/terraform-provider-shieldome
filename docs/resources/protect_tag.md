---
page_title: "shieldome_protect_tag Resource - shieldome"
description: |-
  A tag of the Shieldome Protect account: a named list of IPs, CIDR ranges, networks and countries.
---

# shieldome_protect_tag (Resource)

A named list of IP addresses, CIDR ranges, networks (AS numbers) and countries. Access rules, rate
limits and Traffic rules of the account's sites refer to it by name. Only this account sees and uses
it. A change to a tag that live rules use is published to the proxies at once.

## Example Usage

```terraform
resource "shieldome_protect_tag" "office" {
  name        = "office"
  description = "Office and VPN exits"
  cidrs       = ["198.51.100.7", "203.0.113.0/24"]
  asns        = ["AS64500"]
  countries   = ["RS"]
}
```

## Schema

### Required

- `name` (String) Lowercase letters, digits and `-`, e.g. `office-ips`. Changing it creates a new tag.

### Optional

- `description` (String)
- `cidrs` (Set of String) IP addresses and CIDR ranges.
- `asns` (Set of String) AS numbers, e.g. `64500` or `AS64500`.
- `countries` (Set of String) ISO country codes.

At least one entry is required.

### Read-Only

- `id` (String) Tag id.

## Import

```shell
terraform import shieldome_protect_tag.office 3
```
