---
page_title: "shieldome_protect_tag Resource - shieldome"
description: |-
  A tag of the Shieldome Protect account: a named list of IPs, CIDR ranges, networks and countries, or of values.
---

# shieldome_protect_tag (Resource)

A named list of IP addresses, CIDR ranges, networks (AS numbers) and countries, or a value list
(`values`: User-Agents, paths, header or cookie values, JA4 fingerprints). Access rules, rate limits and
Traffic rules of the account's sites refer to it by name. Only this account sees and uses it. A change to
a tag that live rules use is published to the proxies at once.

## Example Usage

```terraform
resource "shieldome_protect_tag" "office" {
  name        = "office"
  description = "Office and VPN exits"
  cidrs       = ["198.51.100.7", "203.0.113.0/24"]
  asns        = ["AS64500"]
  countries   = ["RS"]
}

resource "shieldome_protect_tag" "bad_agents" {
  name   = "bad-agents"
  values = ["*sqlmap*", "python-requests/*", "curl/*"]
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
- `values` (Set of String) A value list instead of addresses. A value matches exactly; `*` at the start or
  the end matches any text there (`curl/*`, `*.bak`, `*sqlmap*`); case does not matter. Use it in a
  condition with `op = "in_list"` on a text field, for example `{ field = "ua", op = "in_list", values = ["bad-agents"] }`.
  Cannot be combined with `cidrs`, `asns` or `countries`; a tag can switch between the two kinds only while no rule uses it
  (remove it from the rules in one apply, change its kind in the next).

At least one entry is required.

### Read-Only

- `id` (String) Tag id.

## Import

```shell
terraform import shieldome_protect_tag.office 3
```
