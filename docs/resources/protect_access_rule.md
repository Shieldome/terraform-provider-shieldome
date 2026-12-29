---
page_title: "shieldome_protect_access_rule Resource - shieldome"
description: |-
  One access rule of a Shieldome Protect site.
---

# shieldome_protect_access_rule (Resource)

Allow, block, log or browser-check requests. Conditions (`cond`) combine client IP or IP list, country, network, client type, method, path, host, User-Agent, headers, cookies, query arguments and the TLS fingerprint with AND or OR. Rules are checked in order and the first match wins; a new rule is added at the end.

The `definition` is the same JSON object that `GET /api/v1/sites/{id}/access-rules` returns for the entry,
without its `id`. Shieldome validates it exactly like the dashboard and adds defaults; those defaults
do not show up as a difference, a change made in the dashboard does.

## Example Usage

```terraform
resource "shieldome_protect_access_rule" "example" {
  site_id    = shieldome_protect_site.shop.id
  definition = jsonencode({
    name   = "admin only from the office, never for scripts"
    action = "block"            # allow | block | log | challenge
    cond = {
      match = "all"             # all (AND) | any (OR)
      items = [
        { field = "path", op = "prefix", values = ["/wp-admin"] },
        { match = "any", items = [   # a group, one level
          { field = "ip", op = "in_list", values = [shieldome_protect_tag.office.name], not = true },
          { field = "ua", op = "in_list", values = [shieldome_protect_tag.bad_agents.name] },
          { field = "header", name = "Accept-Language", op = "exists", not = true },
        ] },
      ]
    }
  })
}
```

### Conditions

- `match`: `all` (AND) or `any` (OR) for the items; an item with `items` is a group with its own `match` (one level, no groups inside groups). Up to 20 conditions.
- `field`: `ip`, `country`, `asn`, `bot`, `method`, `path`, `host`, `ua`, `header`, `cookie`, `query`, `ja4`. `header`, `cookie` and `query` take a `name`.
- `op`: `is`, `in_list`, `prefix`, `suffix`, `contains`, `regex`, `exists`. `ip` takes `is` (IPs and CIDR ranges) or `in_list` (an address tag); `country`, `asn`, `bot` and `method` take `is`; text fields take all of them, and `in_list` with a value list (`shieldome_protect_tag` with `values`).
- `values`: any of them matches. `"not": true` turns the condition around; a missing header, cookie or argument never matches, so `not` with `contains` or `exists` matches it. Text comparisons ignore case.

The older fields `tags`, `bots`, `paths`, `except_paths` and `methods` still work and apply together with `cond` (AND); `except_paths` is the way to leave paths out.

## Schema

### Required

- `site_id` (String) Id of the `shieldome_protect_site`. Changing it creates a new entry.
- `definition` (String) The entry as JSON (`jsonencode({ ... })`).

### Read-Only

- `id` (String) `<site id>/<rule id>`.
- `rule_id` (String) Id of the entry on the site.

## Import

```shell
terraform import shieldome_protect_access_rule.example 12/ab12cd
```
