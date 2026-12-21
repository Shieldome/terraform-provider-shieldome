---
page_title: "shieldome_protect_access_rule Resource - shieldome"
description: |-
  One access rule of a Shieldome Protect site.
---

# shieldome_protect_access_rule (Resource)

Allow, block, log or browser-check requests by tag (IP, network, country), bot class, path and method. Rules are checked in order and the first match wins; a new rule is added at the end.

The `definition` is the same JSON object that `GET /api/v1/sites/{id}/access-rules` returns for the entry,
without its `id`. Shieldome validates it exactly like the dashboard and adds defaults; those defaults
do not show up as a difference, a change made in the dashboard does.

## Example Usage

```terraform
resource "shieldome_protect_access_rule" "example" {
  site_id    = shieldome_protect_site.shop.id
  definition = jsonencode({
    name   = "admin only from the office"
    action = "block"            # allow | block | log | challenge
    paths  = ["/wp-admin"]
    tags   = [shieldome_protect_tag.office.name]
  })
}
```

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
