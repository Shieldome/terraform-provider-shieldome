---
page_title: "shieldome_protect_rate_limit Resource - shieldome"
description: |-
  One rate limit of a Shieldome Protect site.
---

# shieldome_protect_rate_limit (Resource)

Limit requests per key (IP, network, country, path, header, cookie or query parameter) in a time window and answer with 429, a browser check or a ban.

The `definition` is the same JSON object that `GET /api/v1/sites/{id}/rate-limits` returns for the entry,
without its `id`. Shieldome validates it exactly like the dashboard and adds defaults; those defaults
do not show up as a difference, a change made in the dashboard does.

## Example Usage

```terraform
resource "shieldome_protect_rate_limit" "example" {
  site_id    = shieldome_protect_site.shop.id
  definition = jsonencode({
    name     = "login"
    action   = "block"          # block (429) | challenge | ban | log
    events   = 10
    window_s = 60
    key      = ["ip"]
    paths    = ["/wp-login.php"]
    methods  = ["POST"]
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
terraform import shieldome_protect_rate_limit.example 12/ab12cd
```
