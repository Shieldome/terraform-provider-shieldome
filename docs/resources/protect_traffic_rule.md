---
page_title: "shieldome_protect_traffic_rule Resource - shieldome"
description: |-
  One traffic rule of a Shieldome Protect site.
---

# shieldome_protect_traffic_rule (Resource)

Redirects, direct responses, rewrites, request and response headers, Cache-Control and a second origin, with optional conditions: `cond`, the same as in [access rules](protect_access_rule.md#conditions) (AND/OR, groups, lists), and `when` for the client certificate (and the older fields).

The `definition` is the same JSON object that `GET /api/v1/sites/{id}/traffic-rules` returns for the entry,
without its `id`. Shieldome validates it exactly like the dashboard and adds defaults; those defaults
do not show up as a difference, a change made in the dashboard does.

## Example Usage

```terraform
resource "shieldome_protect_traffic_rule" "example" {
  site_id    = shieldome_protect_site.shop.id
  definition = jsonencode({
    name   = "no framing"
    type   = "resp_header"      # redirect | respond | rewrite | origin | req_header | resp_header | cache
    op     = "set"
    header = "X-Frame-Options"
    value  = "DENY"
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
terraform import shieldome_protect_traffic_rule.example 12/ab12cd
```
