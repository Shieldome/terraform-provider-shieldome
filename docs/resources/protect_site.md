---
page_title: "shieldome_protect_site Resource - shieldome"
description: |-
  A website protected by Shieldome Protect.
---

# shieldome_protect_site (Resource)

A website protected by Shieldome Protect: WAF, rate limits, bot protection and edge cache in front of
your origin. A new site starts in Detection mode (nothing is blocked). It reaches the proxies once its
domain ownership is verified (DNS tab in the dashboard) and its configuration is applied.

Destroying the resource deletes the site from Shieldome Protect. Point DNS away from Shieldome first,
or the site stops working.

## Example Usage

```terraform
resource "shieldome_protect_site" "shop" {
  domain   = "shop.example.com"
  origin   = "https://203.0.113.10"
  template = "woocommerce"
  settings = jsonencode({
    mode    = "blocking"
    aliases = ["www.shop.example.com"]
    cache   = { static_ttl_m = 30 }
    tls     = { hsts = true, min_version = "1.2" }

    # WordPress and WooCommerce hardening
    decoys           = { enabled = true, ban_h = 24 }
    wp_hardening     = { enabled = true, xmlrpc = true, users = true, uploads_php = true, files = true, cron = false }
    form_protect     = { enabled = true, paths = ["/contact"] }
    session_bind     = { enabled = true, cookie = "wordpress_logged_in_", action = "log" }
    response_inspect = { enabled = true, paths = ["/"], action = "log", mask_cards = true, mask_secrets = true }
  })
}
```

## Schema

### Required

- `domain` (String) Main hostname, e.g. `shop.example.com`. Changing it creates a new site.
- `origin` (String) Origin server URL, e.g. `https://203.0.113.10`.

### Optional

- `template` (String) Platform template for a new site (`generic`, `wordpress`, `woocommerce`, ... as in the
  dashboard). Changing it creates a new site.
- `settings` (String) Site settings as JSON. Keys: `mode`, `paranoia`, `app_stack`, `origins_extra`,
  `origin_lb`, `health`, `aliases`, `exclusions`, `bots`, `api_paths`, `real_ip`, `tls` (`hsts`,
  `min_version`, `http_redirect`), `mtls` (`mode`, `paths`), `waf_plugins`, `waf_static`, `log_body`,
  `log_body_all`, `log_body_paths`, `cache` (`enabled`, `static_ttl_m`, `before_waf`, `anon_ttl_s`),
  `compress`, `server_timing`, `ports`, `general`, `pages`, `api_schema`, `client_side`,
  `response_inspect` (`enabled`, `paths`, `action`, `mask_cards`, `mask_secrets`), `graphql`,
  `auto_mitigate`, `decoys` (`enabled`, `paths`, `ban_h`), `wp_hardening` (`enabled`, `xmlrpc`, `users`,
  `uploads_php`, `files`, `cron`), `form_protect` (`enabled`, `paths`), `session_bind` (`enabled`, `cookie`,
  `action`), `waiting_room`, `jwt`. The values are the same as in
  `GET /api/v1/sites/{id}`. Keys left out keep their current value; removing a key from `settings` does
  not reset it. A value changed in the dashboard shows up as a difference in the next plan.

### Read-Only

- `id` (String) Site id.
- `verified` (Boolean) Domain ownership is verified.
- `applied_version` (Number) Configuration version live on the site (0 before the first apply).

## Import

```shell
terraform import shieldome_protect_site.shop 12
```

An import does not know which `settings` keys your configuration manages, so the first plan after it shows
`settings` as added. Applying it sends the same values and does not create a new configuration version.

