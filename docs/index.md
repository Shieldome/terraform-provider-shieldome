---
page_title: "Shieldome Provider"
description: |-
  Manage Shieldome Scan (authorized sites, verification, scheduled scans, scan profiles, scan results) and Shieldome Protect (WAF sites, access rules, rate limits, Traffic rules, tags).
---

# Shieldome Provider

Manage [Shieldome](https://shieldome.com) as code: Shieldome Scan (web vulnerability scanning) and
Shieldome Protect (WAF, rate limits and bot protection in front of your website).

## Example Usage

```terraform
provider "shieldome" {
  # api_key from SHIELDOME_API_KEY (Shieldome Scan)
  # protect_api_key from SHIELDOME_PROTECT_API_KEY (Shieldome Protect)
}
```

## Authentication

Create an API key in the Shieldome app (Account -> API Keys) and pass it as `api_key` or in the
`SHIELDOME_API_KEY` environment variable. The key acts as your account: keep it in a secret store.

For Shieldome Protect, create a key with the **admin** role on protect.shieldome.com (Settings -> API keys)
and pass it as `protect_api_key` or `SHIELDOME_PROTECT_API_KEY`. Every change made with it is in the
account's audit log under the key's name. You need only the key of the product you manage.

## Shieldome Protect: draft and apply

Changes to a Protect site go to its draft, as in the dashboard. By default (`protect_auto_apply = true`)
each change is applied and published to the proxies in the same call. With `protect_auto_apply = false`
the draft collects the changes and you apply it in the dashboard (History tab). A site reaches the
proxies only after its domain ownership is verified on the DNS tab; until then Terraform shows a warning.

## Schema

### Optional

- `api_key` (String, Sensitive) Shieldome Scan API key. Defaults to `SHIELDOME_API_KEY`.
- `protect_api_key` (String, Sensitive) Shieldome Protect API key. Defaults to `SHIELDOME_PROTECT_API_KEY`.
- `protect_base_url` (String) Defaults to `SHIELDOME_PROTECT_BASE_URL`, then `https://protect.shieldome.com`.
- `protect_auto_apply` (Boolean) Apply and publish each Protect change right away. Default `true`.
- `base_url` (String) API base URL. Defaults to `SHIELDOME_BASE_URL`, then `https://app.shieldome.com`
  (set it for a self-hosted installation).
