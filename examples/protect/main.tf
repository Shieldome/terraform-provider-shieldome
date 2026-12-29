terraform {
  required_providers {
    shieldome = { source = "shieldome/shieldome" }
  }
}

# protect_api_key from SHIELDOME_PROTECT_API_KEY (protect.shieldome.com -> Settings -> API keys, role admin)
provider "shieldome" {}

resource "shieldome_protect_site" "shop" {
  domain   = "shop.example.com"
  origin   = "https://203.0.113.10"
  template = "woocommerce"
  settings = jsonencode({
    mode    = "blocking"
    aliases = ["www.shop.example.com"]
  })
}

resource "shieldome_protect_tag" "office" {
  name  = "office"
  cidrs = ["198.51.100.0/24"]
}

resource "shieldome_protect_tag" "bad_agents" {
  name   = "bad-agents"
  values = ["*sqlmap*", "python-requests/*"]
}

resource "shieldome_protect_access_rule" "admin" {
  site_id = shieldome_protect_site.shop.id
  definition = jsonencode({
    name   = "admin only from the office"
    action = "block"
    cond = {
      match = "all"
      items = [
        { field = "path", op = "prefix", values = ["/wp-admin"] },
        { match = "any", items = [
          { field = "ip", op = "in_list", values = [shieldome_protect_tag.office.name], not = true },
          { field = "ua", op = "in_list", values = [shieldome_protect_tag.bad_agents.name] },
        ] },
      ]
    }
  })
}

resource "shieldome_protect_rate_limit" "login" {
  site_id = shieldome_protect_site.shop.id
  definition = jsonencode({
    name     = "login"
    action   = "block"
    events   = 10
    window_s = 60
    key      = ["ip"]
    paths    = ["/wp-login.php"]
    methods  = ["POST"]
  })
}
