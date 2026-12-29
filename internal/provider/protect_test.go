package provider

import (
	"encoding/json"
	"fmt"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// fakeProtect mirrors /api/v1 of Shieldome Protect for the provider: Bearer
// keys, draft + ?apply=1, and the server-side normalization the provider has
// to tolerate (defaults added to rules, /32 on single IPs, AS numbers as ints).
type fakeProtect struct {
	mu      sync.Mutex
	key     string
	n       int
	sites   map[int]map[string]any
	tags    map[int]map[string]any
	applies int
}

func newFakeProtect(t *testing.T) (*fakeProtect, *httptest.Server) {
	f := &fakeProtect{key: "spk_test", sites: map[int]map[string]any{}, tags: map[int]map[string]any{}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeProtect) siteJSON(s map[string]any) map[string]any {
	return map[string]any{"id": s["id"], "domain": s["domain"], "name": s["domain"], "verified": false,
		"applied_version": s["applied"], "has_draft": false, "config": s["config"]}
}

func normalizeItem(coll string, it map[string]any) map[string]any {
	if coll == "access-rules" {
		for _, k := range []string{"methods", "bots", "except_paths", "tags", "paths"} {
			if _, ok := it[k]; !ok {
				it[k] = []any{}
			}
		}
	}
	return it
}

func (f *fakeProtect) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+f.key {
		reply(w, 401, map[string]any{"error": "Unauthorized"})
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	apply := r.URL.Query().Get("apply") == "1"
	p := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1"), "/"), "/")
	applied := func(s map[string]any) map[string]any {
		f.applies++
		s["applied"] = s["applied"].(int) + 1
		return map[string]any{"version": s["applied"], "published": false, "reason": "domain ownership not verified (DNS tab)",
			"message": "applied, not published", "ok": true}
	}
	site := func() map[string]any {
		id, _ := strconv.Atoi(p[1])
		return f.sites[id]
	}
	if p[0] == "tags" {
		f.serveTags(w, r, p, body)
		return
	}
	switch {
	case len(p) == 1 && p[0] == "sites" && r.Method == "POST":
		f.n++
		s := map[string]any{"id": f.n, "domain": strings.ToLower(body["domain"].(string)), "applied": 0,
			"config": map[string]any{"origin": body["origin"], "mode": "detection", "aliases": []any{},
				"cache":        map[string]any{"enabled": true, "static_ttl_m": 10.0, "epoch": 0.0},
				"access_rules": []any{}, "rate_limits": []any{}, "transforms": []any{}}}
		f.sites[f.n] = s
		reply(w, 201, f.siteJSON(s))
	case len(p) >= 2 && p[0] == "sites" && site() == nil:
		reply(w, 404, map[string]any{"error": "Not Found"})
	case len(p) == 2 && r.Method == "GET":
		reply(w, 200, f.siteJSON(site()))
	case len(p) == 2 && r.Method == "DELETE":
		s := site()
		if body["confirm"] != s["domain"] {
			reply(w, 400, map[string]any{"error": "invalid", "errors": []string{"confirm"}})
			return
		}
		delete(f.sites, s["id"].(int))
		reply(w, 200, map[string]any{"deleted": s["domain"]})
	case len(p) == 3 && p[2] == "config" && r.Method == "PATCH":
		s := site()
		cfg := s["config"].(map[string]any)
		for k, v := range body {
			if k == "cache" {
				m := cfg["cache"].(map[string]any)
				for kk, vv := range v.(map[string]any) {
					m[kk] = vv
				}
				continue
			}
			cfg[k] = v
		}
		out := f.siteJSON(s)
		if apply {
			out["apply"] = applied(s)
		}
		reply(w, 200, out)
	case len(p) == 3 && p[2] == "apply":
		reply(w, 200, applied(site()))
	case len(p) >= 3:
		s := site()
		key := map[string]string{"access-rules": "access_rules", "rate-limits": "rate_limits", "traffic-rules": "transforms"}[p[2]]
		cfg := s["config"].(map[string]any)
		list := cfg[key].([]any)
		idx := -1
		if len(p) == 4 {
			for i, it := range list {
				if it.(map[string]any)["id"] == p[3] {
					idx = i
				}
			}
			if idx < 0 {
				reply(w, 404, map[string]any{"error": "Not Found"})
				return
			}
		}
		out := f.siteJSON(s)
		switch r.Method {
		case "GET":
			reply(w, 200, list[idx])
			return
		case "POST":
			f.n++
			body["id"] = fmt.Sprintf("it%04d", f.n)
			list = append(list, normalizeItem(p[2], body))
			out["result"] = body
		case "PUT":
			body["id"] = p[3]
			list[idx] = normalizeItem(p[2], body)
			out["result"] = body
		case "DELETE":
			list = append(list[:idx], list[idx+1:]...)
		}
		cfg[key] = list
		if apply {
			out["apply"] = applied(s)
		}
		reply(w, 200, out)
	default:
		reply(w, 404, map[string]any{"error": "Not Found"})
	}
}

func protectConfig(url, rule, ttl string) string {
	return fmt.Sprintf(`
provider "shieldome" {
  protect_base_url = %q
  protect_api_key  = "spk_test"
}

resource "shieldome_protect_site" "shop" {
  domain   = "shop.example.com"
  origin   = "https://203.0.113.10"
  settings = jsonencode({ mode = "blocking", cache = { static_ttl_m = %s } })
}

resource "shieldome_protect_tag" "office" {
  name      = "office"
  cidrs     = ["198.51.100.7", "203.0.113.0/24"]
  asns      = ["AS64500"]
  countries = ["rs"]
}

resource "shieldome_protect_tag" "bad_agents" {
  name   = "bad-agents"
  values = ["*sqlmap*", "curl/*"]
}

resource "shieldome_protect_access_rule" "admin" {
  site_id    = shieldome_protect_site.shop.id
  definition = jsonencode(%s)
}
`, url, ttl, rule)
}

func TestProtectLifecycle(t *testing.T) {
	f, srv := newFakeProtect(t)
	rule1 := `{ name = "admin", action = "block", cond = { match = "all", items = [
	  { field = "path", op = "prefix", values = ["/admin"] },
	  { match = "any", items = [
	    { field = "ip", op = "in_list", values = [shieldome_protect_tag.office.name], not = true },
	    { field = "ua", op = "in_list", values = [shieldome_protect_tag.bad_agents.name] } ] } ] } }`
	rule2 := `{ name = "admin", action = "allow", paths = ["/admin"] }`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{
				// After apply the framework plans again: normalization must not show as a diff.
				Config: protectConfig(srv.URL, rule1, "30"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("shieldome_protect_site.shop", "id"),
					resource.TestCheckResourceAttr("shieldome_protect_site.shop", "applied_version", "1"),
					resource.TestCheckResourceAttrSet("shieldome_protect_access_rule.admin", "rule_id"),
					resource.TestCheckResourceAttr("shieldome_protect_tag.office", "cidrs.#", "2"),
					resource.TestCheckResourceAttr("shieldome_protect_tag.bad_agents", "values.#", "2"),
					resource.TestCheckNoResourceAttr("shieldome_protect_tag.bad_agents", "cidrs"),
					func(_ *terraform.State) error {
						f.mu.Lock()
						defer f.mu.Unlock()
						r := f.only()["config"].(map[string]any)["access_rules"].([]any)[0].(map[string]any)
						c, _ := r["cond"].(map[string]any)
						if c == nil || len(c["items"].([]any)) != 2 {
							return fmt.Errorf("cond not sent: %v", r)
						}
						for _, t := range f.tags {
							if t["name"] == "bad-agents" && len(t["entries"].(map[string]any)["values"].([]any)) != 2 {
								return fmt.Errorf("value list not sent: %v", t)
							}
						}
						return nil
					},
					func(_ *terraform.State) error { return nil },
				),
			},
			{
				// A tag changes kind in place (the server allows it while no rule uses the tag).
				Config: strings.Replace(protectConfig(srv.URL, rule1, "30"), `values = ["*sqlmap*", "curl/*"]`,
					`cidrs = ["192.0.2.1"]`, 1),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
				ConfigPlanChecks: resource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("shieldome_protect_tag.bad_agents", plancheck.ResourceActionUpdate),
				}},
			},
			{
				Config: protectConfig(srv.URL, rule2, "60"),
				Check: func(_ *terraform.State) error {
					f.mu.Lock()
					defer f.mu.Unlock()
					cfg := f.only()["config"].(map[string]any)
					if cfg["cache"].(map[string]any)["static_ttl_m"].(float64) != 60 {
						return fmt.Errorf("ttl not patched: %v", cfg["cache"])
					}
					r := cfg["access_rules"].([]any)[0].(map[string]any)
					if r["action"] != "allow" || len(cfg["access_rules"].([]any)) != 1 {
						return fmt.Errorf("rule not replaced: %v", cfg["access_rules"])
					}
					return nil
				},
			},
			{
				// A change made in the dashboard shows up as a diff.
				PreConfig: func() {
					f.mu.Lock()
					defer f.mu.Unlock()
					cfg := f.only()["config"].(map[string]any)
					cfg["access_rules"].([]any)[0].(map[string]any)["action"] = "log"
					cfg["mode"] = "detection"
				},
				Config:             protectConfig(srv.URL, rule2, "60"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: protectConfig(srv.URL, rule2, "60"),
			},
			{
				ResourceName:      "shieldome_protect_access_rule.admin",
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					return s.RootModule().Resources["shieldome_protect_access_rule.admin"].Primary.ID, nil
				},
				ImportStateVerifyIgnore: []string{"definition"},
			},
		},
	})
	if len(f.sites) != 0 || len(f.tags) != 0 {
		t.Fatalf("destroy left %d sites and %d tags", len(f.sites), len(f.tags))
	}
}

func (f *fakeProtect) only() map[string]any {
	for _, s := range f.sites {
		return s
	}
	return nil
}

func (f *fakeProtect) serveTags(w http.ResponseWriter, r *http.Request, p []string, body map[string]any) {
	norm := func(b map[string]any) map[string]any {
		e := b["entries"].(map[string]any)
		if vals, ok := e["values"].([]any); ok {
			sort.Slice(vals, func(i, j int) bool { return vals[i].(string) < vals[j].(string) })
			return map[string]any{"values": vals}
		}
		cidrs := []any{}
		for _, c := range e["cidrs"].([]any) {
			if !strings.Contains(c.(string), "/") {
				c = c.(string) + "/32"
			}
			cidrs = append(cidrs, c)
		}
		asns := []any{}
		for _, a := range e["asns"].([]any) {
			n, _ := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(a.(string)), "AS"))
			asns = append(asns, float64(n))
		}
		countries := []any{}
		for _, c := range e["countries"].([]any) {
			countries = append(countries, strings.ToUpper(c.(string)))
		}
		return map[string]any{"cidrs": cidrs, "asns": asns, "countries": countries}
	}
	if len(p) == 1 && r.Method == "POST" {
		f.n++
		t := map[string]any{"id": f.n, "name": body["name"], "description": body["description"], "entries": norm(body)}
		f.tags[f.n] = t
		reply(w, 201, t)
		return
	}
	id, _ := strconv.Atoi(p[1])
	t := f.tags[id]
	if t == nil {
		reply(w, 404, map[string]any{"error": "Not Found"})
		return
	}
	switch r.Method {
	case "GET":
		reply(w, 200, t)
	case "PUT":
		t["description"], t["entries"] = body["description"], norm(body)
		reply(w, 200, t)
	case "DELETE":
		delete(f.tags, id)
		reply(w, 200, map[string]any{"deleted": t["name"]})
	}
}

// Objects made in the dashboard and then imported: the server's defaults (paths = [], /32, AS numbers as digits)
// must not show as a diff against a configuration that does not write them.
func TestProtectImportNoDiff(t *testing.T) {
	_, srv := newFakeProtect(t)
	call := func(method, p string, body any) map[string]any {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, srv.URL+p, strings.NewReader(string(b)))
		req.Header.Set("Authorization", "Bearer spk_test")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}
	var rule string
	cfg := func() string {
		return fmt.Sprintf(`
provider "shieldome" {
  protect_base_url = %q
  protect_api_key  = "spk_test"
}
import {
  to = shieldome_protect_tag.office
  id = "2"
}
import {
  to = shieldome_protect_access_rule.admin
  id = "1/%s"
}
resource "shieldome_protect_tag" "office" {
  name      = "office"
  cidrs     = ["198.51.100.7", "203.0.113.0/24"]
  asns      = ["AS64500"]
  countries = ["RS"]
}
resource "shieldome_protect_access_rule" "admin" {
  site_id    = "1"
  definition = jsonencode({ name = "admin", action = "allow", paths = ["/admin"], tags = ["office"] })
}
`, srv.URL, rule)
	}
	call("POST", "/api/v1/sites", map[string]any{"domain": "shop.example.com", "origin": "https://203.0.113.10"})
	call("POST", "/api/v1/tags", map[string]any{"name": "office", "entries": map[string]any{
		"cidrs": []any{"198.51.100.7", "203.0.113.0/24"}, "asns": []any{"AS64500"}, "countries": []any{"RS"}}})
	out := call("POST", "/api/v1/sites/1/access-rules", map[string]any{"name": "admin", "action": "allow",
		"paths": []any{"/admin"}, "tags": []any{"office"}})
	res, _ := out["result"].(map[string]any)
	if res == nil {
		res = out
	}
	rule, _ = res["id"].(string)
	if rule == "" {
		t.Fatalf("seed rule: %v", out)
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			// The plan that imports must change nothing (no update of either object).
			{Config: cfg(), PlanOnly: true},
		},
	})
}
