package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

// ── Shieldome Protect (WAF) ─────────────────────────────────────────────────
//
// Changes go to the site's draft; with apply=true the same call applies the
// draft and publishes it to the proxies (?apply=1).

type ProtectSite struct {
	ID             int            `json:"id"`
	Name           string         `json:"name"`
	Domain         string         `json:"domain"`
	Mode           *string        `json:"mode"`
	AppliedVersion *int           `json:"applied_version"`
	HasDraft       bool           `json:"has_draft"`
	Verified       bool           `json:"verified"`
	Config         map[string]any `json:"config"`
	Apply          *ApplyResult   `json:"apply"`
}

type ApplyResult struct {
	Version   int     `json:"version"`
	Published bool    `json:"published"`
	Bundle    *int    `json:"bundle"`
	Reason    *string `json:"reason"`
	Message   string  `json:"message"`
	OK        bool    `json:"ok"`
}

// ItemResult is the answer to a change of an access rule, rate limit or Traffic rule.
type ItemResult struct {
	ProtectSite
	Result map[string]any `json:"result"`
}

type ProtectTag struct {
	ID          int            `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Entries     map[string]any `json:"entries"`
	Shared      bool           `json:"shared"`
}

func q(apply bool) string {
	if apply {
		return "?apply=1"
	}
	return ""
}

func sitePath(id int) string { return fmt.Sprintf("/api/v1/sites/%d", id) }

func (c *Client) ProtectCreateSite(ctx context.Context, domain, origin, template string) (*ProtectSite, error) {
	var s ProtectSite
	body := map[string]string{"domain": domain, "origin": origin}
	if template != "" {
		body["template"] = template
	}
	return &s, c.Do(ctx, http.MethodPost, "/api/v1/sites", body, &s)
}

func (c *Client) ProtectGetSite(ctx context.Context, id int) (*ProtectSite, error) {
	var s ProtectSite
	return &s, c.Do(ctx, http.MethodGet, sitePath(id), nil, &s)
}

func (c *Client) ProtectPatchConfig(ctx context.Context, id int, patch map[string]any, apply bool) (*ProtectSite, error) {
	var s ProtectSite
	return &s, c.Do(ctx, http.MethodPatch, sitePath(id)+"/config"+q(apply), patch, &s)
}

func (c *Client) ProtectApply(ctx context.Context, id int, note string) (*ApplyResult, error) {
	var a ApplyResult
	return &a, c.Do(ctx, http.MethodPost, sitePath(id)+"/apply", map[string]string{"note": note}, &a)
}

func (c *Client) ProtectDeleteSite(ctx context.Context, id int, domain string) error {
	return c.Do(ctx, http.MethodDelete, sitePath(id), map[string]string{"confirm": domain}, nil)
}

func itemPath(site int, coll, rid string) string {
	p := sitePath(site) + "/" + coll
	if rid != "" {
		p += "/" + url.PathEscape(rid)
	}
	return p
}

func (c *Client) ProtectGetItem(ctx context.Context, site int, coll, rid string) (map[string]any, error) {
	var out map[string]any
	return out, c.Do(ctx, http.MethodGet, itemPath(site, coll, rid), nil, &out)
}

func (c *Client) ProtectCreateItem(ctx context.Context, site int, coll string, item map[string]any, apply bool) (*ItemResult, error) {
	var out ItemResult
	return &out, c.Do(ctx, http.MethodPost, itemPath(site, coll, "")+q(apply), item, &out)
}

func (c *Client) ProtectReplaceItem(ctx context.Context, site int, coll, rid string, item map[string]any, apply bool) (*ItemResult, error) {
	var out ItemResult
	return &out, c.Do(ctx, http.MethodPut, itemPath(site, coll, rid)+q(apply), item, &out)
}

func (c *Client) ProtectDeleteItem(ctx context.Context, site int, coll, rid string, apply bool) (*ItemResult, error) {
	var out ItemResult
	return &out, c.Do(ctx, http.MethodDelete, itemPath(site, coll, rid)+q(apply), nil, &out)
}

func (c *Client) ProtectCreateTag(ctx context.Context, t map[string]any) (*ProtectTag, error) {
	var out ProtectTag
	return &out, c.Do(ctx, http.MethodPost, "/api/v1/tags", t, &out)
}

func (c *Client) ProtectGetTag(ctx context.Context, id int) (*ProtectTag, error) {
	var out ProtectTag
	return &out, c.Do(ctx, http.MethodGet, fmt.Sprintf("/api/v1/tags/%d", id), nil, &out)
}

func (c *Client) ProtectUpdateTag(ctx context.Context, id int, t map[string]any) (*ProtectTag, error) {
	var out ProtectTag
	return &out, c.Do(ctx, http.MethodPut, fmt.Sprintf("/api/v1/tags/%d", id), t, &out)
}

func (c *Client) ProtectDeleteTag(ctx context.Context, id int) error {
	return c.Do(ctx, http.MethodDelete, fmt.Sprintf("/api/v1/tags/%d", id), nil, nil)
}

// Canonical is JSON with sorted keys, for comparing what the server stored.
func Canonical(v any) string {
	b, _ := json.Marshal(v)
	var x any
	_ = json.Unmarshal(b, &x)
	b, _ = json.Marshal(x)
	return string(b)
}
