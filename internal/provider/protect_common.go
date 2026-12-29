package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/shieldome/terraform-provider-shieldome/internal/client"
)

// The server normalizes what it stores (defaults, lower case, /32 on a single
// IP). To avoid a permanent diff, each resource keeps the server's canonical
// answer from its last write in private state ("eff") and treats the user's
// value as current while the server still returns that same answer. Anything
// else is a change made outside Terraform and shows up as a diff.

const effKey = "eff"

type privateGetter interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
}

type privateSetter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

func saveEff(ctx context.Context, p privateSetter, canonical string) diag.Diagnostics {
	b, _ := json.Marshal(canonical)
	return p.SetKey(ctx, effKey, b)
}

func loadEff(ctx context.Context, p privateGetter) string {
	b, d := p.GetKey(ctx, effKey)
	if d.HasError() || len(b) == 0 {
		return ""
	}
	var s string
	_ = json.Unmarshal(b, &s)
	return s
}

func parseObject(s, attr string) (map[string]any, error) {
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil || m == nil {
		return nil, fmt.Errorf("%s must be a JSON object, e.g. jsonencode({ ... })", attr)
	}
	return m, nil
}

func without(m map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	for _, k := range keys {
		delete(out, k)
	}
	return out
}

func parseSiteID(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("site_id must be the numeric id of a shieldome_protect_site, got %q", s)
	}
	return n, nil
}

// applyDiags turns the answer of ?apply=1 into warnings: the change is saved,
// but the proxies may not have it yet.
func applyDiags(a *client.ApplyResult) (d diag.Diagnostics) {
	if a == nil {
		return
	}
	if !a.OK {
		d.AddWarning("Shieldome Protect: publishing failed", a.Message)
	} else if !a.Published && a.Reason != nil {
		d.AddWarning("Shieldome Protect: applied, not on the proxies yet", a.Message)
	}
	return
}

// pruneEmpty drops keys whose value is null, "", [] or {} (at any depth): the API adds them as defaults.
func pruneEmpty(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if v = pruneValue(v); !isEmpty(v) {
			out[k] = v
		}
	}
	return out
}

func pruneValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return pruneEmpty(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = pruneValue(e)
		}
		return out
	}
	return v
}

func isEmpty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}
