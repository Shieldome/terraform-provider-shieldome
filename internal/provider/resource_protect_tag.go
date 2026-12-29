package provider

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shieldome/terraform-provider-shieldome/internal/client"
)

var (
	_ resource.Resource                = &protectTagResource{}
	_ resource.ResourceWithImportState = &protectTagResource{}
)

type protectTagResource struct{ c *client.Client }

type protectTagModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	CIDRs       types.Set    `tfsdk:"cidrs"`
	ASNs        types.Set    `tfsdk:"asns"`
	Countries   types.Set    `tfsdk:"countries"`
	Values      types.Set    `tfsdk:"values"`
}

func NewProtectTagResource() resource.Resource { return &protectTagResource{} }

func (r *protectTagResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_protect_tag"
}

func (r *protectTagResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	set := func(desc string) schema.SetAttribute {
		return schema.SetAttribute{Description: desc, ElementType: types.StringType, Optional: true,
			PlanModifiers: []planmodifier.Set{sameEntries{}}}
	}
	resp.Schema = schema.Schema{
		Description: "A tag of the account: a named list of IP addresses, CIDR ranges, networks (AS numbers) and " +
			"countries, or a value list (values), that access rules, rate limits and Traffic rules refer to by name. " +
			"Only this account sees it. A change to a tag that live rules use is published at once.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"name": schema.StringAttribute{
				Description:   "Lowercase letters, digits and -, e.g. office-ips. Changing it creates a new tag.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"description": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("")},
			"cidrs":       set("IP addresses and CIDR ranges, e.g. 203.0.113.0/24."),
			"asns":        set("AS numbers, e.g. 64500 or AS64500."),
			"countries":   set("ISO country codes, e.g. RS."),
			"values": schema.SetAttribute{
				Description: "A value list instead of addresses: User-Agents, paths, header or cookie values, JA4 " +
					"fingerprints, for conditions such as {field = \"ua\", op = \"in_list\"}. A value matches exactly; " +
					"* at the start or the end matches any text there (curl/*, *.bak, *sqlmap*). Case does not matter. " +
					"Cannot be combined with cidrs, asns or countries; a tag can switch between the two kinds only while no rule uses it.",
				ElementType: types.StringType,
				Optional:    true,
				Validators: []validator.Set{
					setvalidator.SizeAtLeast(1),
					setvalidator.ConflictsWith(path.MatchRoot("cidrs"), path.MatchRoot("asns"), path.MatchRoot("countries")),
				},
			},
		},
	}
}

func (r *protectTagResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c, _ = protectFrom(req.ProviderData, &resp.Diagnostics)
}

func strs(ctx context.Context, s types.Set) []string {
	out := []string{}
	if s.IsNull() || s.IsUnknown() {
		return out
	}
	_ = s.ElementsAs(ctx, &out, false)
	return out
}

func (r *protectTagResource) body(ctx context.Context, m *protectTagModel) map[string]any {
	if !m.Values.IsNull() && !m.Values.IsUnknown() {
		return map[string]any{"name": m.Name.ValueString(), "description": m.Description.ValueString(),
			"entries": map[string]any{"values": strs(ctx, m.Values)}}
	}
	return map[string]any{"name": m.Name.ValueString(), "description": m.Description.ValueString(),
		"entries": map[string]any{"cidrs": strs(ctx, m.CIDRs), "asns": strs(ctx, m.ASNs), "countries": strs(ctx, m.Countries)}}
}

func serverEntries(t *client.ProtectTag) map[string][]string {
	out := map[string][]string{}
	for _, k := range []string{"cidrs", "asns", "countries", "values"} {
		vals := []string{}
		if list, ok := t.Entries[k].([]any); ok {
			for _, v := range list {
				switch x := v.(type) {
				case string:
					vals = append(vals, x)
				case float64:
					vals = append(vals, strconv.FormatInt(int64(x), 10))
				default:
					vals = append(vals, fmt.Sprint(x))
				}
			}
		}
		sort.Strings(vals)
		out[k] = vals
	}
	return out
}

func tagCanonical(t *client.ProtectTag) string {
	return client.Canonical(map[string]any{"description": t.Description, "entries": serverEntries(t)})
}

func setOrNull(ctx context.Context, vals []string, was types.Set) (types.Set, diag.Diagnostics) {
	if len(vals) == 0 && was.IsNull() {
		return types.SetNull(types.StringType), nil
	}
	return types.SetValueFrom(ctx, types.StringType, vals)
}

// entryKey is what the server makes of an entry: 198.51.100.7 is 198.51.100.7/32, AS64500 is 64500, rs is RS.
func entryKey(v string) string {
	v = strings.ToUpper(strings.TrimSpace(v))
	v = strings.TrimSuffix(strings.TrimSuffix(v, "/32"), "/128")
	return strings.TrimPrefix(v, "AS")
}

// sameForm writes the server's entries the way the configuration (the previous state) wrote them, so the server's
// normalization is not a diff; entries the state does not have keep the short form (no /32, AS numbers as digits).
func sameForm(ctx context.Context, server []string, was types.Set) []string {
	prev := map[string]string{}
	if !was.IsNull() && !was.IsUnknown() {
		var vals []string
		was.ElementsAs(ctx, &vals, false)
		for _, v := range vals {
			prev[entryKey(v)] = v
		}
	}
	out := make([]string, 0, len(server))
	for _, v := range server {
		if p, ok := prev[entryKey(v)]; ok {
			out = append(out, p)
		} else {
			out = append(out, strings.TrimSuffix(strings.TrimSuffix(v, "/32"), "/128"))
		}
	}
	return out
}

// sameEntries keeps the state when the configuration lists the same entries in another form (AS64500 and 64500,
// 198.51.100.7 and 198.51.100.7/32, rs and RS), as after an import.
type sameEntries struct{}

func (sameEntries) Description(context.Context) string {
	return "Entries the server normalizes the same way are not a change."
}
func (m sameEntries) MarkdownDescription(ctx context.Context) string { return m.Description(ctx) }

func (sameEntries) PlanModifySet(ctx context.Context, req planmodifier.SetRequest, resp *planmodifier.SetResponse) {
	if req.StateValue.IsNull() || req.PlanValue.IsNull() || req.PlanValue.IsUnknown() || req.StateValue.IsUnknown() {
		return
	}
	keys := func(v types.Set) map[string]bool {
		var vals []string
		v.ElementsAs(ctx, &vals, false)
		out := map[string]bool{}
		for _, x := range vals {
			out[entryKey(x)] = true
		}
		return out
	}
	a, b := keys(req.StateValue), keys(req.PlanValue)
	if len(a) != len(b) {
		return
	}
	for k := range a {
		if !b[k] {
			return
		}
	}
	resp.PlanValue = req.StateValue
}

func (r *protectTagResource) fromServer(ctx context.Context, m *protectTagModel, t *client.ProtectTag) (d diag.Diagnostics) {
	e := serverEntries(t)
	var dd diag.Diagnostics
	m.Description = types.StringValue(t.Description)
	m.CIDRs, dd = setOrNull(ctx, sameForm(ctx, e["cidrs"], m.CIDRs), m.CIDRs)
	d.Append(dd...)
	m.ASNs, dd = setOrNull(ctx, sameForm(ctx, e["asns"], m.ASNs), m.ASNs)
	d.Append(dd...)
	m.Countries, dd = setOrNull(ctx, sameForm(ctx, e["countries"], m.Countries), m.Countries)
	d.Append(dd...)
	m.Values, dd = setOrNull(ctx, e["values"], m.Values)
	d.Append(dd...)
	return
}

func (r *protectTagResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan protectTagModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	t, err := r.c.ProtectCreateTag(ctx, r.body(ctx, &plan))
	if err != nil {
		resp.Diagnostics.AddError("Creating tag failed", err.Error())
		return
	}
	plan.ID = types.StringValue(strconv.Itoa(t.ID))
	resp.Diagnostics.Append(saveEff(ctx, resp.Private, tagCanonical(t))...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *protectTagResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var st protectTagModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, _ := strconv.Atoi(st.ID.ValueString())
	t, err := r.c.ProtectGetTag(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading tag failed", err.Error())
		return
	}
	st.Name = types.StringValue(t.Name)
	if tagCanonical(t) != loadEff(ctx, req.Private) {
		resp.Diagnostics.Append(r.fromServer(ctx, &st, t)...)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, st)...)
}

func (r *protectTagResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, st protectTagModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, _ := strconv.Atoi(st.ID.ValueString())
	t, err := r.c.ProtectUpdateTag(ctx, id, r.body(ctx, &plan))
	if err != nil {
		resp.Diagnostics.AddError("Updating tag failed", err.Error())
		return
	}
	plan.ID = st.ID
	resp.Diagnostics.Append(saveEff(ctx, resp.Private, tagCanonical(t))...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *protectTagResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var st protectTagModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	id, _ := strconv.Atoi(st.ID.ValueString())
	if err := r.c.ProtectDeleteTag(ctx, id); err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Deleting tag failed", err.Error())
	}
}

func (r *protectTagResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
