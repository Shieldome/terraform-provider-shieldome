package provider

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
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

// kindChanged: a tag is either a network list or a value list, and the API does not change the kind of a tag.
func kindChanged(_ context.Context, req planmodifier.SetRequest, resp *setplanmodifier.RequiresReplaceIfFuncResponse) {
	resp.RequiresReplace = !req.StateValue.IsNull() != !req.PlanValue.IsNull()
}

func NewProtectTagResource() resource.Resource { return &protectTagResource{} }

func (r *protectTagResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_protect_tag"
}

func (r *protectTagResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	set := func(desc string) schema.SetAttribute {
		return schema.SetAttribute{Description: desc, ElementType: types.StringType, Optional: true}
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
					"Cannot be combined with cidrs, asns or countries; switching between the two kinds creates a new tag.",
				ElementType: types.StringType,
				Optional:    true,
				Validators: []validator.Set{
					setvalidator.SizeAtLeast(1),
					setvalidator.ConflictsWith(path.MatchRoot("cidrs"), path.MatchRoot("asns"), path.MatchRoot("countries")),
				},
				PlanModifiers: []planmodifier.Set{setplanmodifier.RequiresReplaceIf(kindChanged,
					"A tag cannot change between an address list and a value list.",
					"A tag cannot change between an address list and a value list.")},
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

func (r *protectTagResource) fromServer(ctx context.Context, m *protectTagModel, t *client.ProtectTag) (d diag.Diagnostics) {
	e := serverEntries(t)
	var dd diag.Diagnostics
	m.Description = types.StringValue(t.Description)
	m.CIDRs, dd = setOrNull(ctx, e["cidrs"], m.CIDRs)
	d.Append(dd...)
	m.ASNs, dd = setOrNull(ctx, e["asns"], m.ASNs)
	d.Append(dd...)
	m.Countries, dd = setOrNull(ctx, e["countries"], m.Countries)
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
