package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shieldome/terraform-provider-shieldome/internal/client"
)

// protectItemResource is one entry of a site's access rules, rate limits or
// Traffic rules. The definition is the same JSON object the API returns for
// the entry (without its id).
type protectItemResource struct {
	c       *client.Client
	apply   bool
	coll    string // API path segment
	suffix  string // resource type suffix
	label   string
	example string
}

type protectItemModel struct {
	ID         types.String `tfsdk:"id"`
	SiteID     types.String `tfsdk:"site_id"`
	RuleID     types.String `tfsdk:"rule_id"`
	Definition types.String `tfsdk:"definition"`
}

var (
	_ resource.Resource                = &protectItemResource{}
	_ resource.ResourceWithImportState = &protectItemResource{}
)

func NewProtectAccessRuleResource() resource.Resource {
	return &protectItemResource{coll: "access-rules", suffix: "_protect_access_rule", label: "access rule",
		example: `jsonencode({ name = "office only", action = "block", paths = ["/admin"], tags = ["office"] })`}
}

func NewProtectRateLimitResource() resource.Resource {
	return &protectItemResource{coll: "rate-limits", suffix: "_protect_rate_limit", label: "rate limit",
		example: `jsonencode({ name = "login", action = "block", events = 10, window_s = 60, key = ["ip"], paths = ["/login"] })`}
}

func NewProtectTrafficRuleResource() resource.Resource {
	return &protectItemResource{coll: "traffic-rules", suffix: "_protect_traffic_rule", label: "Traffic rule",
		example: `jsonencode({ name = "old blog", type = "redirect", from = "/blog/*", to = "https://blog.example.com/", status = 301 })`}
}

func (r *protectItemResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + r.suffix
}

func (r *protectItemResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	resp.Schema = schema.Schema{
		Description: fmt.Sprintf("One %s of a Shieldome Protect site. New entries are added at the end of the list. "+
			"Import with <site id>/<rule id>.", r.label),
		Attributes: map[string]schema.Attribute{
			"id":      schema.StringAttribute{Computed: true, PlanModifiers: keep},
			"rule_id": schema.StringAttribute{Computed: true, PlanModifiers: keep, Description: "Id of the entry on the site."},
			"site_id": schema.StringAttribute{
				Description:   "Id of the shieldome_protect_site.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"definition": schema.StringAttribute{
				Description: fmt.Sprintf("The %s as JSON, same fields as GET /api/v1/sites/{id}/%s, e.g. %s.",
					r.label, r.coll, r.example),
				Required: true,
			},
		},
	}
}

func (r *protectItemResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c, r.apply = protectFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *protectItemResource) body(m *protectItemModel) (int, map[string]any, error) {
	site, err := parseSiteID(m.SiteID.ValueString())
	if err != nil {
		return 0, nil, err
	}
	def, err := parseObject(m.Definition.ValueString(), "definition")
	if err != nil {
		return 0, nil, err
	}
	return site, without(def, "id", "position"), nil
}

func (r *protectItemResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan protectItemModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	site, def, err := r.body(&plan)
	if err != nil {
		resp.Diagnostics.AddError("Invalid "+r.label, err.Error())
		return
	}
	out, err := r.c.ProtectCreateItem(ctx, site, r.coll, def, r.apply)
	if err != nil {
		resp.Diagnostics.AddError("Creating "+r.label+" failed", err.Error())
		return
	}
	resp.Diagnostics.Append(applyDiags(out.Apply)...)
	rid, _ := out.Result["id"].(string)
	plan.RuleID = types.StringValue(rid)
	plan.ID = types.StringValue(fmt.Sprintf("%d/%s", site, rid))
	resp.Diagnostics.Append(saveEff(ctx, resp.Private, client.Canonical(without(out.Result, "id")))...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *protectItemResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var st protectItemModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	site, err := parseSiteID(st.SiteID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid site_id", err.Error())
		return
	}
	item, err := r.c.ProtectGetItem(ctx, site, r.coll, st.RuleID.ValueString())
	if errors.Is(err, client.ErrNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading "+r.label+" failed", err.Error())
		return
	}
	if cur := client.Canonical(without(item, "id")); cur != loadEff(ctx, req.Private) {
		// Changed outside Terraform, or just imported. The server fills in empty fields (paths = [] and the like);
		// they are left out, so a configuration that does not write them shows no diff.
		srv := client.Canonical(pruneEmpty(without(item, "id")))
		if old, err := parseObject(st.Definition.ValueString(), "definition"); err != nil ||
			client.Canonical(pruneEmpty(without(old, "id", "position"))) != srv {
			st.Definition = types.StringValue(srv)
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, st)...)
}

func (r *protectItemResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, st protectItemModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	site, def, err := r.body(&plan)
	if err != nil {
		resp.Diagnostics.AddError("Invalid "+r.label, err.Error())
		return
	}
	out, err := r.c.ProtectReplaceItem(ctx, site, r.coll, st.RuleID.ValueString(), def, r.apply)
	if err != nil {
		resp.Diagnostics.AddError("Updating "+r.label+" failed", err.Error())
		return
	}
	resp.Diagnostics.Append(applyDiags(out.Apply)...)
	plan.ID, plan.RuleID = st.ID, st.RuleID
	resp.Diagnostics.Append(saveEff(ctx, resp.Private, client.Canonical(without(out.Result, "id")))...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *protectItemResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var st protectItemModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	site, err := parseSiteID(st.SiteID.ValueString())
	if err != nil {
		return
	}
	out, err := r.c.ProtectDeleteItem(ctx, site, r.coll, st.RuleID.ValueString(), r.apply)
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Deleting "+r.label+" failed", err.Error())
		return
	}
	if out != nil {
		resp.Diagnostics.Append(applyDiags(out.Apply)...)
	}
}

func (r *protectItemResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	site, rid, ok := strings.Cut(req.ID, "/")
	if !ok || site == "" || rid == "" {
		resp.Diagnostics.AddError("Invalid import id", "Use <site id>/<rule id>, e.g. 12/ab12cd.")
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("site_id"), site)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("rule_id"), rid)...)
}
