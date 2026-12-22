package provider

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shieldome/terraform-provider-shieldome/internal/client"
)

var (
	_ resource.Resource                = &protectSiteResource{}
	_ resource.ResourceWithImportState = &protectSiteResource{}
)

type protectSiteResource struct {
	c     *client.Client
	apply bool
}

type protectSiteModel struct {
	ID             types.String `tfsdk:"id"`
	Domain         types.String `tfsdk:"domain"`
	Origin         types.String `tfsdk:"origin"`
	Template       types.String `tfsdk:"template"`
	Settings       types.String `tfsdk:"settings"`
	Verified       types.Bool   `tfsdk:"verified"`
	AppliedVersion types.Int64  `tfsdk:"applied_version"`
}

func NewProtectSiteResource() resource.Resource { return &protectSiteResource{} }

func (r *protectSiteResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_protect_site"
}

func (r *protectSiteResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A website protected by Shieldome Protect (WAF, rate limits, bot protection, edge cache). " +
			"A new site starts in Detection mode. It reaches the proxies once domain ownership is verified " +
			"(DNS tab in the dashboard) and its configuration is applied. Destroying the resource deletes the site.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"domain": schema.StringAttribute{
				Description:   "Main hostname, e.g. shop.example.com. Changing it creates a new site.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"origin": schema.StringAttribute{
				Description: "Origin server URL, e.g. https://203.0.113.10 or https://origin.example.com.",
				Required:    true,
			},
			"template": schema.StringAttribute{
				Description:   "Platform template for a new site, e.g. wordpress or woocommerce (as in the dashboard).",
				Optional:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"settings": schema.StringAttribute{
				Description: "Site settings as JSON, e.g. jsonencode({ mode = \"blocking\", aliases = [\"www.shop.example.com\"] }). " +
					"Keys: mode, paranoia, app_stack, origins_extra, origin_lb, health, aliases, exclusions, bots, api_paths, " +
					"real_ip, tls, mtls, waf_plugins, waf_static, log_body, log_body_all, log_body_paths, cache, compress, " +
					"server_timing, ports, general, pages, api_schema, client_side, response_inspect, graphql, auto_mitigate, " +
					"decoys, wp_hardening, form_protect, session_bind, waiting_room, jwt. Keys left out keep their current " +
					"value. Manage access rules, rate " +
					"limits and Traffic rules with their own resources, not here.",
				Optional: true,
			},
			"verified":        schema.BoolAttribute{Computed: true, Description: "Domain ownership is verified."},
			"applied_version": schema.Int64Attribute{Computed: true, Description: "Configuration version live on the site."},
		},
	}
}

func (r *protectSiteResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c, r.apply = protectFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *protectSiteResource) settingsPatch(m *protectSiteModel) (map[string]any, error) {
	patch := map[string]any{}
	if !m.Settings.IsNull() && m.Settings.ValueString() != "" {
		s, err := parseObject(m.Settings.ValueString(), "settings")
		if err != nil {
			return nil, err
		}
		for _, k := range []string{"access_rules", "rate_limits", "transforms", "origin"} {
			if _, ok := s[k]; ok {
				return nil, fmt.Errorf("settings: set %s with its own resource or attribute", k)
			}
		}
		patch = s
	}
	return patch, nil
}

func settingKeys(m *protectSiteModel) []string {
	if m.Settings.IsNull() || m.Settings.ValueString() == "" {
		return nil
	}
	s, err := parseObject(m.Settings.ValueString(), "settings")
	if err != nil {
		return nil
	}
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func serverSettings(site *client.ProtectSite, keys []string) string {
	sub := map[string]any{}
	for _, k := range keys {
		sub[k] = site.Config[k]
	}
	return client.Canonical(sub)
}

func (r *protectSiteResource) fill(m *protectSiteModel, s *client.ProtectSite) {
	m.ID = types.StringValue(strconv.Itoa(s.ID))
	m.Domain = types.StringValue(s.Domain)
	if o, ok := s.Config["origin"].(string); ok {
		m.Origin = types.StringValue(o)
	}
	m.Verified = types.BoolValue(s.Verified)
	if s.AppliedVersion != nil {
		m.AppliedVersion = types.Int64Value(int64(*s.AppliedVersion))
	} else {
		m.AppliedVersion = types.Int64Value(0)
	}
}

func (r *protectSiteResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan protectSiteModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	patch, err := r.settingsPatch(&plan)
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("settings"), "Invalid settings", err.Error())
		return
	}
	site, err := r.c.ProtectCreateSite(ctx, plan.Domain.ValueString(), plan.Origin.ValueString(), plan.Template.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Creating Shieldome Protect site failed", err.Error())
		return
	}
	// The id goes to state at once, so a failure below does not orphan the site.
	plan.ID = types.StringValue(strconv.Itoa(site.ID))
	if len(patch) > 0 {
		if _, err := r.c.ProtectPatchConfig(ctx, site.ID, patch, false); err != nil {
			resp.Diagnostics.AddError("Site created, settings rejected", err.Error())
		}
	}
	if !resp.Diagnostics.HasError() && r.apply {
		a, err := r.c.ProtectApply(ctx, site.ID, "Terraform")
		if err != nil {
			resp.Diagnostics.AddError("Site created, applying the configuration failed", err.Error())
		} else {
			resp.Diagnostics.Append(applyDiags(a)...)
		}
	}
	resp.Diagnostics.Append(r.refresh(ctx, &plan, resp.Private)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *protectSiteResource) refresh(ctx context.Context, m *protectSiteModel, p privateSetter) (d diag.Diagnostics) {
	id, _ := strconv.Atoi(m.ID.ValueString())
	s, err := r.c.ProtectGetSite(ctx, id)
	if err != nil {
		d.AddError("Reading Shieldome Protect site failed", err.Error())
		return
	}
	r.fill(m, s)
	return saveEff(ctx, p, serverSettings(s, settingKeys(m)))
}

func (r *protectSiteResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var st protectSiteModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseSiteID(st.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid id", err.Error())
		return
	}
	s, err := r.c.ProtectGetSite(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading Shieldome Protect site failed", err.Error())
		return
	}
	r.fill(&st, s)
	if keys := settingKeys(&st); len(keys) > 0 {
		if cur := serverSettings(s, keys); cur != loadEff(ctx, req.Private) {
			st.Settings = types.StringValue(cur) // changed outside Terraform
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, st)...)
}

func (r *protectSiteResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, st protectSiteModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	patch, err := r.settingsPatch(&plan)
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("settings"), "Invalid settings", err.Error())
		return
	}
	patch["origin"] = plan.Origin.ValueString()
	plan.ID = st.ID
	id, _ := strconv.Atoi(st.ID.ValueString())
	s, err := r.c.ProtectPatchConfig(ctx, id, patch, r.apply)
	if err != nil {
		resp.Diagnostics.AddError("Updating Shieldome Protect site failed", err.Error())
		return
	}
	resp.Diagnostics.Append(applyDiags(s.Apply)...)
	resp.Diagnostics.Append(r.refresh(ctx, &plan, resp.Private)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *protectSiteResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var st protectSiteModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	id, _ := strconv.Atoi(st.ID.ValueString())
	if err := r.c.ProtectDeleteSite(ctx, id, st.Domain.ValueString()); err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Deleting Shieldome Protect site failed", err.Error())
	}
}

func (r *protectSiteResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
