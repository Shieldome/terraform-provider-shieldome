// Package provider implements the Shieldome Terraform provider.
package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shieldome/terraform-provider-shieldome/internal/client"
)

const (
	defaultBaseURL        = "https://app.shieldome.com"
	defaultProtectBaseURL = "https://protect.shieldome.com"
)

var _ provider.Provider = &shieldomeProvider{}

type shieldomeProvider struct {
	version string
}

type providerModel struct {
	APIKey           types.String `tfsdk:"api_key"`
	BaseURL          types.String `tfsdk:"base_url"`
	ProtectAPIKey    types.String `tfsdk:"protect_api_key"`
	ProtectBaseURL   types.String `tfsdk:"protect_base_url"`
	ProtectAutoApply types.Bool   `tfsdk:"protect_auto_apply"`
}

// providerData is handed to every resource: a client per product (nil when its key is not set).
type providerData struct {
	scan      *client.Client
	protect   *client.Client
	autoApply bool
}

func New(version string) func() provider.Provider {
	return func() provider.Provider { return &shieldomeProvider{version: version} }
}

func (p *shieldomeProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "shieldome"
	resp.Version = p.version
}

func (p *shieldomeProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manage Shieldome Scan (authorized sites, domain verification, scheduled scans, scan profiles, " +
			"scan results) and Shieldome Protect (WAF sites, access rules, rate limits, Traffic rules, tags).",
		Attributes: map[string]schema.Attribute{
			"protect_api_key": schema.StringAttribute{
				Description: "Shieldome Protect API key (protect.shieldome.com -> Settings -> API keys, role admin). " +
					"Can also be set with SHIELDOME_PROTECT_API_KEY. Needed only for shieldome_protect_* resources.",
				Optional:  true,
				Sensitive: true,
			},
			"protect_base_url": schema.StringAttribute{
				Description: "Shieldome Protect URL. Defaults to " + defaultProtectBaseURL + " or SHIELDOME_PROTECT_BASE_URL.",
				Optional:    true,
			},
			"protect_auto_apply": schema.BoolAttribute{
				Description: "Apply and publish each Shieldome Protect change right away (default true). With false, " +
					"changes stay in the site's draft until applied in the dashboard or with POST /api/v1/sites/{id}/apply.",
				Optional: true,
			},
			"api_key": schema.StringAttribute{
				Description: "Shieldome Scan API key (Account -> API Keys). Can also be set with SHIELDOME_API_KEY. " +
					"Needed for every resource that is not shieldome_protect_*.",
				Optional:  true,
				Sensitive: true,
			},
			"base_url": schema.StringAttribute{
				Description: "API base URL. Defaults to " + defaultBaseURL + " or SHIELDOME_BASE_URL (self-hosted installations).",
				Optional:    true,
			},
		},
	}
}

func (p *shieldomeProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if cfg.APIKey.IsUnknown() || cfg.BaseURL.IsUnknown() || cfg.ProtectAPIKey.IsUnknown() || cfg.ProtectBaseURL.IsUnknown() {
		resp.Diagnostics.AddError("Unknown provider configuration",
			"api_key, base_url, protect_api_key and protect_base_url must be known when the provider is configured.")
		return
	}
	pick := func(v types.String, env, def string) string {
		if !v.IsNull() {
			return v.ValueString()
		}
		if e := os.Getenv(env); e != "" {
			return e
		}
		return def
	}
	key := pick(cfg.APIKey, "SHIELDOME_API_KEY", "")
	base := pick(cfg.BaseURL, "SHIELDOME_BASE_URL", defaultBaseURL)
	pkey := pick(cfg.ProtectAPIKey, "SHIELDOME_PROTECT_API_KEY", "")
	pbase := pick(cfg.ProtectBaseURL, "SHIELDOME_PROTECT_BASE_URL", defaultProtectBaseURL)
	if key == "" && pkey == "" {
		resp.Diagnostics.AddAttributeError(path.Root("api_key"), "Missing API key",
			"Set api_key (Shieldome Scan) and/or protect_api_key (Shieldome Protect) in the provider block, "+
				"or SHIELDOME_API_KEY / SHIELDOME_PROTECT_API_KEY.")
		return
	}
	d := &providerData{autoApply: cfg.ProtectAutoApply.IsNull() || cfg.ProtectAutoApply.ValueBool()}
	if key != "" {
		d.scan = client.New(base, key, p.version)
	}
	if pkey != "" {
		d.protect = client.NewProtect(pbase, pkey, p.version)
	}
	resp.ResourceData = d
	resp.DataSourceData = d
}

func (p *shieldomeProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewSiteResource,
		NewSiteVerificationResource,
		NewScheduledScanResource,
		NewScanProfileResource,
		NewProtectSiteResource,
		NewProtectAccessRuleResource,
		NewProtectRateLimitResource,
		NewProtectTrafficRuleResource,
		NewProtectTagResource,
	}
}

func (p *shieldomeProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewLatestScanDataSource,
	}
}

// clientFrom is the shared Configure body of every Shieldome Scan resource and data source.
func clientFrom(data any, diags interface{ AddError(string, string) }) *client.Client {
	if data == nil {
		return nil // provider not configured yet (validation phase)
	}
	d, ok := data.(*providerData)
	if !ok {
		diags.AddError("Unexpected provider data", "internal error: provider data is not a Shieldome client")
		return nil
	}
	if d.scan == nil {
		diags.AddError("Missing Shieldome Scan API key",
			"This resource uses Shieldome Scan: set api_key in the provider block or SHIELDOME_API_KEY.")
	}
	return d.scan
}

// protectFrom is the Configure body of every shieldome_protect_* resource.
func protectFrom(data any, diags interface{ AddError(string, string) }) (*client.Client, bool) {
	if data == nil {
		return nil, true
	}
	d, ok := data.(*providerData)
	if !ok {
		diags.AddError("Unexpected provider data", "internal error: provider data is not a Shieldome client")
		return nil, true
	}
	if d.protect == nil {
		diags.AddError("Missing Shieldome Protect API key",
			"Set protect_api_key in the provider block or SHIELDOME_PROTECT_API_KEY "+
				"(protect.shieldome.com -> Settings -> API keys).")
	}
	return d.protect, d.autoApply
}

func strOrEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
