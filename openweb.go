// Copyright 2026 Neural Inverse
// SPDX-License-Identifier: Apache-2.0

package sandscale

import (
	"context"
	"encoding/json"
	"net/http"
)

// Network modes of a sandbox start (CreateSandboxParams.Network).
const (
	// NetworkNone gives the sandbox no network (the default).
	NetworkNone = "none"
	// NetworkAllowlist reaches only the hosts the organization's policy and the start's
	// NetworkHosts and NetworkPresets allow, through the egress proxy.
	NetworkAllowlist = "allowlist"
	// NetworkOpenWeb reaches any public host on ports 80 and 443 through the egress proxy, for a
	// Sandscale organization on a paid plan. A refusal is network_not_in_plan (ErrNetworkNotInPlan),
	// open_web_off_by_organization, open_web_not_offered or open_web_disabled. The server accepts
	// "full" as another name for it.
	NetworkOpenWeb = "open_web"
)

// OpenWebLimits are the limits of one open web sandbox.
type OpenWebLimits struct {
	MBps                    int     `json:"mbps"`
	BytesPerSecond          int64   `json:"bytes_per_second"`
	MaxConnections          int     `json:"max_connections"`
	NewConnectionsPerSecond float64 `json:"new_connections_per_second"`
	NewConnectionsBurst     int     `json:"new_connections_burst"`
	DailyCapBytes           int64   `json:"daily_cap_bytes"`
}

// OpenWebUsage is the organization's open web bytes of the UTC day and calendar month against
// their caps (both directions).
type OpenWebUsage struct {
	Day            string `json:"day"`
	CapBytes       int64  `json:"cap_bytes"`
	ReservedBytes  int64  `json:"reserved_bytes"`
	UsedBytes      int64  `json:"used_bytes"`
	ResetAt        Time   `json:"reset_at"`
	Reached        bool   `json:"reached"`
	Month          string `json:"month"`
	MonthCapBytes  int64  `json:"month_cap_bytes"`
	MonthUsedBytes int64  `json:"month_used_bytes"`
	MonthResetAt   Time   `json:"month_reset_at"`
	MonthReached   bool   `json:"month_reached"`
}

// OpenWebStatus says whether a new sandbox may start with network NetworkOpenWeb now, and why not.
// The switch that turns open web off or on for the organization is changed by an administrator in
// the console; it is read only here.
type OpenWebStatus struct {
	// Offered is whether a start with NetworkOpenWeb is allowed now. When false, Reason says why:
	// open_web_not_offered (the region), network_not_in_plan, open_web_disabled (a kill switch),
	// open_web_off_by_organization, open_web_account_standing, egress_monthly_cap_reached or
	// egress_daily_cap_reached.
	Offered bool   `json:"offered"`
	Reason  string `json:"reason,omitempty"`
	// KillSwitch is "cell" or "organization" when one stops open web.
	KillSwitch string `json:"kill_switch,omitempty"`
	// OrganizationSwitch is "on" or "off".
	OrganizationSwitch string `json:"organization_switch"`
	// Standing is "suspended", "trust_limited", "payment_restricted" or "compute_paused" when the
	// account's standing stops open web.
	Standing string `json:"standing,omitempty"`
	// Requirements say what open web needs, in words.
	Requirements []string       `json:"requirements"`
	Plan         string         `json:"plan,omitempty"`
	Limits       *OpenWebLimits `json:"limits,omitempty"`
	Usage        *OpenWebUsage  `json:"usage,omitempty"`
	// Ports are the ports open web reaches; MailPortsBlocked are always refused.
	Ports            []int  `json:"ports"`
	MailPortsBlocked []int  `json:"mail_ports_blocked"`
	KnownBadEntries  int    `json:"known_bad_entries"`
	Metering         string `json:"metering,omitempty"`

	Region string          `json:"-"`
	Raw    json.RawMessage `json:"-"`
}

func (o *OpenWebStatus) attach(region string, raw json.RawMessage) { o.Region, o.Raw = region, raw }

// OpenWeb says whether a new sandbox may start with network NetworkOpenWeb now (Sandscale
// organizations; another organization answers 404), the organization's switch, the requirements,
// each box's limits and the day's and month's bytes.
func (s *SandboxesService) OpenWeb(ctx context.Context, opts ...CallOption) (*OpenWebStatus, error) {
	region := s.c.regionOf(applyCall(opts).region)
	return getResource[OpenWebStatus](ctx, s.c, request{method: http.MethodGet, path: "/api/v1/sandbox/open-web", region: region}, region)
}

// SandboxQuota is how many sandboxes you and the organization run now, against the limits that
// apply.
type SandboxQuota struct {
	ActiveInstances  int    `json:"active_instances"`
	MaxInstances     int    `json:"max_instances"`
	CPUUsed          int    `json:"cpu_used"`
	CPUMax           int    `json:"cpu_max"`
	MemUsedMB        int    `json:"mem_used_mb"`
	MemMaxMB         int    `json:"mem_max_mb"`
	CostThisMonthUSD string `json:"cost_this_month_usd,omitempty"`

	Region string          `json:"-"`
	Raw    json.RawMessage `json:"-"`
}

func (q *SandboxQuota) attach(region string, raw json.RawMessage) { q.Region, q.Raw = region, raw }

// Quota reads the sandbox quota in use against the limits that apply (of one region: name it with
// WithRegion, else the client's default).
func (s *SandboxesService) Quota(ctx context.Context, opts ...CallOption) (*SandboxQuota, error) {
	region := s.c.regionOf(applyCall(opts).region)
	return getResource[SandboxQuota](ctx, s.c, request{method: http.MethodGet, path: "/api/v1/sandbox/quota", region: region}, region)
}
