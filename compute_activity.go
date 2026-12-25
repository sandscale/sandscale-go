// Copyright 2026 Neural Inverse
// SPDX-License-Identifier: Apache-2.0

package sandscale

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
)

// Scopes of Sandboxes.ComputeActivity.
const (
	// ComputeScopeMe is the caller's own activity (the default).
	ComputeScopeMe = "me"
	// ComputeScopeOrganization is everyone in the organization, for its Owners and Administrators.
	ComputeScopeOrganization = "organization"
)

// ComputeActivityParams are the filters of Sandboxes.ComputeActivity.
type ComputeActivityParams struct {
	// Days is the number of UTC days ending today, 1 to 371; 0 leaves it to the server (365).
	Days int
	// Scope is ComputeScopeMe (the default when empty) or ComputeScopeOrganization.
	Scope string
}

// ComputeKind is one kind of action and the filter group it belongs to.
type ComputeKind struct {
	Kind  string `json:"kind"`
	Group string `json:"group"`
	Label string `json:"label"`
}

// ComputeBusiestDay is the day of a group with the most actions.
type ComputeBusiestDay struct {
	Date  string `json:"date"`
	Count int    `json:"count"`
	Text  string `json:"text"`
}

// ComputeActivityDay is one UTC day with an action or vCPU-hours.
type ComputeActivityDay struct {
	// Date is YYYY-MM-DD, UTC.
	Date  string `json:"date"`
	Count int    `json:"count"`
	// Kinds is the day's actions per kind.
	Kinds     map[string]int `json:"kinds"`
	VCPUHours float64        `json:"vcpu_hours"`
	// Summary is the server's tooltip words without the date.
	Summary string `json:"summary"`
}

// ComputeActivityGroup is one filter the console offers: all, sandboxes, workspaces,
// workstations or build_hosts.
type ComputeActivityGroup struct {
	ID        string  `json:"id"`
	Label     string  `json:"label"`
	Total     int     `json:"total"`
	VCPUHours float64 `json:"vcpu_hours"`
	// Headline is the server's subtitle, for example "12 compute actions in the last year, by you".
	Headline string             `json:"headline"`
	Busiest  *ComputeBusiestDay `json:"busiest,omitempty"`
	// Days are the days with something to show, oldest first.
	Days []ComputeActivityDay `json:"days"`
}

// ComputeActivity is what you did on Sandscale compute per UTC day. The server decides every
// count and every word; a client only shows them.
type ComputeActivity struct {
	// From and To are the first and last UTC day counted (YYYY-MM-DD); To is today.
	From string `json:"from"`
	To   string `json:"to"`
	// Scope is whose activity this is, and Scopes the scopes the caller may ask for.
	Scope  string                 `json:"scope"`
	Scopes []string               `json:"scopes"`
	Kinds  []ComputeKind          `json:"kinds"`
	Groups []ComputeActivityGroup `json:"groups"`

	// Region is the region that answered (the answer counts only that region).
	Region string          `json:"-"`
	Raw    json.RawMessage `json:"-"`
}

func (a *ComputeActivity) attach(region string, raw json.RawMessage) { a.Region, a.Raw = region, raw }

// ComputeActivity reads what you did on compute (sandbox commands and starts, batch runs,
// workspace sessions and commands, workstation sessions, build host leases and jobs, agent runs)
// per UTC day, with the vCPU-hours each day used. With ComputeScopeOrganization it counts
// everyone in the organization (no person is named); a Member is refused with an *APIError that
// matches ErrPermissionDenied (code forbidden), and a credential that acts for no person with code
// person_required. The answer counts the one region that serves the call.
func (s *SandboxesService) ComputeActivity(ctx context.Context, p ComputeActivityParams, opts ...CallOption) (*ComputeActivity, error) {
	q := url.Values{}
	if p.Days != 0 {
		q.Set("days", strconv.Itoa(p.Days))
	}
	if p.Scope != "" {
		q.Set("scope", p.Scope)
	}
	region := s.c.regionOf(applyCall(opts).region)
	return getResource[ComputeActivity](ctx, s.c, request{method: http.MethodGet, path: "/api/v1/sandbox/compute-activity", query: q, region: region}, region)
}
