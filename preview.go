// Copyright 2026 Neural Inverse
// SPDX-License-Identifier: Apache-2.0

package sandscale

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
)

// Visibilities of a preview link.
const (
	// PreviewTeam opens the link for members of the organization after they sign in.
	PreviewTeam = "team"
	// PreviewPublic opens the link for anyone. It needs a paid plan, a deployment that offers
	// public links and the organization's own switch on (read it with Policy.PublicPreview).
	PreviewPublic = "public"
)

// PortExposure is a TCP port of a sandbox opened to the person who exposed it, through the
// Sandscale API. Nothing is exposed to the internet: share it with Sandboxes.CreatePreviewLink.
type PortExposure struct {
	ID         string `json:"id"`
	InstanceID string `json:"instance_id"`
	Port       int    `json:"port"`
	Protocol   string `json:"protocol"`
	// Status is "open", "closed" or "expired".
	Status      string `json:"status"`
	CreatedBy   string `json:"created_by,omitempty"`
	CreatedAt   Time   `json:"created_at"`
	ExpiresAt   Time   `json:"expires_at"`
	ClosedAt    Time   `json:"closed_at"`
	CloseReason string `json:"close_reason,omitempty"`
	// ConnectPath and Subprotocol name the WebSocket that carries one TCP connection to the port.
	ConnectPath string `json:"connect_path,omitempty"`
	Subprotocol string `json:"subprotocol,omitempty"`

	Region string          `json:"-"`
	Raw    json.RawMessage `json:"-"`
}

func (p *PortExposure) attach(region string, raw json.RawMessage) { p.Region, p.Raw = region, raw }

// ExposePortParams open a port of a sandbox.
type ExposePortParams struct {
	// Port is the TCP port inside the sandbox, 1 to 65535.
	Port int
	// TTLSeconds is how long the exposure stays open, 60 to 86400; 0 leaves it to the server.
	TTLSeconds int
}

// ExposePort opens a TCP port of the running sandbox to you alone, bounded by the organization's
// port policy. Exposing a port you already expose answers the open exposure.
func (s *SandboxesService) ExposePort(ctx context.Context, id string, p ExposePortParams, opts ...CallOption) (*PortExposure, error) {
	e, err := seg(id)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"port": p.Port}
	if p.TTLSeconds > 0 {
		body["ttl_seconds"] = p.TTLSeconds
	}
	region := s.c.regionOf(applyCall(opts).region)
	return getResource[PortExposure](ctx, s.c, request{method: http.MethodPost, path: "/api/v1/sandbox/instances/" + e + "/ports", body: body, region: region}, region)
}

// ListPorts lists the ports of the sandbox that are exposed now.
func (s *SandboxesService) ListPorts(ctx context.Context, id string, opts ...CallOption) ([]PortExposure, error) {
	e, err := seg(id)
	if err != nil {
		return nil, err
	}
	region := s.c.regionOf(applyCall(opts).region)
	var raw struct {
		Ports []json.RawMessage `json:"ports"`
	}
	if err := s.c.doJSON(ctx, request{method: http.MethodGet, path: "/api/v1/sandbox/instances/" + e + "/ports", region: region}, &raw); err != nil {
		return nil, err
	}
	return decodeAll[PortExposure](raw.Ports, region)
}

// ClosePort closes your exposure of a port; its connections and preview links end with it.
func (s *SandboxesService) ClosePort(ctx context.Context, id string, port int, opts ...CallOption) error {
	e, err := seg(id)
	if err != nil {
		return err
	}
	return s.c.doJSON(ctx, request{method: http.MethodDelete, path: "/api/v1/sandbox/instances/" + e + "/ports/" + strconv.Itoa(port), region: applyCall(opts).region}, nil)
}

// PreviewLink is a URL on the preview domain that serves one exposed port.
type PreviewLink struct {
	ID         string `json:"id"`
	InstanceID string `json:"instance_id"`
	ExposureID string `json:"exposure_id"`
	Port       int    `json:"port"`
	// Visibility is PreviewTeam or PreviewPublic.
	Visibility string `json:"visibility"`
	URL        string `json:"url"`
	// Status is "active", "expired" or "revoked".
	Status    string `json:"status"`
	CreatedBy string `json:"created_by,omitempty"`
	CreatedAt Time   `json:"created_at"`
	ExpiresAt Time   `json:"expires_at"`
	RevokedAt Time   `json:"revoked_at"`
	// RevokeReason is why a link ended, for example "revoked", "expired" or "sandbox_ended".
	RevokeReason string `json:"revoke_reason,omitempty"`
	AbuseRule    string `json:"abuse_rule,omitempty"`

	Region string          `json:"-"`
	Raw    json.RawMessage `json:"-"`
}

func (l *PreviewLink) attach(region string, raw json.RawMessage) { l.Region, l.Raw = region, raw }

// CreatePreviewLinkParams share an exposed port.
type CreatePreviewLinkParams struct {
	// Visibility is PreviewTeam or PreviewPublic.
	Visibility string
	// TTLSeconds is how long the link lives, 60 to 86400 (server default 3600); 0 leaves it to the
	// server. A link never outlives its exposure.
	TTLSeconds int
}

// CreatePreviewLink shares your open exposure of port as a URL on the preview domain. The port
// must be exposed first (ExposePort): without an open exposure of yours the answer is 404. The
// server refuses public links where they are off, not in the plan or not offered
// (public_preview_off, public_preview_not_in_plan, public_preview_unavailable).
func (s *SandboxesService) CreatePreviewLink(ctx context.Context, id string, port int, p CreatePreviewLinkParams, opts ...CallOption) (*PreviewLink, error) {
	e, err := seg(id)
	if err != nil {
		return nil, err
	}
	if p.Visibility == "" {
		return nil, &ConfigError{"CreatePreviewLink needs a Visibility (PreviewTeam or PreviewPublic)"}
	}
	body := map[string]any{"visibility": p.Visibility}
	if p.TTLSeconds > 0 {
		body["ttl_seconds"] = p.TTLSeconds
	}
	region := s.c.regionOf(applyCall(opts).region)
	path := "/api/v1/sandbox/instances/" + e + "/ports/" + strconv.Itoa(port) + "/preview-links"
	return getResource[PreviewLink](ctx, s.c, request{method: http.MethodPost, path: path, body: body, region: region}, region)
}

// PublicPreviewStatus is whether a public link can be made to one sandbox now and, if not, why.
type PublicPreviewStatus struct {
	Available bool `json:"available"`
	// Code is why not: public_preview_unavailable, public_preview_not_in_plan, public_preview_off
	// or public_preview_desktop_or_terminal.
	Code   string `json:"code,omitempty"`
	Reason string `json:"reason,omitempty"`
	// ReservedPorts are desktop and terminal ports a public link never serves.
	ReservedPorts []int `json:"reserved_ports"`
}

// PreviewLinkList is a sandbox's live preview links with what a new link may be.
type PreviewLinkList struct {
	Links []PreviewLink
	// Visibilities are the visibilities a new link may have here: [team] while public links are not
	// available, [team public] where they are.
	Visibilities []string
	// Public says whether a public link can be made to this sandbox now.
	Public PublicPreviewStatus
}

// ListPreviewLinks lists the sandbox's live preview links (neither revoked nor expired), newest
// first.
func (s *SandboxesService) ListPreviewLinks(ctx context.Context, id string, opts ...CallOption) (*PreviewLinkList, error) {
	e, err := seg(id)
	if err != nil {
		return nil, err
	}
	region := s.c.regionOf(applyCall(opts).region)
	var raw struct {
		PreviewLinks []json.RawMessage    `json:"preview_links"`
		Visibilities []string             `json:"visibilities"`
		Public       *PublicPreviewStatus `json:"public"`
	}
	if err := s.c.doJSON(ctx, request{method: http.MethodGet, path: "/api/v1/sandbox/instances/" + e + "/preview-links", region: region}, &raw); err != nil {
		return nil, err
	}
	links, err := decodeAll[PreviewLink](raw.PreviewLinks, region)
	if err != nil {
		return nil, err
	}
	out := &PreviewLinkList{Links: links, Visibilities: raw.Visibilities}
	if out.Visibilities == nil {
		out.Visibilities = []string{PreviewTeam}
	}
	if raw.Public != nil {
		out.Public = *raw.Public
	} else {
		out.Public = PublicPreviewStatus{Code: "public_preview_unavailable", Reason: "public links are not available here"}
	}
	if out.Public.ReservedPorts == nil {
		out.Public.ReservedPorts = []int{}
	}
	return out, nil
}

// RevokePreviewLink revokes a preview link; its sessions end with it. Only the person who shared it
// or started the sandbox may.
func (s *SandboxesService) RevokePreviewLink(ctx context.Context, id, linkID string, opts ...CallOption) error {
	p, err := segs(id, linkID)
	if err != nil {
		return err
	}
	return s.c.doJSON(ctx, request{method: http.MethodDelete, path: "/api/v1/sandbox/instances/" + p[0] + "/preview-links/" + p[1], region: applyCall(opts).region}, nil)
}

// PublicPreviewPolicy is the organization's switch for public preview links (off by default) and
// whether public links can be made now. Turning the switch on is done by a person in the console;
// it is read only here.
type PublicPreviewPolicy struct {
	PublicLinks bool `json:"public_links"`
	Available   bool `json:"available"`
	// Code is why not, when Available is false: preview_links_unavailable,
	// public_preview_unavailable, public_preview_not_in_plan or public_preview_off.
	Code          string `json:"code,omitempty"`
	Reason        string `json:"reason,omitempty"`
	ReservedPorts []int  `json:"reserved_ports"`
	UpdatedBy     string `json:"updated_by,omitempty"`
	UpdatedAt     Time   `json:"updated_at"`

	Region string          `json:"-"`
	Raw    json.RawMessage `json:"-"`
}

func (p *PublicPreviewPolicy) attach(region string, raw json.RawMessage) {
	p.Region, p.Raw = region, raw
}

// PublicPreview reads the organization's public preview links switch.
func (p *PolicyService) PublicPreview(ctx context.Context, opts ...CallOption) (*PublicPreviewPolicy, error) {
	region := p.c.regionOf(applyCall(opts).region)
	return getResource[PublicPreviewPolicy](ctx, p.c, request{method: http.MethodGet, path: "/api/v1/sandbox/policy/public-preview", region: region}, region)
}
