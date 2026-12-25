// Copyright 2026 Neural Inverse
// SPDX-License-Identifier: Apache-2.0

package sandscale

import (
	"context"
	"encoding/json"
	"net/http"
)

// Private networks between sandboxes: a sandbox that joins reaches the services other members
// offer by name, inside one worker. The server decides who may join, which network and what each
// box reaches. Changing the organization's setting, closing a network (kill) and lifting a kill
// need a person who re-verifies in the console; they are not part of this SDK.

// Scopes of a private network.
const (
	// PrivateNetworkOwnBoxes connects one person's own sandboxes.
	PrivateNetworkOwnBoxes = "own_boxes"
	// PrivateNetworkProject connects every sandbox of one project.
	PrivateNetworkProject = "project"
)

// PrivateService is one service a sandbox offers on its private network: a name (reached as
// name.scope.internal by the network's other boxes) and a TCP port.
type PrivateService struct {
	Name string `json:"name"`
	Port int    `json:"port"`
}

// PrivateNetworkMembership is a sandbox's membership after a join or a leave. NetworkID is empty
// when the sandbox is in none.
type PrivateNetworkMembership struct {
	SandboxID string `json:"sandbox_id"`
	NetworkID string `json:"network_id,omitempty"`
	// Scope is PrivateNetworkOwnBoxes or PrivateNetworkProject.
	Scope    string `json:"scope,omitempty"`
	JoinedAt Time   `json:"joined_at"`

	Region string          `json:"-"`
	Raw    json.RawMessage `json:"-"`
}

func (m *PrivateNetworkMembership) attach(region string, raw json.RawMessage) {
	m.Region, m.Raw = region, raw
}

// PrivateServiceRef is a service another member offers that the sandbox reaches.
type PrivateServiceRef struct {
	Names []string `json:"names"`
	// Address is a loopback address (127.77.0.0/16) inside the sandbox.
	Address   string `json:"address"`
	Port      int    `json:"port"`
	SandboxID string `json:"sandbox_id"`
}

// PrivateServices is what a sandbox offers and what it reaches.
type PrivateServices struct {
	SandboxID string              `json:"sandbox_id"`
	NetworkID string              `json:"network_id,omitempty"`
	Services  []PrivateService    `json:"services"`
	Reaches   []PrivateServiceRef `json:"reaches"`

	Region string          `json:"-"`
	Raw    json.RawMessage `json:"-"`
}

func (p *PrivateServices) attach(region string, raw json.RawMessage) { p.Region, p.Raw = region, raw }

// PrivateNetworkMember is one member of a private network, with today's traffic (UTC).
type PrivateNetworkMember struct {
	SandboxID     string           `json:"sandbox_id"`
	Name          string           `json:"name,omitempty"`
	UserID        string           `json:"user_id,omitempty"`
	Status        string           `json:"status"`
	JoinedAt      Time             `json:"joined_at"`
	Services      []PrivateService `json:"services"`
	BytesInToday  int64            `json:"bytes_in_today"`
	BytesOutToday int64            `json:"bytes_out_today"`
}

// PrivateNetwork is a network, its members and whether an administrator closed it.
type PrivateNetwork struct {
	// NetworkID is "p:<project id>" or "u:<person id>".
	NetworkID string `json:"network_id"`
	// Scope is PrivateNetworkOwnBoxes or PrivateNetworkProject.
	Scope   string                 `json:"scope"`
	Killed  bool                   `json:"killed"`
	Members []PrivateNetworkMember `json:"members"`

	Region string          `json:"-"`
	Raw    json.RawMessage `json:"-"`
}

func (n *PrivateNetwork) attach(region string, raw json.RawMessage) { n.Region, n.Raw = region, raw }

// PrivateNetworkList is the networks the caller sees.
type PrivateNetworkList struct {
	// OrganizationKilled is true while an administrator has closed every network.
	OrganizationKilled bool             `json:"organization_killed"`
	Networks           []PrivateNetwork `json:"networks"`

	Region string          `json:"-"`
	Raw    json.RawMessage `json:"-"`
}

func (l *PrivateNetworkList) attach(region string, raw json.RawMessage) {
	l.Region, l.Raw = region, raw
}

// PrivateNetworkPolicy is the organization's private network setting (off by default). It is
// read only here: a person changes it in the console.
type PrivateNetworkPolicy struct {
	// Mode is "off", PrivateNetworkOwnBoxes or PrivateNetworkProject.
	Mode string `json:"mode"`
	// WiderPeers is whether a box may reach boxes whose egress is wider than its own.
	WiderPeers bool `json:"wider_peers"`
	// Projects maps a project id to a mode that narrows the organization's for its boxes.
	Projects map[string]string `json:"projects"`
	// PlanScope is the widest mode the plan offers.
	PlanScope string `json:"plan_scope,omitempty"`
	// Available is false where the deployment does not offer private networking.
	Available bool `json:"available"`

	Region string          `json:"-"`
	Raw    json.RawMessage `json:"-"`
}

func (p *PrivateNetworkPolicy) attach(region string, raw json.RawMessage) {
	p.Region, p.Raw = region, raw
}

// PrivateNetworksService reads the private networks of your sandboxes and the organization's
// setting.
type PrivateNetworksService struct{ c *Client }

// List lists the private networks of your sandboxes (every network of the organization for an
// administrator), with their members, the services they offer and today's traffic.
func (n *PrivateNetworksService) List(ctx context.Context, opts ...CallOption) (*PrivateNetworkList, error) {
	region := n.c.regionOf(applyCall(opts).region)
	return getResource[PrivateNetworkList](ctx, n.c, request{method: http.MethodGet, path: "/api/v1/sandbox/private-networks", region: region}, region)
}

// Get returns one private network you see; networkID is "p:<project id>" or "u:<person id>".
func (n *PrivateNetworksService) Get(ctx context.Context, networkID string, opts ...CallOption) (*PrivateNetwork, error) {
	e, err := seg(networkID)
	if err != nil {
		return nil, err
	}
	region := n.c.regionOf(applyCall(opts).region)
	return getResource[PrivateNetwork](ctx, n.c, request{method: http.MethodGet, path: "/api/v1/sandbox/private-networks/" + e, region: region}, region)
}

// Policy reads the organization's private network setting.
func (n *PrivateNetworksService) Policy(ctx context.Context, opts ...CallOption) (*PrivateNetworkPolicy, error) {
	region := n.c.regionOf(applyCall(opts).region)
	return getResource[PrivateNetworkPolicy](ctx, n.c, request{method: http.MethodGet, path: "/api/v1/sandbox/policy/private-network", region: region}, region)
}

// JoinPrivateNetwork joins a running sandbox to the private network its scope gives it (its
// project's, or its owner's own boxes). Joining again answers the current membership. The server
// refuses a join when private networking is off (private_network_off), not in the plan
// (private_network_not_in_plan), closed by an administrator (private_network_killed) or not
// allowed for the sandbox.
func (s *SandboxesService) JoinPrivateNetwork(ctx context.Context, id string, opts ...CallOption) (*PrivateNetworkMembership, error) {
	return s.membership(ctx, id, http.MethodPost, opts)
}

// LeavePrivateNetwork takes a sandbox out of its private network. A sandbox in none answers
// without a network id.
func (s *SandboxesService) LeavePrivateNetwork(ctx context.Context, id string, opts ...CallOption) (*PrivateNetworkMembership, error) {
	return s.membership(ctx, id, http.MethodDelete, opts)
}

func (s *SandboxesService) membership(ctx context.Context, id, method string, opts []CallOption) (*PrivateNetworkMembership, error) {
	e, err := seg(id)
	if err != nil {
		return nil, err
	}
	region := s.c.regionOf(applyCall(opts).region)
	return getResource[PrivateNetworkMembership](ctx, s.c, request{method: method, path: "/api/v1/sandbox/instances/" + e + "/private-network", region: region}, region)
}

// PrivateServices returns what a sandbox offers on its private network and the services of other
// boxes it reaches now.
func (s *SandboxesService) PrivateServices(ctx context.Context, id string, opts ...CallOption) (*PrivateServices, error) {
	e, err := seg(id)
	if err != nil {
		return nil, err
	}
	region := s.c.regionOf(applyCall(opts).region)
	return getResource[PrivateServices](ctx, s.c, request{method: http.MethodGet, path: "/api/v1/sandbox/instances/" + e + "/services", region: region}, region)
}

// SetPrivateServices replaces what a sandbox offers on its private network (at most 16 services);
// an empty list offers nothing. The network's other boxes get the change at once.
func (s *SandboxesService) SetPrivateServices(ctx context.Context, id string, services []PrivateService, opts ...CallOption) (*PrivateServices, error) {
	e, err := seg(id)
	if err != nil {
		return nil, err
	}
	if services == nil {
		services = []PrivateService{}
	}
	region := s.c.regionOf(applyCall(opts).region)
	body := map[string]any{"services": services}
	return getResource[PrivateServices](ctx, s.c, request{method: http.MethodPut, path: "/api/v1/sandbox/instances/" + e + "/services", body: body, region: region}, region)
}
