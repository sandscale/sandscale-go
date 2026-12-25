// Copyright 2026 Neural Inverse
// SPDX-License-Identifier: Apache-2.0

package sandscale

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// forkTimeout is how long a fork may take: the server allows its own work five minutes.
const forkTimeout = 5*time.Minute + execMargin

// ForkParams fork a running microVM sandbox. Children have the size of their parent: there is no
// size to give (the server refuses one with fork_size_fixed; start separate sandboxes of another
// size instead).
type ForkParams struct {
	// Count is how many children, 1 to the deployment's bound (16 by default).
	Count int
	// TTLSeconds is each child's time to live; 0 gives the parent's.
	TTLSeconds int
	// PrivateNetwork false keeps the children out of the parent's private network. Nil leaves it to
	// the server, which joins them to it with the parent's services.
	PrivateNetwork *bool
	// VaultEnv re-grants the parent's Vault variables, read again as the caller for each child. A
	// parent given Vault values forks only when this names exactly its variables.
	VaultEnv []VaultEnvRef
	// ForUser forks it for a teammate (their user id or email); the children are theirs. It needs
	// CopyAcknowledged, a person in their own sign-in session, and the organization's setting
	// allowing it: an API key is refused with person_required.
	ForUser string
	// CopyAcknowledged says you understand the files and environment variables are copied to the
	// teammate as they are. Sent only with ForUser.
	CopyAcknowledged bool
}

// ForkChild is one child of a fork.
type ForkChild struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// ForkPerson is the teammate a fork was made for.
type ForkPerson struct {
	UserID string `json:"user_id"`
	Label  string `json:"label"`
}

// Notice is a message that came with an answer: something to know, not a failure.
type Notice struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Fork is a fork of a sandbox and its children. Use a child's id with the sandbox calls.
type Fork struct {
	ID       string `json:"id"`
	ParentID string `json:"parent_id"`
	// Status is "forking", "done", "partial" or "failed".
	Status    string      `json:"status"`
	Requested int         `json:"requested"`
	Started   int         `json:"started"`
	CreatedBy string      `json:"created_by,omitempty"`
	ForUser   *ForkPerson `json:"for_user,omitempty"`
	CreatedAt Time        `json:"created_at"`
	Children  []ForkChild `json:"children"`
	Failure   string      `json:"failure,omitempty"`
	Notices   []Notice    `json:"notices,omitempty"`
	// ParentStoppedMS is how long the parent was stopped while its memory and disk were copied.
	ParentStoppedMS int64 `json:"parent_stopped_ms,omitempty"`
	// RegrantedVaultEnv names the Vault variables the fork re-granted.
	RegrantedVaultEnv []string `json:"regranted_vault_env,omitempty"`

	Region string          `json:"-"`
	Raw    json.RawMessage `json:"-"`
}

func (f *Fork) attach(region string, raw json.RawMessage) { f.Region, f.Raw = region, raw }

// Fork forks a running microVM sandbox into p.Count sandboxes from one memory snapshot, each with
// a copy of its disk. Children that did not start are listed with their error; the call fails only
// when none started (an *APIError with code fork_failed).
func (s *SandboxesService) Fork(ctx context.Context, id string, p ForkParams, opts ...CallOption) (*Fork, error) {
	e, err := seg(id)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"count": p.Count}
	if p.TTLSeconds > 0 {
		body["ttl_seconds"] = p.TTLSeconds
	}
	if p.PrivateNetwork != nil {
		body["private_network"] = *p.PrivateNetwork
	}
	if len(p.VaultEnv) > 0 {
		body["vault_env"] = p.VaultEnv
	}
	if p.ForUser != "" {
		body["for_user"] = p.ForUser
		body["copy_acknowledged"] = p.CopyAcknowledged
	}
	region := s.c.regionOf(applyCall(opts).region)
	return getResource[Fork](ctx, s.c, request{method: http.MethodPost, path: "/api/v1/sandbox/instances/" + e + "/fork", body: body, timeout: forkTimeout, region: region}, region)
}

// GetFork reads a fork and its children. Only the person who made the fork, or someone who can
// manage sandboxes in the organization, can.
func (s *SandboxesService) GetFork(ctx context.Context, forkID string, opts ...CallOption) (*Fork, error) {
	e, err := seg(forkID)
	if err != nil {
		return nil, err
	}
	region := s.c.regionOf(applyCall(opts).region)
	return getResource[Fork](ctx, s.c, request{method: http.MethodGet, path: "/api/v1/sandbox/forks/" + e, region: region}, region)
}

// ListForksParams page the forks of a sandbox.
type ListForksParams struct {
	// Limit is the page size, at most 50 (server default 20).
	Limit  int
	Cursor string
}

// ForkList is one page of the forks made from a sandbox, newest first.
type ForkList struct {
	Data       []Fork
	NextCursor string
	HasMore    bool
}

// ListForks lists the forks made from a sandbox, each with its children.
func (s *SandboxesService) ListForks(ctx context.Context, id string, p ListForksParams, opts ...CallOption) (*ForkList, error) {
	e, err := seg(id)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	if p.Limit > 0 {
		q.Set("limit", strconv.Itoa(p.Limit))
	}
	if p.Cursor != "" {
		q.Set("cursor", p.Cursor)
	}
	region := s.c.regionOf(applyCall(opts).region)
	var raw struct {
		Data       []json.RawMessage `json:"data"`
		NextCursor *string           `json:"next_cursor"`
		HasMore    bool              `json:"has_more"`
	}
	if err := s.c.doJSON(ctx, request{method: http.MethodGet, path: "/api/v1/sandbox/instances/" + e + "/forks", query: q, region: region}, &raw); err != nil {
		return nil, err
	}
	data, err := decodeAll[Fork](raw.Data, region)
	if err != nil {
		return nil, err
	}
	out := &ForkList{Data: data, HasMore: raw.HasMore}
	if raw.NextCursor != nil {
		out.NextCursor = *raw.NextCursor
	}
	return out, nil
}
