// Copyright 2026 Neural Inverse
// SPDX-License-Identifier: Apache-2.0

package sandscale

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// rc is a client whose regions "us" and "eu" both point at the mock.
func (m *mock) rc() *Client {
	return m.client(WithRegionURLs(map[string]string{"us": m.srv.URL, "eu": m.srv.URL}))
}

func (m *mock) idemKeys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.keys...)
}

func TestComputeActivity(t *testing.T) {
	m := newMock(t)
	m.json("GET /api/v1/sandbox/compute-activity", 200, `{"from":"2026-12-01","to":"2026-12-24","scope":"organization","scopes":["me","organization"],
		"kinds":[{"kind":"sandbox_command","group":"sandboxes","label":"sandbox commands"}],
		"groups":[{"id":"all","label":"All","total":5,"vcpu_hours":1.5,"headline":"5 compute actions in the last 24 days, by everyone",
		"busiest":{"date":"2026-12-20","count":3,"text":"3 actions on Dec 20"},
		"days":[{"date":"2026-12-20","count":3,"kinds":{"sandbox_command":3},"vcpu_hours":1.25,"summary":"3 sandbox commands"}]},
		{"id":"workspaces","label":"Workspaces","total":0,"vcpu_hours":0,"headline":"none","days":[]}]}`)
	a, err := m.rc().Sandboxes.ComputeActivity(ctx(), ComputeActivityParams{Days: 24, Scope: ComputeScopeOrganization}, WithRegion("us"))
	if err != nil {
		t.Fatal(err)
	}
	if r := m.last(); r.Query != "days=24&scope=organization" {
		t.Fatalf("query %q", r.Query)
	}
	g := a.Groups[0]
	if a.From != "2026-12-01" || a.Scope != "organization" || len(a.Scopes) != 2 || a.Kinds[0].Group != "sandboxes" || a.Region != "us" || len(a.Raw) == 0 {
		t.Fatalf("answer %+v", a)
	}
	if g.ID != "all" || g.Total != 5 || g.VCPUHours != 1.5 || g.Busiest == nil || g.Busiest.Count != 3 ||
		len(g.Days) != 1 || g.Days[0].Kinds["sandbox_command"] != 3 || g.Days[0].VCPUHours != 1.25 || g.Days[0].Summary == "" {
		t.Fatalf("group %+v", g)
	}
	if a.Groups[1].Busiest != nil {
		t.Fatalf("busiest should be absent: %+v", a.Groups[1])
	}
	// The defaults leave the query out.
	if _, err := m.rc().Sandboxes.ComputeActivity(ctx(), ComputeActivityParams{}); err != nil || m.last().Query != "" {
		t.Fatalf("query %q err %v", m.last().Query, err)
	}
	// A Member asking for the organization is refused by the server.
	m.json("GET /api/v1/sandbox/compute-activity", 403, `{"error":{"code":"forbidden","message":"Owners and Administrators only"}}`)
	_, err = m.rc().Sandboxes.ComputeActivity(ctx(), ComputeActivityParams{Scope: ComputeScopeOrganization})
	if api, ok := AsAPIError(err); !ok || api.Code != "forbidden" || !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("err %v", err)
	}
}

func TestPrivateNetworks(t *testing.T) {
	m := newMock(t)
	c := m.rc()
	m.json("GET /api/v1/sandbox/policy/private-network", 200, `{"mode":"own_boxes","wider_peers":false,"projects":{"p1":"off"},"plan_scope":"project","available":true}`)
	pol, err := c.PrivateNetworks.Policy(ctx())
	if err != nil || pol.Mode != "own_boxes" || pol.WiderPeers || pol.Projects["p1"] != "off" || pol.PlanScope != "project" || !pol.Available {
		t.Fatalf("%+v %v", pol, err)
	}
	m.json("GET /api/v1/sandbox/private-networks", 200, `{"organization_killed":false,"networks":[{"network_id":"u:me","scope":"own_boxes","killed":false,
		"members":[{"sandbox_id":"sb1","name":"api","status":"running","joined_at":"2026-12-20T10:00:00Z","services":[{"name":"db","port":5432}],"bytes_in_today":10,"bytes_out_today":20}]}]}`)
	list, err := c.PrivateNetworks.List(ctx())
	if err != nil || len(list.Networks) != 1 || list.OrganizationKilled {
		t.Fatalf("%+v %v", list, err)
	}
	mem := list.Networks[0].Members[0]
	if mem.SandboxID != "sb1" || mem.Services[0].Port != 5432 || mem.BytesOutToday != 20 || mem.JoinedAt.Year() != 2026 {
		t.Fatalf("%+v", mem)
	}
	m.json("GET /api/v1/sandbox/private-networks/p:proj1", 200, `{"network_id":"p:proj1","scope":"project","killed":true,"members":[]}`)
	n, err := c.PrivateNetworks.Get(ctx(), "p:proj1")
	if err != nil || !n.Killed || n.Scope != PrivateNetworkProject {
		t.Fatalf("%+v %v", n, err)
	}
	if _, err := c.PrivateNetworks.Get(ctx(), ""); !errors.As(err, new(*ConfigError)) {
		t.Fatalf("empty id: %v", err)
	}

	m.json("POST /api/v1/sandbox/instances/sb1/private-network", 200, `{"sandbox_id":"sb1","network_id":"u:me","scope":"own_boxes","joined_at":"2026-12-20T10:00:00Z"}`)
	j, err := c.Sandboxes.JoinPrivateNetwork(ctx(), "sb1", WithRegion("eu"))
	if err != nil || j.NetworkID != "u:me" || j.Scope != PrivateNetworkOwnBoxes || j.Region != "eu" {
		t.Fatalf("%+v %v", j, err)
	}
	m.json("DELETE /api/v1/sandbox/instances/sb1/private-network", 200, `{"sandbox_id":"sb1"}`)
	l, err := c.Sandboxes.LeavePrivateNetwork(ctx(), "sb1")
	if err != nil || l.NetworkID != "" || !l.JoinedAt.IsZero() {
		t.Fatalf("%+v %v", l, err)
	}

	m.json("GET /api/v1/sandbox/instances/sb1/services", 200, `{"sandbox_id":"sb1","network_id":"u:me","services":[{"name":"web","port":8080}],
		"reaches":[{"names":["db.own.internal"],"address":"127.77.0.2","port":5432,"sandbox_id":"sb2"}]}`)
	sv, err := c.Sandboxes.PrivateServices(ctx(), "sb1")
	if err != nil || sv.Services[0].Name != "web" || sv.Reaches[0].Address != "127.77.0.2" || sv.Reaches[0].SandboxID != "sb2" {
		t.Fatalf("%+v %v", sv, err)
	}
	m.json("PUT /api/v1/sandbox/instances/sb1/services", 200, `{"sandbox_id":"sb1","services":[],"reaches":[]}`)
	if _, err := c.Sandboxes.SetPrivateServices(ctx(), "sb1", nil); err != nil {
		t.Fatal(err)
	}
	if got := bodyOf(t, m.last()); !reflect.DeepEqual(got, map[string]any{"services": []any{}}) {
		t.Fatalf("an empty list offers nothing, not null: %s", m.last().Body)
	}
	if _, err := c.Sandboxes.SetPrivateServices(ctx(), "sb1", []PrivateService{{Name: "web", Port: 8080}}); err != nil {
		t.Fatal(err)
	}
	if got := bodyOf(t, m.last()); !reflect.DeepEqual(got, map[string]any{"services": []any{map[string]any{"name": "web", "port": float64(8080)}}}) {
		t.Fatalf("body %s", m.last().Body)
	}

	// The server's refusals.
	m.json("POST /api/v1/sandbox/instances/sb1/private-network", 403, `{"error":{"code":"private_network_off","message":"private networking is off"}}`)
	if _, err := c.Sandboxes.JoinPrivateNetwork(ctx(), "sb1"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("off: %v", err)
	}
	m.json("POST /api/v1/sandbox/instances/sb1/private-network", 403, `{"error":{"code":"private_network_not_in_plan","message":"not in your plan"}}`)
	if _, err := c.Sandboxes.JoinPrivateNetwork(ctx(), "sb1"); !errors.Is(err, ErrEntitlement) {
		t.Fatalf("not in plan: %v", err)
	}
}

func TestCreateWithPrivateNetworkAndServices(t *testing.T) {
	m := newMock(t)
	m.json("POST /api/v1/sandbox/instances", 201, `{"id":"sb1","status":"running"}`)
	_, err := m.rc().Sandboxes.Create(ctx(), CreateSandboxParams{PrivateNetwork: true, Services: []PrivateService{{Name: "web", Port: 3000}}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"private_network": true, "services": []any{map[string]any{"name": "web", "port": float64(3000)}}}
	if got := bodyOf(t, m.last()); !reflect.DeepEqual(got, want) {
		t.Fatalf("body %v", got)
	}
}

func TestOpenWebNetworkMode(t *testing.T) {
	m := newMock(t)
	m.json("POST /api/v1/sandbox/instances", 201, `{"id":"sb1","status":"running","network":"open_web","disk_mb":10240,"start":"cold"}`)
	box, err := m.rc().Sandboxes.Create(ctx(), CreateSandboxParams{Network: NetworkOpenWeb, NetworkHosts: []string{"example.com"}, NetworkPresets: []string{"npm"}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"network": "open_web", "network_hosts": []any{"example.com"}, "network_presets": []any{"npm"}}
	if got := bodyOf(t, m.last()); !reflect.DeepEqual(got, want) {
		t.Fatalf("body %v", got)
	}
	if box.Network != "open_web" || box.DiskMB != 10240 || box.Start != "cold" {
		t.Fatalf("%+v", box)
	}

	m.json("GET /api/v1/sandbox/open-web", 200, `{"offered":false,"reason":"network_not_in_plan","organization_switch":"on","requirements":["a paid plan"],"plan":"free",
		"limits":{"mbps":100,"bytes_per_second":12500000,"max_connections":200,"new_connections_per_second":20.5,"new_connections_burst":40,"daily_cap_bytes":1000},
		"usage":{"day":"2026-12-26","cap_bytes":1000,"reserved_bytes":1,"used_bytes":2,"reset_at":"2026-12-27T00:00:00Z","reached":false,"month":"2026-12","month_cap_bytes":9000,"month_used_bytes":3,"month_reset_at":"2027-01-01T00:00:00Z","month_reached":false},
		"ports":[80,443],"mail_ports_blocked":[25,465,587],"known_bad_entries":1200,"metering":"daily_and_monthly_cap"}`)
	ow, err := m.rc().Sandboxes.OpenWeb(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if ow.Offered || ow.Reason != "network_not_in_plan" || ow.OrganizationSwitch != "on" || !reflect.DeepEqual(ow.Ports, []int{80, 443}) ||
		ow.Limits == nil || ow.Limits.NewConnectionsPerSecond != 20.5 || ow.Usage == nil || ow.Usage.MonthCapBytes != 9000 || ow.Usage.ResetAt.Year() != 2026 ||
		!reflect.DeepEqual(ow.MailPortsBlocked, []int{25, 465, 587}) || ow.KnownBadEntries != 1200 {
		t.Fatalf("%+v", ow)
	}
	m.json("GET /api/v1/sandbox/open-web", 404, `{"error":{"code":"not_found","message":"not a Sandscale organization"}}`)
	if _, err := m.rc().Sandboxes.OpenWeb(ctx()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}

	// network_not_in_plan matches its code and still its family, with its Kind unchanged.
	m.json("POST /api/v1/sandbox/instances", 403, `{"error":{"code":"network_not_in_plan","message":"open web needs a paid plan"}}`)
	_, err = m.rc().Sandboxes.Create(ctx(), CreateSandboxParams{Network: NetworkOpenWeb})
	api, ok := AsAPIError(err)
	if !ok || api.Kind != KindEntitlement || !errors.Is(err, ErrNetworkNotInPlan) || !errors.Is(err, ErrEntitlement) || errors.Is(err, ErrPermissionDenied) || errors.Is(err, ErrImageUpdating) {
		t.Fatalf("%v %+v", err, api)
	}
}

func TestPortsAndPreviewLinks(t *testing.T) {
	m := newMock(t)
	c := m.rc()
	m.json("POST /api/v1/sandbox/instances/sb1/ports", 201, `{"id":"x1","instance_id":"sb1","port":3000,"protocol":"tcp","status":"open","created_at":"2026-12-26T10:00:00Z","expires_at":"2026-12-26T11:00:00Z","connect_path":"/api/v1/sandbox/instances/sb1/ports/3000/connect","subprotocol":"sandscale-port-forward.v1"}`)
	ex, err := c.Sandboxes.ExposePort(ctx(), "sb1", ExposePortParams{Port: 3000, TTLSeconds: 3600})
	if err != nil || ex.ID != "x1" || ex.Port != 3000 || ex.Status != "open" || ex.ExpiresAt.Hour() != 11 || ex.Subprotocol == "" {
		t.Fatalf("%+v %v", ex, err)
	}
	if got := bodyOf(t, m.last()); !reflect.DeepEqual(got, map[string]any{"port": float64(3000), "ttl_seconds": float64(3600)}) {
		t.Fatalf("body %v", got)
	}
	m.json("GET /api/v1/sandbox/instances/sb1/ports", 200, `{"ports":[{"id":"x1","port":3000,"status":"open"},{"id":"x2","port":8080,"status":"open"}]}`)
	ports, err := c.Sandboxes.ListPorts(ctx(), "sb1")
	if err != nil || len(ports) != 2 || ports[1].Port != 8080 {
		t.Fatalf("%+v %v", ports, err)
	}
	m.json("DELETE /api/v1/sandbox/instances/sb1/ports/3000", 204, ``)
	if err := c.Sandboxes.ClosePort(ctx(), "sb1", 3000); err != nil {
		t.Fatal(err)
	}

	m.json("POST /api/v1/sandbox/instances/sb1/ports/3000/preview-links", 201, `{"id":"l1","instance_id":"sb1","exposure_id":"x1","port":3000,"visibility":"team","url":"https://abc.preview.example/","status":"active","created_at":"2026-12-26T10:00:00Z","expires_at":"2026-12-26T11:00:00Z"}`)
	link, err := c.Sandboxes.CreatePreviewLink(ctx(), "sb1", 3000, CreatePreviewLinkParams{Visibility: PreviewTeam, TTLSeconds: 600})
	if err != nil || link.ID != "l1" || link.URL != "https://abc.preview.example/" || link.Visibility != "team" || link.Status != "active" || link.Port != 3000 || link.ExposureID != "x1" {
		t.Fatalf("%+v %v", link, err)
	}
	if got := bodyOf(t, m.last()); !reflect.DeepEqual(got, map[string]any{"visibility": "team", "ttl_seconds": float64(600)}) {
		t.Fatalf("body %v", got)
	}
	if _, err := c.Sandboxes.CreatePreviewLink(ctx(), "sb1", 3000, CreatePreviewLinkParams{}); !errors.As(err, new(*ConfigError)) {
		t.Fatalf("no visibility: %v", err)
	}
	// No open exposure of the caller's on that port.
	m.json("POST /api/v1/sandbox/instances/sb1/ports/9999/preview-links", 404, `{"error":{"code":"not_found","message":"no open exposure on that port"}}`)
	if _, err := c.Sandboxes.CreatePreviewLink(ctx(), "sb1", 9999, CreatePreviewLinkParams{Visibility: PreviewTeam}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	// A public link where the organization's switch is off.
	m.json("POST /api/v1/sandbox/instances/sb1/ports/3000/preview-links", 403, `{"error":{"code":"public_preview_off","message":"public links are off"}}`)
	if _, err := c.Sandboxes.CreatePreviewLink(ctx(), "sb1", 3000, CreatePreviewLinkParams{Visibility: PreviewPublic}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("%v", err)
	}

	m.json("GET /api/v1/sandbox/instances/sb1/preview-links", 200, `{"preview_links":[{"id":"l1","port":3000,"visibility":"team","url":"https://abc.preview.example/","status":"active"}],
		"visibilities":["team"],"public":{"available":false,"code":"public_preview_off","reason":"off","reserved_ports":[22,3389]}}`)
	list, err := c.Sandboxes.ListPreviewLinks(ctx(), "sb1")
	if err != nil || len(list.Links) != 1 || !reflect.DeepEqual(list.Visibilities, []string{"team"}) || list.Public.Available ||
		list.Public.Code != "public_preview_off" || !reflect.DeepEqual(list.Public.ReservedPorts, []int{22, 3389}) {
		t.Fatalf("%+v %v", list, err)
	}
	m.json("GET /api/v1/sandbox/instances/sb1/preview-links", 200, `{"preview_links":[]}`)
	list, err = c.Sandboxes.ListPreviewLinks(ctx(), "sb1")
	if err != nil || len(list.Links) != 0 || !reflect.DeepEqual(list.Visibilities, []string{"team"}) || list.Public.Available || list.Public.Code != "public_preview_unavailable" {
		t.Fatalf("defaults %+v %v", list, err)
	}
	m.json("DELETE /api/v1/sandbox/instances/sb1/preview-links/l1", 204, ``)
	if err := c.Sandboxes.RevokePreviewLink(ctx(), "sb1", "l1"); err != nil {
		t.Fatal(err)
	}
	if err := c.Sandboxes.RevokePreviewLink(ctx(), "sb1", ""); !errors.As(err, new(*ConfigError)) {
		t.Fatalf("empty link id: %v", err)
	}

	m.json("GET /api/v1/sandbox/policy/public-preview", 200, `{"public_links":false,"available":false,"code":"public_preview_not_in_plan","reason":"Free plan","reserved_ports":[22],"updated_at":"2026-12-01T00:00:00Z"}`)
	pp, err := c.Policy.PublicPreview(ctx())
	if err != nil || pp.PublicLinks || pp.Available || pp.Code != "public_preview_not_in_plan" || !reflect.DeepEqual(pp.ReservedPorts, []int{22}) || pp.UpdatedAt.Month() != 12 {
		t.Fatalf("%+v %v", pp, err)
	}
}

func TestFastStartFromARepository(t *testing.T) {
	m := newMock(t)
	m.json("POST /api/v1/sandbox/instances", 201, `{"id":"sb1","status":"running","start":"cold","repo":{"repository":"acme/app","ref":"main","commit":"0123abc","dir":"/workspace/app","public":true,"host":"github.com","mode":"read","clone_ms":812,
		"caches":[{"ecosystem":"npm","lockfile":"package-lock.json","status":"restored","saved_by":"u1"},{"ecosystem":"gomod","lockfile":"go.sum","status":"skipped","reason":"too large"}]}}`)
	box, err := m.rc().Sandboxes.Create(ctx(), CreateSandboxParams{Template: "builtin:node", Repo: "https://github.com/acme/app", Ref: "main", Caches: true})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"template_id": "builtin:node", "repo": "https://github.com/acme/app", "ref": "main", "caches": true}
	if got := bodyOf(t, m.last()); !reflect.DeepEqual(got, want) {
		t.Fatalf("body %v", got)
	}
	r := box.Repo
	if r == nil || r.Repository != "acme/app" || r.Commit != "0123abc" || r.Dir != "/workspace/app" || !r.Public || r.Host != "github.com" || r.Mode != "read" || r.CloneMS != 812 ||
		len(r.Caches) != 2 || r.Caches[0].SavedBy != "u1" || r.Caches[1].Reason != "too large" {
		t.Fatalf("%+v", r)
	}
	// Nothing about the repository is sent when none is named.
	if _, err := m.rc().Sandboxes.Create(ctx(), CreateSandboxParams{}); err != nil || string(m.last().Body) != "{}" {
		t.Fatalf("%s %v", m.last().Body, err)
	}

	// A private repository no connection covers: 404, nothing started.
	m.json("POST /api/v1/sandbox/instances", 404, `{"error":{"code":"repository_not_covered","message":"not public and no connection covers it"}}`)
	_, err = m.rc().Sandboxes.Create(ctx(), CreateSandboxParams{Repo: "acme/private"})
	if !errors.Is(err, ErrRepositoryNotCovered) || !errors.Is(err, ErrNotFound) || errors.Is(err, ErrRepoNotPublic) {
		t.Fatalf("%v", err)
	}
	// The repository relay's answer, if a caller meets it in a message or an error body.
	e := parseError(404, "Not Found", []byte(`{"error":{"code":"repo_not_public","message":"not public"}}`), http.Header{}, time.Unix(0, 0))
	if !errors.Is(e, ErrRepoNotPublic) || e.Kind != KindNotFound || !errors.Is(e, ErrNotFound) {
		t.Fatalf("%+v", e)
	}
}

func TestImageUpdatingIsRetriedWithTheStartsOneKey(t *testing.T) {
	m := newMock(t)
	var n atomic.Int32
	m.on("POST /api/v1/sandbox/instances", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if n.Add(1) < 3 {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(503)
			fmt.Fprint(w, `{"error":{"code":"image_updating","message":"Sandscale is updating the builtin:node image"}}`)
			return
		}
		w.WriteHeader(201)
		fmt.Fprint(w, `{"id":"sb1","status":"running"}`)
	})
	var waits []time.Duration
	c := m.rc()
	c.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	box, err := c.Sandboxes.Create(ctx(), CreateSandboxParams{Template: "builtin:node"})
	if err != nil || box.ID != "sb1" {
		t.Fatalf("%v %v", box, err)
	}
	keys := m.idemKeys()
	if len(keys) != 3 || keys[0] == "" || keys[0] != keys[1] || keys[1] != keys[2] {
		t.Fatalf("one key on every attempt: %v", keys)
	}
	if !reflect.DeepEqual(waits, []time.Duration{30 * time.Second, 30 * time.Second}) {
		t.Fatalf("waits the server's Retry-After: %v", waits)
	}

	// Out of retries, the error is typed and carries the wait.
	m.json("POST /api/v1/sandbox/instances", 503, `{"error":{"code":"image_updating","message":"updating"}}`)
	m.on("POST /api/v1/sandbox/instances", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(503)
		fmt.Fprint(w, `{"error":{"code":"image_updating","message":"updating"}}`)
	})
	_, err = c.Sandboxes.Create(ctx(), CreateSandboxParams{Template: "builtin:node"}, WithIdempotencyKey("mine-1"))
	api, ok := AsAPIError(err)
	if !ok || !errors.Is(err, ErrImageUpdating) || api.RetryAfter != 30*time.Second || !api.Retryable() ||
		!errors.Is(err, ErrServiceUnavailable) || !errors.Is(err, ErrServer) || errors.Is(err, ErrSandboxWaking) || api.Kind != KindServiceUnavailable {
		t.Fatalf("%v %+v", err, api)
	}
	if got := m.idemKeys(); got[len(got)-1] != "mine-1" {
		t.Fatalf("the caller's key is sent: %v", got)
	}
}

func TestWritesWithoutAKeyAreNotRetried(t *testing.T) {
	m := newMock(t)
	m.json("POST /api/v1/sandbox/instances/sb1/fork", 503, `{"error":{"code":"provisioner_unavailable","message":"no room"}}`)
	before := m.count()
	if _, err := m.rc().Sandboxes.Fork(ctx(), "sb1", ForkParams{Count: 2}); err == nil {
		t.Fatal("want an error")
	}
	if m.count()-before != 1 {
		t.Fatalf("a fork is sent once, got %d", m.count()-before)
	}
}

func TestSnapshotWaitsUntilReady(t *testing.T) {
	m := newMock(t)
	m.json("POST /api/v1/sandbox/instances/sb1/snapshot", 202, `{"id":"s1","instance_id":"sb1","status":"creating","label":"base"}`)
	var gets atomic.Int32
	m.on("GET /api/v1/sandbox/snapshots/s1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if gets.Add(1) < 3 {
			fmt.Fprint(w, `{"id":"s1","instance_id":"sb1","status":"creating"}`)
			return
		}
		fmt.Fprint(w, `{"id":"s1","instance_id":"sb1","status":"ready","size_bytes":2048,"project_id":"p1","ready_at":"2026-12-26T10:00:00Z"}`)
	})
	c := m.rc()
	snap, err := c.Sandboxes.Snapshot(ctx(), "sb1", SnapshotParams{Label: "base"}, WithRegion("us"), WithWait())
	if err != nil || snap.Status != "ready" || snap.SizeBytes != 2048 || snap.ProjectID != "p1" || snap.ReadyAt.Year() != 2026 || snap.Region != "us" || gets.Load() != 3 {
		t.Fatalf("%+v %v gets=%d", snap, err, gets.Load())
	}
	if k := m.idemKeys(); len(k) != 1 || !strings.HasPrefix(k[0], "snapshot-") {
		t.Fatalf("the snapshot is sent with a key of its own: %v", k)
	}
	// By default the first answer is returned, as in 1.0.
	gets.Store(0)
	snap, err = c.Sandboxes.Snapshot(ctx(), "sb1", SnapshotParams{})
	if err != nil || snap.Status != "creating" || gets.Load() != 0 {
		t.Fatalf("%+v %v", snap, err)
	}
	// A failed snapshot is a typed error with its failure.
	m.json("GET /api/v1/sandbox/snapshots/s1", 200, `{"id":"s1","status":"failed","failure":"disk full"}`)
	_, err = c.Sandboxes.Snapshot(ctx(), "sb1", SnapshotParams{}, WithWait())
	api, ok := AsAPIError(err)
	if !ok || api.Code != "snapshot_failed" || !strings.Contains(api.Message, "disk full") || !errors.Is(err, ErrConflict) {
		t.Fatalf("%v", err)
	}
	// The wait is bounded.
	m.json("GET /api/v1/sandbox/snapshots/s1", 200, `{"id":"s1","status":"creating"}`)
	_, err = c.Sandboxes.Snapshot(ctx(), "sb1", SnapshotParams{}, WithWaitTimeout(time.Nanosecond))
	if api, ok := AsAPIError(err); !ok || api.Code != "timeout" {
		t.Fatalf("%v", err)
	}
}

func TestStartFromASnapshotWaitsForTheRestore(t *testing.T) {
	m := newMock(t)
	m.json("POST /api/v1/sandbox/instances", 202, `{"id":"sb1","status":"restoring","restore":{"snapshot_id":"s1","started_at":"2026-12-26T10:00:00Z"}}`)
	var gets atomic.Int32
	m.on("GET /api/v1/sandbox/instances/sb1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if gets.Add(1) < 3 {
			fmt.Fprint(w, `{"id":"sb1","status":"restoring","restore":{"snapshot_id":"s1"}}`)
			return
		}
		fmt.Fprint(w, `{"id":"sb1","status":"running"}`)
	})
	c := m.rc()
	box, err := c.Sandboxes.Create(ctx(), CreateSandboxParams{SnapshotID: "s1"}, WithWait())
	if err != nil || box.Status != "running" || gets.Load() != 3 {
		t.Fatalf("%+v %v", box, err)
	}
	// By default the restoring box is returned with its restore, as in 1.0.
	gets.Store(0)
	box, err = c.Sandboxes.Create(ctx(), CreateSandboxParams{SnapshotID: "s1"})
	if gets.Load() != 0 {
		t.Fatal("Create read the box while waiting was not asked for")
	}
	if err != nil || box.Status != StatusRestoring || box.Restore == nil || box.Restore.SnapshotID != "s1" || box.Restore.StartedAt.Year() != 2026 {
		t.Fatalf("%+v %v", box, err)
	}
	// A box whose restore failed.
	m.json("GET /api/v1/sandbox/instances/sb1", 200, `{"id":"sb1","status":"terminated","end_reason":"restore_failed","end_summary":"Failed: its /workspace could not be restored"}`)
	_, err = c.Sandboxes.WaitRestored(ctx(), "sb1")
	if api, ok := AsAPIError(err); !ok || api.Code != "snapshot_restore_failed" || !errors.Is(err, ErrConflict) {
		t.Fatalf("%v", err)
	}
	// A restore that never ends.
	m.json("GET /api/v1/sandbox/instances/sb1", 200, `{"id":"sb1","status":"restoring","restore":{"snapshot_id":"s1"}}`)
	_, err = c.Sandboxes.Create(ctx(), CreateSandboxParams{SnapshotID: "s1"}, WithWaitTimeout(time.Nanosecond))
	if api, ok := AsAPIError(err); !ok || api.Code != "timeout" {
		t.Fatalf("%v", err)
	}
}

func TestFork(t *testing.T) {
	m := newMock(t)
	c := m.rc()
	m.json("POST /api/v1/sandbox/instances/sb1/fork", 201, `{"id":"f1","parent_id":"sb1","status":"partial","requested":3,"started":2,"regranted_vault_env":["DB"],"created_by":"u1",
		"for_user":{"user_id":"u2","label":"Ada"},"created_at":"2026-12-26T10:00:00Z","parent_stopped_ms":420,
		"notices":[{"code":"fork_env_copied","message":"env copied"}],
		"children":[{"id":"c1","status":"running"},{"id":"c2","status":"running"},{"id":"c3","status":"failed","error":"no room"}]}`)
	off := false
	f, err := c.Sandboxes.Fork(ctx(), "sb1", ForkParams{Count: 3, TTLSeconds: 300, PrivateNetwork: &off, ForUser: "ada@example.com", CopyAcknowledged: true,
		VaultEnv: []VaultEnvRef{{Name: "DB", Path: "secret/data/db", Field: "password"}}}, WithRegion("us"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"count": float64(3), "ttl_seconds": float64(300), "private_network": false, "for_user": "ada@example.com", "copy_acknowledged": true,
		"vault_env": []any{map[string]any{"name": "DB", "path": "secret/data/db", "field": "password"}}}
	if got := bodyOf(t, m.last()); !reflect.DeepEqual(got, want) {
		t.Fatalf("body %v", got)
	}
	if f.ID != "f1" || f.ParentID != "sb1" || f.Status != "partial" || f.Requested != 3 || f.Started != 2 || len(f.Children) != 3 || f.Children[2].Error != "no room" ||
		f.ForUser == nil || f.ForUser.Label != "Ada" || f.ParentStoppedMS != 420 || f.Notices[0].Code != "fork_env_copied" || !reflect.DeepEqual(f.RegrantedVaultEnv, []string{"DB"}) ||
		f.Region != "us" || f.CreatedAt.Year() != 2026 {
		t.Fatalf("%+v", f)
	}
	// A plain fork sends only the count; private_network is left to the server.
	if _, err := c.Sandboxes.Fork(ctx(), "sb1", ForkParams{Count: 2}); err != nil {
		t.Fatal(err)
	}
	if got := bodyOf(t, m.last()); !reflect.DeepEqual(got, map[string]any{"count": float64(2)}) {
		t.Fatalf("body %v", got)
	}

	m.json("GET /api/v1/sandbox/forks/f1", 200, `{"id":"f1","parent_id":"sb1","status":"done","requested":1,"started":1,"children":[{"id":"c1","status":"running"}]}`)
	g, err := c.Sandboxes.GetFork(ctx(), "f1")
	if err != nil || g.Status != "done" || g.Children[0].ID != "c1" {
		t.Fatalf("%+v %v", g, err)
	}
	m.json("GET /api/v1/sandbox/instances/sb1/forks", 200, `{"data":[{"id":"f2","status":"done","children":[]},{"id":"f1","status":"done","children":[]}],"next_cursor":"nc","has_more":true}`)
	l, err := c.Sandboxes.ListForks(ctx(), "sb1", ListForksParams{Limit: 2, Cursor: "c0"})
	if err != nil || len(l.Data) != 2 || l.NextCursor != "nc" || !l.HasMore || m.last().Query != "cursor=c0&limit=2" {
		t.Fatalf("%+v %v %q", l, err, m.last().Query)
	}

	// A fork's children have the parent's size.
	m.json("POST /api/v1/sandbox/instances/sb1/fork", 400, `{"error":{"code":"fork_size_fixed","message":"children have the parent's size","detail":{"cpu_count":2,"mem_mb":2048,"disk_mb":null}}}`)
	_, err = c.Sandboxes.Fork(ctx(), "sb1", ForkParams{Count: 2})
	api, ok := AsAPIError(err)
	if !ok || !errors.Is(err, ErrForkSizeFixed) || !errors.Is(err, ErrInvalidRequest) || api.Kind != KindInvalidRequest || !strings.Contains(string(api.Details), `"cpu_count":2`) {
		t.Fatalf("%v %+v", err, api)
	}
	// Teammate forks need a person: an API key is refused.
	m.json("POST /api/v1/sandbox/instances/sb1/fork", 403, `{"error":{"code":"person_required","message":"sign in"}}`)
	if _, err := c.Sandboxes.Fork(ctx(), "sb1", ForkParams{Count: 1, ForUser: "x", CopyAcknowledged: true}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("%v", err)
	}
}

func TestUsageAndQuotaFields(t *testing.T) {
	m := newMock(t)
	c := m.rc()
	m.json("GET /api/v1/sandscale/usage", 200, `{"org_id":"org1","month":"2026-12","vcpu_seconds_used":100,"vcpu_seconds_left":900,"running_boxes":2,"running_by_region":{"us1":2},"report_interval_seconds":30,
		"limits":{"plan":"free","max_boxes":3,"vcpu_seconds":360000,"gpus":false,"vcpu_hour_price_micros":50000,"included_vcpu_seconds":0,"fair_use":true,"daily_vcpu_seconds":10800,"ramp_days":7,"ramp_max_boxes":1,"ramp_daily_vcpu_seconds":10800,"trust_github_min_age_days":30},
		"daily":{"window_seconds":86400,"used_vcpu_seconds":10800,"limit_vcpu_seconds":10800,"left_vcpu_seconds":0,"at_cap":true,"retry_at":"2026-12-27T01:00:00Z"},
		"period":{"starts_at":"2026-12-01T00:00:00Z","resets_at":"2027-01-01T00:00:00Z","used_vcpu_seconds":100,"limit_vcpu_seconds":1000,"left_vcpu_seconds":900},
		"included":{"vcpu_seconds":5000,"used_vcpu_seconds":100,"left_vcpu_seconds":4900,"overage":true,"overage_vcpu_hour_price_micros":60000},
		"ramp":{"active":true,"ends_at":"2026-12-30T00:00:00Z","max_boxes":1,"daily_vcpu_seconds":10800,"trust_signals":["email"],"lift_with":["github_account"],"github_min_age_days":30},
		"free":{"claim":"held"},
		"boost":{"active":true,"extra_vcpu_seconds":7200,"used_vcpu_seconds":60,"claimed_at":"2026-12-22T00:00:00Z","ends_at":"2027-01-02T00:00:00Z"},
		"code_mode":{"runs":4,"vcpu_seconds":9}}`)
	u, err := c.Account.Usage(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if u.Month != "2026-12" || u.VCPUSecondsLeft != 900 || u.RunningByRegion["us1"] != 2 || u.ReportIntervalSeconds != 30 || u.OrgID != "org1" ||
		u.Limits == nil || u.Limits.Plan != "free" || u.Limits.MaxBoxes != 3 || !u.Limits.FairUse || u.Limits.DailyVCPUSeconds != 10800 || u.Limits.TrustGitHubMinAgeDays != 30 ||
		u.Daily == nil || !u.Daily.AtCap || u.Daily.RetryAt.Day() != 27 ||
		u.Period == nil || u.Period.LeftVCPUSeconds != 900 || u.Period.ResetsAt.Year() != 2027 ||
		u.Included == nil || !u.Included.Overage || u.Included.LeftVCPUSeconds != 4900 || u.Included.OverageVCPUHourPriceMicros != 60000 ||
		u.Ramp == nil || !u.Ramp.Active || u.Ramp.LiftWith[0] != "github_account" || u.Ramp.GitHubMinAgeDays != 30 ||
		u.Free == nil || u.Free.Claim != "held" || u.Boost == nil || !u.Boost.Active || u.Boost.ExtraVCPUSeconds != 7200 ||
		u.CodeMode.Runs != 4 || u.CodeMode.VCPUSeconds != 9 {
		t.Fatalf("%+v", u)
	}
	// A plan without a daily cap leaves the blocks nil.
	m.json("GET /api/v1/sandscale/usage", 200, `{"month":"2026-12","vcpu_seconds_used":1,"vcpu_seconds_left":-1,"running_boxes":0,"running_by_region":{},"code_mode":{"runs":0,"vcpu_seconds":0}}`)
	u, err = c.Account.Usage(ctx())
	if err != nil || u.Daily != nil || u.Period != nil || u.Included != nil || u.Ramp != nil || u.Free != nil || u.Boost != nil || u.Limits != nil {
		t.Fatalf("%+v %v", u, err)
	}

	m.json("GET /api/v1/sandbox/quota", 200, `{"active_instances":2,"max_instances":5,"cpu_used":4,"cpu_max":16,"mem_used_mb":2048,"mem_max_mb":16384,"cost_this_month_usd":"1.25"}`)
	q, err := c.Sandboxes.Quota(ctx(), WithRegion("eu"))
	if err != nil || q.ActiveInstances != 2 || q.MaxInstances != 5 || q.CPUMax != 16 || q.MemUsedMB != 2048 || q.CostThisMonthUSD != "1.25" || q.Region != "eu" {
		t.Fatalf("%+v %v", q, err)
	}

	m.json("GET /api/v1/sandbox/policy", 200, `{"max_concurrent":3,"max_exec_time_sec":600,"max_mem_mb":4096,"max_cpu":2,"egress_allowlist":[],"allowed_providers":[],"egress_presets":["npm"],
		"fork_for_teammate":"default","fork_for_teammate_allowed":true,"plan_name":"pro",
		"limits":{"instances":{"value":5,"bound_by":"plan"},"cpu":{"value":0,"unlimited":true},"mem_mb":{"value":8192,"bound_by":"policy"}}}`)
	p, err := c.Policy.Get(ctx())
	if err != nil || p.PlanName != "pro" || p.Limits == nil || p.Limits.Instances.Value != 5 || p.Limits.Instances.BoundBy != "plan" || !p.Limits.CPU.Unlimited ||
		p.Limits.MemMB.BoundBy != "policy" || !p.ForkForTeammateAllowed || p.ForkForTeammate != "default" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestCodeSentinelsLeaveEveryFamilyAlone(t *testing.T) {
	// Every code the SDK names keeps the Kind it always had.
	for _, tc := range []struct {
		status int
		code   string
		kind   Kind
		is     error
	}{
		{503, "image_updating", KindServiceUnavailable, ErrImageUpdating},
		{404, "repo_not_public", KindNotFound, ErrRepoNotPublic},
		{404, "repository_not_covered", KindNotFound, ErrRepositoryNotCovered},
		{403, "network_not_in_plan", KindEntitlement, ErrNetworkNotInPlan},
		{400, "fork_size_fixed", KindInvalidRequest, ErrForkSizeFixed},
	} {
		e := parseError(tc.status, "x", []byte(`{"error":{"code":"`+tc.code+`","message":"m"}}`), http.Header{}, time.Unix(0, 0))
		if e.Kind != tc.kind || !errors.Is(e, tc.is) {
			t.Errorf("%s: kind %v, is %v", tc.code, e.Kind, errors.Is(e, tc.is))
		}
		for _, other := range []error{ErrImageUpdating, ErrRepoNotPublic, ErrRepositoryNotCovered, ErrNetworkNotInPlan, ErrForkSizeFixed} {
			if other != tc.is && errors.Is(e, other) {
				t.Errorf("%s matches %v", tc.code, other)
			}
		}
	}
	// A code sentinel is not a family: another answer never matches it by Kind.
	if errors.Is(&APIError{Status: 503, Code: "sandbox_waking", Kind: KindSandboxWaking}, ErrImageUpdating) {
		t.Error("sandbox_waking matched image_updating")
	}
}
