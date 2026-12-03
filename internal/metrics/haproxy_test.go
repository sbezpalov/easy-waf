// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"reflect"
	"testing"

	"github.com/easy-waf/easy-waf/internal/config"
)

// sampleStatsCSV is a fixed HAProxy "show stat" style CSV (column names match HAProxy native "show stat").
const sampleStatsCSV = `# pxname,svname,scur,smax,status,bin,bout,type,rate,hrsp_1xx,hrsp_2xx,hrsp_3xx,hrsp_4xx,hrsp_5xx,hrsp_other
fe_http,FRONTEND,1,10,OPEN,2000,3000,0,5,0,900,50,15,5,0
fe_https,FRONTEND,2,20,OPEN,4000,6000,0,12,0,1800,100,25,15,0
bk_acme,BACKEND,0,5,UP,100,200,1,0,0,45,5,0,0,0
bk_acme,s1,0,1,UP,50,75,2,0,0,20,5,0,0,0
bk_ha_example_com,BACKEND,1,3,UP,200,300,1,1,0,80,15,3,2,0
bk_ha_example_com,s1,1,2,UP,150,250,2,1,0,70,8,2,0,0
bk_ha_example_com,s2,0,0,DOWN,0,0,2,0,0,0,0,0,0,0
`

func TestParseShowStatCSV(t *testing.T) {
	rep, err := ParseShowStatCSV([]byte(sampleStatsCSV))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Frontends) != 2 {
		t.Fatalf("frontends: got %d want 2", len(rep.Frontends))
	}
	if rep.Frontends[0].Name != "fe_http" || rep.Frontends[0].ReqRate != 5 || rep.Frontends[0].SessionsCur != 1 {
		t.Fatalf("fe_http: %+v", rep.Frontends[0])
	}
	if rep.Frontends[1].HTTP4xx != 25 || rep.Frontends[1].HTTP5xx != 15 {
		t.Fatalf("fe_https 4xx/5xx: %+v", rep.Frontends[1])
	}
	if len(rep.Backends) != 2 {
		t.Fatalf("backends: got %d want 2", len(rep.Backends))
	}
	if rep.Backends[1].Name != "bk_ha_example_com" || rep.Backends[1].Health != "degraded" {
		t.Fatalf("backend health: %+v", rep.Backends[1])
	}
	if len(rep.Backends[1].Servers) != 2 {
		t.Fatalf("servers: %d", len(rep.Backends[1].Servers))
	}

	sum := BuildSummary(rep)
	if sum.ActiveSessions != 3 {
		t.Fatalf("active_sessions: got %d want 3", sum.ActiveSessions)
	}
	if sum.ReqRate != 17 {
		t.Fatalf("req_rate: got %v want 17", sum.ReqRate)
	}
	// blocked = fe_https 4xx+5xx only
	if sum.BlockedRequests != 40 {
		t.Fatalf("blocked_requests: got %d want 40", sum.BlockedRequests)
	}
	if sum.BackendsUp != 2 || sum.BackendsDown != 1 {
		t.Fatalf("backend server counts: up=%d down=%d", sum.BackendsUp, sum.BackendsDown)
	}
}

func TestBackendHealthDistinguishesUnavailableAndUnknownServers(t *testing.T) {
	const header = "# pxname,svname,status,type,check_status\n"
	for _, tc := range []struct {
		name, rows, health string
		up, down           int64
	}{
		{"no servers", "pool,BACKEND,UP,1\n", "unknown", 0, 0},
		{"unchecked", "pool,BACKEND,UP,1\npool,s1,no check,2\n", "unknown", 0, 0},
		{"first check pending", "pool,BACKEND,UP,1\npool,s1,UP 1/3,2,* INI\n", "unknown", 0, 0},
		{"check unknown", "pool,BACKEND,UP,1\npool,s1,UP,2,UNK\n", "unknown", 0, 0},
		{"checking again", "pool,BACKEND,UP,1\npool,s1,UP,2,* L7OK\n", "healthy", 1, 0},
		{"unknown beside up", "pool,BACKEND,UP,1\npool,s1,UP,2\npool,s2,,2\n", "unknown", 1, 0},
		{"unknown beside down", "pool,BACKEND,UP,1\npool,s1,DOWN,2\npool,s2,no check,2\n", "unknown", 0, 1},
		{"draining", "pool,BACKEND,UP,1\npool,s1,DRAIN,2\n", "down", 0, 1},
		{"degraded", "pool,BACKEND,UP,1\npool,s1,UP 2/3,2\npool,s2,MAINT(via),2\n", "degraded", 1, 1},
		{"confirmed down", "pool,BACKEND,DOWN,1\npool,s1,no check,2\n", "down", 0, 0},
		{"healthy", "pool,BACKEND,UP,1\npool,s1,UP,2\n", "healthy", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := ParseShowStatCSV([]byte(header + tc.rows))
			if err != nil {
				t.Fatal(err)
			}
			if len(report.Backends) != 1 || report.Backends[0].Health != tc.health {
				t.Fatalf("expected %s backend, got %+v", tc.health, report.Backends)
			}
			summary := BuildSummary(report)
			if summary.BackendsUp != tc.up || summary.BackendsDown != tc.down {
				t.Fatalf("server counts = %d/%d, want %d/%d", summary.BackendsUp, summary.BackendsDown, tc.up, tc.down)
			}
			e := NewPrometheusExporter()
			e.UpdateFromHAProxyReport(report)
			assertBackendUpGauge(t, e, tc.health)
		})
	}
}

func assertBackendUpGauge(t *testing.T, e *PrometheusExporter, health string) {
	t.Helper()
	families, err := e.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != "easy_waf_haproxy_backend_up" {
			continue
		}
		var want float64
		if health != "down" {
			want = 1
		}
		metrics := family.GetMetric()
		if health == "unknown" || len(metrics) != 1 || metrics[0].GetGauge().GetValue() != want {
			t.Fatalf("unexpected backend_up for %q: %v", health, metrics)
		}
		return
	}
	if health != "unknown" {
		t.Fatalf("backend_up missing for %q", health)
	}
}

func TestStatsSocketPath(t *testing.T) {
	gs := config.GlobalSettings{HAProxyStatsSocketPath: "/custom.sock"}
	if p := StatsSocketPath(gs, "/var/lib/easy-waf"); p != "/custom.sock" {
		t.Fatal(p)
	}
	gs2 := config.GlobalSettings{}
	if p := StatsSocketPath(gs2, "/st"); p != "/run/haproxy/easy-waf-admin.sock" {
		t.Fatal(p)
	}
	gs3 := config.GlobalSettings{HAProxyStatsSocketPath: "/var/lib/easy-waf/haproxy/admin.sock"}
	if p := StatsSocketPath(gs3, "/var/lib/easy-waf"); p != "/run/haproxy/easy-waf-admin.sock" {
		t.Fatalf("legacy state socket migrates to /run: got %q", p)
	}
}

// nativeOrderStatsCSV is sampleStatsCSV in the order HAProxy 3.x emits it:
// each proxy's server rows come before its BACKEND aggregate.
const nativeOrderStatsCSV = `# pxname,svname,scur,smax,status,bin,bout,type,rate,hrsp_1xx,hrsp_2xx,hrsp_3xx,hrsp_4xx,hrsp_5xx,hrsp_other
fe_http,FRONTEND,1,10,OPEN,2000,3000,0,5,0,900,50,15,5,0
fe_https,FRONTEND,2,20,OPEN,4000,6000,0,12,0,1800,100,25,15,0
bk_acme,s1,0,1,UP,50,75,2,0,0,20,5,0,0,0
bk_acme,BACKEND,0,5,UP,100,200,1,0,0,45,5,0,0,0
bk_ha_example_com,s1,1,2,UP,150,250,2,1,0,70,8,2,0,0
bk_ha_example_com,s2,0,0,DOWN,0,0,2,0,0,0,0,0,0,0
bk_ha_example_com,BACKEND,1,3,UP,200,300,1,1,0,80,15,3,2,0
`

// R4: server rows must be attached whatever their order relative to the
// BACKEND row, so both orders yield the same inventory, health and summary.
func TestParseShowStatCSV_ServerRowsBeforeBackend(t *testing.T) {
	legacy, err := ParseShowStatCSV([]byte(sampleStatsCSV))
	if err != nil {
		t.Fatal(err)
	}
	native, err := ParseShowStatCSV([]byte(nativeOrderStatsCSV))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(legacy.Backends, native.Backends) {
		t.Fatalf("backends differ:\nlegacy %+v\nnative %+v", legacy.Backends, native.Backends)
	}
	if got := len(native.Backends[1].Servers); got != 2 || native.Backends[1].Health != "degraded" {
		t.Fatalf("native order: servers=%d health=%q", got, native.Backends[1].Health)
	}
	if ls, ns := BuildSummary(legacy), BuildSummary(native); !reflect.DeepEqual(ls, ns) {
		t.Fatalf("summaries differ:\nlegacy %+v\nnative %+v", ls, ns)
	}
}

func TestParseShowStatCSV_BackendTimingAndDenied(t *testing.T) {
	const csvWithTiming = `# pxname,svname,scur,smax,status,bin,bout,type,rate,hrsp_1xx,hrsp_2xx,hrsp_3xx,hrsp_4xx,hrsp_5xx,hrsp_other,dreq,rtime,ttime
fe_https,FRONTEND,2,10,OPEN,400,600,0,5,0,90,0,10,0,0,7,0,0
bk_app,BACKEND,1,3,UP,200,300,1,4,0,85,5,2,1,0,3,18,24
bk_app,s1,1,2,UP,150,250,2,4,0,85,5,2,1,0,0,18,24
`
	rep, err := ParseShowStatCSV([]byte(csvWithTiming))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Frontends) != 1 || rep.Frontends[0].DeniedReq != 7 {
		t.Fatalf("frontend dreq: %+v", rep.Frontends)
	}
	if len(rep.Backends) != 1 {
		t.Fatalf("backends: %+v", rep.Backends)
	}
	be := rep.Backends[0]
	if be.DeniedReq != 3 || be.ResponseTimeMS != 18 || be.TotalTimeMS != 24 {
		t.Fatalf("backend timing/denied = %+v", be)
	}
}
