package supervisor

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"transmission-windscribe/internal/windscribe"
)

func TestHostAllowed(t *testing.T) {
	ok := []string{"192.0.2.15:9090", "127.0.0.1", "localhost", "localhost:9090", "[::1]:9090", "::1"}
	for _, h := range ok {
		if !HostAllowed(h) {
			t.Fatal(h)
		}
	}
	bad := []string{"", "evil.example", "evil.example:9090", "windscribe.com", "192.0.2.15.evil"}
	for _, h := range bad {
		if HostAllowed(h) {
			t.Fatal(h)
		}
	}
}

func TestPostAllowed(t *testing.T) {
	token := "abc"
	if !PostAllowed("192.0.2.15:9090", "", "", "abc", token) {
		t.Fatal("token")
	}
	if !PostAllowed("192.0.2.15:9090", "http://192.0.2.15:9090", "", "", token) {
		t.Fatal("origin")
	}
	if !PostAllowed("127.0.0.1:9090", "", "http://127.0.0.1:9090/", "", token) {
		t.Fatal("referer")
	}
	if PostAllowed("192.0.2.15:9090", "http://evil.example", "", "", token) {
		t.Fatal("cross origin")
	}
	if PostAllowed("192.0.2.15:9090", "", "", "", token) {
		t.Fatal("empty")
	}
}

func TestPageRoutes(t *testing.T) {
	var got pageRequest
	calls := make(chan pageCall)
	go func() {
		for c := range calls {
			got = c.Req
			c.Reply <- view{Token: "abc", Phase: "login", Protocols: protocols}
		}
	}()
	ps, err := newPageServer("abc", calls, func() bool { return false }, func() view { return view{Token: "abc", Phase: "login"} })
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "evil.example"
	rr := httptest.NewRecorder()
	ps.ServeHTTP(rr, req)
	if rr.Code != 400 {
		t.Fatal(rr.Code)
	}
	if rr.Header().Get("X-Frame-Options") != "DENY" || !strings.Contains(rr.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("frame headers: %v", rr.Header())
	}
	req = httptest.NewRequest(http.MethodPost, "/connect", strings.NewReader("location=Toronto"))
	req.Host = "192.0.2.15:9090"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	ps.ServeHTTP(rr, req)
	if rr.Code != 403 {
		t.Fatal(rr.Code)
	}
	form := url.Values{"csrf": {"abc"}, "location": {"Toronto"}, "protocol": {"wireguard"}}
	req = httptest.NewRequest(http.MethodPost, "/connect", strings.NewReader(form.Encode()))
	req.Host = "192.0.2.15:9090"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	ps.ServeHTTP(rr, req)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("connect %d", rr.Code)
	}
	if got.Path != "/connect" || got.Form.Get("location") != "Toronto" {
		t.Fatalf("%+v", got)
	}
	req = httptest.NewRequest(http.MethodPost, "/status", strings.NewReader(form.Encode()))
	req.Host = "192.0.2.15:9090"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	ps.ServeHTTP(rr, req)
	if rr.Code != http.StatusSeeOther || got.Path != "/status" {
		t.Fatalf("status %d %+v", rr.Code, got)
	}
	req = httptest.NewRequest(http.MethodPost, "/update", strings.NewReader(form.Encode()))
	req.Host = "192.0.2.15:9090"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	ps.ServeHTTP(rr, req)
	if rr.Code != 404 {
		t.Fatalf("update %d", rr.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/?list=static&other=1", nil)
	req.Host = "192.0.2.15:9090"
	rr = httptest.NewRecorder()
	ps.ServeHTTP(rr, req)
	if rr.Code != 200 || got.List != "static" {
		t.Fatalf("%d %q", rr.Code, got.List)
	}
	body := rr.Body.String()
	if strings.Contains(body, "http://") || strings.Contains(body, "https://") {
		t.Fatal("page links another host")
	}
	if !strings.Contains(body, `id="working"`) || !strings.Contains(body, `getElementById("working")`) {
		t.Fatal("login page has no wait script")
	}
	if !strings.Contains(body, "btn-primary") {
		t.Fatal("login button")
	}
}

func TestProtocolLabel(t *testing.T) {
	if protocolLabel("wireguard") != "WireGuard" || protocolLabel("UDP") != "UDP" || protocolLabel("wstunnel") != "WSTunnel" || protocolLabel("tcp") != "TCP" || protocolLabel("stealth") != "Stealth" {
		t.Fatal(protocolLabel("wireguard"), protocolLabel("wstunnel"))
	}
	if firewallEngaged("Always On", false) != true || firewallEngaged("Off", true) != false || firewallEngaged("", true) != true || firewallEngaged("", false) != false {
		t.Fatal("firewall")
	}
}

func TestBootPageDoesNotWait(t *testing.T) {
	calls := make(chan pageCall)
	ps, err := newPageServer("abc", calls, func() bool { return false }, func() view { return view{} })
	if err != nil {
		t.Fatal(err)
	}
	ps.ready = func() bool { return false }
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "127.0.0.1:9090"
	rr := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		ps.ServeHTTP(rr, req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("boot get blocked")
	}
	body := rr.Body.String()
	if rr.Code != 200 || !strings.Contains(body, "Starting Windscribe") || !strings.Contains(body, `http-equiv="refresh"`) {
		t.Fatalf("%d %s", rr.Code, body)
	}
}

func TestDashboardMarkup(t *testing.T) {
	calls := make(chan pageCall)
	go func() {
		for c := range calls {
			c.Reply <- view{
				Token: "abc", Phase: "up", Protocol: "wstunnel", Tunnel: true, Bind: "10.14.0.2",
				Firewall: true, FirewallState: "Always On", Location: "Zurich", Static: true,
				Flash: "Connection: Connected",
				Groups: []locGroup{{
					Name: "France",
					Rows: []windscribe.Location{
						{City: "Paris", Nickname: "FR Paris", Disabled: true, Pro: true, Raw: "France - Paris - FR Paris (Pro)"},
						{City: "Lyon", Nickname: "Node", Disabled: true, Raw: "France - Lyon - Node (Disabled)"},
					},
				}},
			}
		}
	}()
	ps, err := newPageServer("abc", calls, func() bool { return false }, func() view { return view{} })
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "127.0.0.1:9090"
	rr := httptest.NewRecorder()
	ps.ServeHTTP(rr, req)
	body := rr.Body.String()
	if rr.Code != 200 {
		t.Fatal(rr.Code)
	}
	for _, want := range []string{
		"This disables TLS certificate validation and is a security risk.",
		`id="tls-on"`,
		"disabled",
		`<span class="lead-protocol" translate="no">WSTunnel</span>`,
		"Favourite current IP",
		"Servers known to block torrents are hidden.",
		`id="no-hits"`,
		"Reconnect",
		"Static Zurich",
		"Pro plan required",
		">Disabled<",
		"Transmission is bound to 10.14.0.2.",
		"manual-form pick",
		"Uses the protocol and port selected above.",
		"port 443 (default)",
		`action="/status"`,
		"Request status",
		`class="flash-close"`,
		"[x]",
		"Connection: Connected",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %s", want)
		}
	}
	for _, ban := range []string{"Static IP:", "P2P Verified", "P2P OK", "P2P filter", "Not on the local no-P2P list", ">Listed<", "blocked by kill switch", "Wireguard", "Last Location (Best)"} {
		if strings.Contains(body, ban) {
			t.Fatalf("still has %s", ban)
		}
	}

	calls = make(chan pageCall)
	go func() {
		for c := range calls {
			c.Reply <- view{
				Token: "abc", Phase: "down", Protocol: "udp", Tunnel: false, Bind: "10.14.0.2",
				Exit: "203.0.113.9", Firewall: false, FirewallState: "Off",
			}
		}
	}()
	ps, err = newPageServer("abc", calls, func() bool { return false }, func() view { return view{} })
	if err != nil {
		t.Fatal(err)
	}
	rr = httptest.NewRecorder()
	ps.ServeHTTP(rr, req)
	body = rr.Body.String()
	for _, want := range []string{`title="Tunnel is offline."`, "Transmission is paused.", "The firewall is off.", `<span class="lead-protocol" translate="no">UDP</span>`, ">Connect<"} {
		if !strings.Contains(body, want) {
			t.Fatalf("down missing %s\n%s", want, body)
		}
	}
	if strings.Contains(body, "blocked by kill switch") || strings.Contains(body, "Locked to tunnel IP") || strings.Contains(body, "Transmission is bound") || strings.Contains(body, "Reconnect") {
		t.Fatal("down page still describes the old tunnel")
	}
}
