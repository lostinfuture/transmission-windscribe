package supervisor

import (
	"net/url"
	"testing"

	"transmission-windscribe/internal/windscribe"
)

func TestGroupLocations(t *testing.T) {
	locs := windscribe.ParseLocations("Best Location - Bles Park (10 Gbps)\nSwitzerland - Zurich - Alphorn (10 Gbps)\nCanada - Toronto - CN Toronto (10 Gbps)\nFrance - Paris - FR Paris (Pro)\n", "")
	groups := groupLocations(locs)
	if len(groups) != 4 || groups[0].Name != "Best" || groups[1].Name != "Switzerland" || groups[2].Name != "Canada" || groups[3].Name != "France" {
		t.Fatalf("%+v", groups)
	}
	if !groups[3].Rows[0].Disabled || !groups[3].Rows[0].Pro {
		t.Fatal("pro row")
	}
	static := windscribe.ParseLocations("Zurich - 203.0.113.9\n", "static")
	groups = groupLocations(static)
	if len(groups) != 1 || groups[0].Name != "Static IPs" || groups[0].Rows[0].SelectValue() != "203.0.113.9" {
		t.Fatalf("%+v", groups)
	}
}

func TestGroupLocationsHidesNoP2P(t *testing.T) {
	input := "Best Location - Bles Park (10 Gbps)\n" +
		"Russia - Moscow - Kremlin (10 Gbps)\n" +
		"India - Mumbai - Gateway (10 Gbps)\n" +
		"South Korea - Seoul - Gangnam (10 Gbps)\n" +
		"United States - Boston - MIT (10 Gbps)\n" +
		"United States - Bend - Oregon Trail (10 Gbps)\n" +
		"United States - New York - Empire (10 Gbps)\n" +
		"Germany - Frankfurt - Castle (No P2P)\n" +
		"Germany - Berlin - Wall (10 Gbps)\n"
	locs := windscribe.ParseLocations(input, "")
	groups := groupLocations(locs)
	// Should only have: Best, United States (only New York), Germany (only Berlin)
	if len(groups) != 3 {
		t.Fatalf("expected 3 groups, got %d: %+v", len(groups), groups)
	}
	if groups[0].Name != "Best" || groups[1].Name != "United States" || groups[2].Name != "Germany" {
		t.Fatalf("unexpected group names: %+v", groups)
	}
	if len(groups[1].Rows) != 1 || groups[1].Rows[0].City != "New York" {
		t.Fatalf("expected only New York for US, got: %+v", groups[1].Rows)
	}
	if len(groups[2].Rows) != 1 || groups[2].Rows[0].City != "Berlin" {
		t.Fatalf("expected only Berlin for Germany, got: %+v", groups[2].Rows)
	}
}

func TestNoteStatusClearsMissingExit(t *testing.T) {
	s := &Sup{exitIP: "203.0.113.5"}
	st, err := windscribe.ParseStatus("Login state: Logged in\nFirewall state: On\nConnect state: Disconnected\nPublic IP: ---.---.---.---\n")
	if err != nil {
		t.Fatal(err)
	}
	s.noteStatus(st)
	if s.exitIP != "" || s.connectState != "Disconnected" || s.firewallState != "On" {
		t.Fatalf("exit %q connect %q firewall %q", s.exitIP, s.connectState, s.firewallState)
	}
	st, err = windscribe.ParseStatus("Login state: Logged in\nFirewall state: On\nConnect state: Disconnected\nPublic IP: 198.51.100.8\n")
	if err != nil {
		t.Fatal(err)
	}
	s.noteStatus(st)
	if s.exitIP != "198.51.100.8" {
		t.Fatal(s.exitIP)
	}
}

func TestParseConnectForm(t *testing.T) {
	f, err := parseConnectForm(url.Values{"protocol": {"wireguard"}}, "udp")
	if err != nil || !f.useLast || f.protocol != "wireguard" || f.port != 0 {
		t.Fatalf("%+v %v", f, err)
	}
	f, err = parseConnectForm(url.Values{"location": {"Toronto"}, "protocol": {"UDP"}, "port": {"443"}, "static": {"1"}}, "wireguard")
	if err != nil || f.useLast || f.location != "Toronto" || f.protocol != "udp" || f.port != 443 || !f.static {
		t.Fatalf("%+v %v", f, err)
	}
	if _, err := parseConnectForm(url.Values{"protocol": {"ikev2"}}, "wireguard"); err == nil {
		t.Fatal("protocol")
	}
	if _, err := parseConnectForm(url.Values{"location": {"../x"}, "protocol": {"wireguard"}}, "wireguard"); err == nil {
		t.Fatal("location")
	}
	if _, err := parseConnectForm(url.Values{"protocol": {"wireguard"}, "port": {"0"}}, "wireguard"); err == nil {
		t.Fatal("port")
	}
	f, err = parseConnectForm(url.Values{}, "wireguard")
	if err != nil || f.protocol != "wireguard" || !f.useLast {
		t.Fatalf("%+v %v", f, err)
	}
}
