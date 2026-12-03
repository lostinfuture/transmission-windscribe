package windscribe

import (
	"strings"
	"testing"
)

func TestParseHealthyVPNIP(t *testing.T) {
	st, err := ParseStatus("Login state: Logged in\nConnect state: Connected\nFirewall state: On\nProtocol: WireGuard:443\nVPN IP: 203.0.113.5\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Healthy("wireguard", 443, true, false); err != nil {
		t.Fatal(err)
	}
	if st.ExitLabel != "VPN IP" {
		t.Fatal(st.ExitLabel)
	}
}

func TestParsePublicIP(t *testing.T) {
	st, err := ParseStatus("Login state: Logged in\nConnect state: Connected\nFirewall state: On\nProtocol: WireGuard:443\nPublic IP: 203.0.113.5\n")
	if err != nil || st.ExitLabel != "Public IP" {
		t.Fatal(err, st.ExitLabel)
	}
}

func TestBothIPs(t *testing.T) {
	ok, err := ParseStatus("Login state: Logged in\nConnect state: Connected\nFirewall state: On\nProtocol: WireGuard:443\nVPN IP: 203.0.113.5\nPublic IP: 203.0.113.5\n")
	if err != nil {
		t.Fatal(err)
	}
	if !ok.ExitIP.IsValid() {
		t.Fatal("ip")
	}
	_, err = ParseStatus("Login state: Logged in\nConnect state: Connected\nFirewall state: On\nProtocol: WireGuard:443\nVPN IP: 203.0.113.5\nPublic IP: 203.0.113.6\n")
	if err == nil {
		t.Fatal("differing ips accepted")
	}
}

func TestMissingIPIsNotParseError(t *testing.T) {
	st, err := ParseStatus("Login state: Logged in\nConnect state: Connected\nFirewall state: On\nProtocol: WireGuard:443\n")
	if err != nil {
		t.Fatal(err)
	}
	if st.ExitIP.IsValid() || st.Healthy("wireguard", 443, true, false) == nil {
		t.Fatal("empty exit ip should fail the gate")
	}
}

func TestStarredAndMismatches(t *testing.T) {
	st, err := ParseStatus("Login state: Logged in\nConnect state: * Connected: Toronto\nFirewall state: On\nProtocol: WireGuard:443\nVPN IP: 203.0.113.5\n")
	if err != nil || !st.Starred {
		t.Fatal(err, st.Starred)
	}
	if st.Healthy("wireguard", 443, true, false) == nil {
		t.Fatal("starred accepted")
	}
	udp, err := ParseStatus("Login state: Logged in\nConnect state: Connected\nFirewall state: On\nProtocol: UDP:443\nVPN IP: 203.0.113.5\n")
	if err != nil || udp.Healthy("wireguard", 443, true, false) == nil {
		t.Fatal("udp accepted as wireguard")
	}
	fb, err := ParseStatus("Login state: Logged in\nConnect state: Connected\nFirewall state: On\nProtocol: WireGuard:1194\nVPN IP: 203.0.113.5\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := fb.Healthy("wireguard", 443, true, false); err == nil || !strings.Contains(err.Error(), "port fallback rejected") {
		t.Fatal(err)
	}
	off, err := ParseStatus("Login state: Logged in\nConnect state: Connected\nFirewall state: Off\nProtocol: WireGuard:443\nVPN IP: 203.0.113.5\n")
	if err != nil || off.Healthy("wireguard", 443, true, false) == nil {
		t.Fatal("firewall off accepted")
	}
}

func TestAborting(t *testing.T) {
	_, err := ParseStatus("Aborting: app did not start in time\n")
	if err == nil {
		t.Fatal("abort accepted")
	}
}

func TestNotLoggedInParses(t *testing.T) {
	st, err := ParseStatus("Login state: Logged out\nConnect state: Disconnected\nFirewall state: Off\nProtocol: WireGuard:443\n")
	if err != nil {
		t.Fatal(err)
	}
	if st.Login != "Logged out" {
		t.Fatal(st.Login)
	}
}

func TestLoggedOutCLIOmitsConnectAndProtocol(t *testing.T) {
	st, err := ParseStatus("Internet connectivity: available\nLogin state: Logged out\nFirewall state: Off\nPublic IP: ---.---.---.---\n")
	if err != nil {
		t.Fatal(err)
	}
	if st.Login != "Logged out" || st.Firewall != "Off" || st.ConnectState != "" || st.Protocol != "" || st.ExitIP.IsValid() {
		t.Fatalf("%+v", st)
	}
	if _, err = ParseStatus("Login state: Logged in\nFirewall state: On\n"); err == nil {
		t.Fatal("logged-in status without connect and protocol")
	}
}

func TestLoggedInDisconnectedOmitsProtocol(t *testing.T) {
	st, err := ParseStatus("Internet connectivity: available\nLogin state: Logged in\nFirewall state: On\nConnect state: Disconnected\nPublic IP: 203.0.113.5\nData usage: 1 GB / Unlimited\n")
	if err != nil {
		t.Fatal(err)
	}
	if st.Login != "Logged in" || st.ConnectState != "Disconnected" || st.Firewall != "On" || st.Protocol != "" || st.ExitLabel != "Public IP" {
		t.Fatalf("%+v", st)
	}
	if st.Healthy("wireguard", 443, true, false) == nil {
		t.Fatal("disconnected passed the gate")
	}
	connecting, err := ParseStatus("Login state: Logged in\nFirewall state: On\nConnect state: Connecting\n")
	if err != nil {
		t.Fatal(err)
	}
	if connecting.Healthy("wireguard", 443, true, false) == nil {
		t.Fatal("connecting passed the gate")
	}
	if _, err = ParseStatus("Login state: Logged in\nFirewall state: On\nConnect state: Connected\nPublic IP: 203.0.113.5\n"); err == nil {
		t.Fatal("connected status without protocol")
	}
}

func TestParseV2257Status(t *testing.T) {
	connected := "" +
		"Login:       Logged in\n" +
		"Connection:  Connected to Toronto\n" +
		"Protocol:    WireGuard:443\n" +
		"IP:          203.0.113.5 (VPN)\n" +
		"Firewall:    On\n" +
		"Data usage:  1.00 GB / Unlimited\n" +
		"Internet:    Available\n"
	st, err := ParseStatus(connected)
	if err != nil {
		t.Fatal(err)
	}
	if st.Login != "Logged in" || st.ConnectState != "Connected to Toronto" || st.Firewall != "On" || st.ExitLabel != "VPN IP" || st.ExitIP.String() != "203.0.113.5" {
		t.Fatalf("%+v", st)
	}
	if err := st.Healthy("wireguard", 443, true, false); err != nil {
		t.Fatal(err)
	}
	pub := "Login:       Logged in\nConnection:  Disconnected\nIP:          203.0.113.8 (public)\nFirewall:    On\nInternet:    Available\n"
	st, err = ParseStatus(pub)
	if err != nil || st.ExitLabel != "Public IP" || st.ConnectState != "Disconnected" || st.Protocol != "" {
		t.Fatal(err, st)
	}
	out := "Login:     Logged out\nFirewall:  Off\nInternet:  Unavailable\n"
	st, err = ParseStatus(out)
	if err != nil || st.Login != "Logged out" || st.ConnectState != "" || st.ExitIP.IsValid() {
		t.Fatal(err, st)
	}
	checking := "Login:       Logged in\nConnection:  Connected to Toronto (checking the connection)\nProtocol:    WireGuard:443\nFirewall:    On\nInternet:    Available\n"
	st, err = ParseStatus(checking)
	if err != nil || st.Healthy("wireguard", 443, true, false) == nil {
		t.Fatal(err, st.ConnectState)
	}
	bad := "Login:       Logged in\nConnection:  Connected to Toronto (network interference detected)\nProtocol:    WireGuard:443\nFirewall:    On\nInternet:    Available\n"
	st, err = ParseStatus(bad)
	if err != nil || st.Healthy("wireguard", 443, true, false) == nil {
		t.Fatal("interference accepted", err)
	}
	redacted := "Login:     Logged out\nFirewall:  Off\nIP:        ---.---.---.--- (public)\nInternet:  Unavailable\n"
	st, err = ParseStatus(redacted)
	if err != nil || st.ExitIP.IsValid() {
		t.Fatal(err, st.ExitIP)
	}
}

func TestConnectArgs(t *testing.T) {
	got, err := ConnectArgs("best", "wireguard", 0)
	if err != nil || strings.Join(got, " ") != "connect best wireguard" {
		t.Fatal(got, err)
	}
	got, err = ConnectArgs("best", "wireguard", 443)
	if err != nil || strings.Join(got, " ") != "connect best wireguard:443" {
		t.Fatal(got, err)
	}
	if _, err = ConnectArgs("", "wireguard", 0); err == nil {
		t.Fatal("empty location")
	}
	if _, err = ConnectArgs("best", "", 0); err == nil {
		t.Fatal("empty protocol")
	}
	if _, err = ConnectArgs("best", "ikev2", 0); err == nil {
		t.Fatal("unknown protocol")
	}
}

func TestLocations(t *testing.T) {
	all := ParseLocations("Canada - Toronto - CN Toronto (10 Gbps)\nCanada - best\nFrance - Paris - FR Paris (Pro)\n", "")
	if len(all) != 3 || all[0].Nickname != "CN Toronto" || all[0].Disabled || all[0].Pro || !all[1].Best || !all[2].Disabled || !all[2].Pro {
		t.Fatalf("%+v", all)
	}
	off := ParseLocations("Germany - Frankfurt - Node (Disabled)\n", "")
	if len(off) != 1 || !off[0].Disabled || off[0].Pro || off[0].Nickname != "Node" {
		t.Fatalf("%+v", off)
	}
	static := ParseLocations("Toronto - 1.2.3.4 [203.0.113.9]\n", "static")
	if len(static) != 1 || !static[0].Static || static[0].Pinned != "203.0.113.9" {
		t.Fatalf("%+v", static)
	}
	argv, err := static[0].ConnectArgv("wireguard", 0, true)
	if err != nil || strings.Join(argv, " ") != "connect static 203.0.113.9 wireguard" {
		t.Fatal(argv, err)
	}
	argv, err = static[0].ConnectArgv("wireguard", 0, false)
	if err != nil || strings.Join(argv, " ") != "connect static Toronto wireguard" {
		t.Fatal(argv, err)
	}
	zurich := ParseLocations("Zurich - 203.0.113.9\nZurich - 203.0.113.10\n", "static")
	if len(zurich) != 2 || !zurich[0].Static || zurich[0].SelectValue() != "203.0.113.9" || zurich[1].SelectValue() != "203.0.113.10" {
		t.Fatalf("%+v", zurich)
	}
	if zurich[0].City != "Zurich" {
		t.Fatal(zurich[0].City)
	}
	if argv, _ = all[2].ConnectArgv("wireguard", 0, false); argv != nil {
		t.Fatal("disabled selectable")
	}
}

func TestNoP2PLocations(t *testing.T) {
	cases := []struct {
		raw       string
		list      string
		wantNoP2P bool
	}{
		{"Canada - Toronto - CN Toronto (10 Gbps)", "", false},
		{"Russia - Moscow - Kremlin (10 Gbps)", "", true},
		{"India - Mumbai - Gateway (10 Gbps)", "", true},
		{"Albania - Tirana - Skanderbeg (10 Gbps)", "", true},
		{"Cyprus - Nicosia - Ledra (10 Gbps)", "", true},
		{"United States - Boston - MIT (10 Gbps)", "", true},
		{"United States - Bend - Oregon Trail (10 Gbps)", "", true},
		{"United States - Santa Clara - Inside (10 Gbps)", "", true},
		{"United States - Charlotte - Earnhardt (10 Gbps)", "", true},
		{"United States - Tampa - Cuban Sandwich (10 Gbps)", "", true},
		{"United States - Philadelphia - Fresh Prince (10 Gbps)", "", true},
		{"United States - Philadelphia - Sunny (10 Gbps)", "", true},
		{"United States - Chicago - Wrigley (10 Gbps)", "", false},
		{"Japan - Tokyo - Samurai (No P2P)", "", true},
		{"Chicago - 1.2.3.4 (Residential)", "static", true},
		{"Zurich - 203.0.113.9", "static", false},
	}
	for _, tc := range cases {
		locs := ParseLocations(tc.raw, tc.list)
		if len(locs) != 1 {
			t.Fatalf("failed to parse %q", tc.raw)
		}
		if locs[0].NoP2P != tc.wantNoP2P {
			t.Errorf("raw %q: got NoP2P=%v, want %v", tc.raw, locs[0].NoP2P, tc.wantNoP2P)
		}
		if tc.wantNoP2P {
			argv, _ := locs[0].ConnectArgv("wireguard", 0, false)
			if argv != nil {
				t.Errorf("raw %q: NoP2P location should not produce ConnectArgv, got %v", tc.raw, argv)
			}
		}
	}
}
