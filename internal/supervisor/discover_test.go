package supervisor

import (
	"net/netip"
	"strings"
	"testing"
)

func TestResolvProblem(t *testing.T) {
	before := []string{"1.1.1.1", "8.8.8.8"}
	if got := ResolvProblem(before, []string{"10.0.0.1"}); len(got) != 0 {
		t.Fatal(got)
	}
	if got := ResolvProblem(before, []string{"1.1.1.1"}); len(got) != 1 {
		t.Fatal(got)
	}
	if got := ResolvProblem(before, []string{"127.0.0.11"}); len(got) != 1 {
		t.Fatal(got)
	}
	if got := ResolvProblem(before, nil); len(got) != 1 || got[0] != "none" {
		t.Fatal(got)
	}
}

func TestUnixDeltaSkipsAbstract(t *testing.T) {
	before := UnixPaths("Num RefCount Protocol Flags Type St Inode Path\nffff: 00000002 00000000 00010000 0001 01 1 /run/ws-supervisor/bus\n")
	after := UnixPaths("Num RefCount Protocol Flags Type St Inode Path\nffff: 00000002 00000000 00010000 0001 01 1 /run/ws-supervisor/bus\nffff: 00000002 00000000 00010000 0001 01 2 @/abstract\nffff: 00000002 00000000 00010000 0001 01 3 /var/run/windscribe/helper.sock\n")
	got := NewUnix(before, after)
	if len(got) != 1 || got[0] != "/var/run/windscribe/helper.sock" {
		t.Fatal(got)
	}
}

func TestChooseBind(t *testing.T) {
	rows := ParseIPAddr("2: eth0    inet 172.17.0.2/16 brd 172.17.255.255 scope global eth0\n5: wg0    inet 10.14.0.2/32 scope global wg0\n")
	prev := map[string]bool{"172.17.0.2": true}
	got, err := ChooseBind(prev, rows, "eth0")
	if err != nil || got != "10.14.0.2" {
		t.Fatal(got, err)
	}
	if _, err := ChooseBind(map[string]bool{"172.17.0.2": true, "10.14.0.2": true}, rows, "eth0"); err == nil || !strings.Contains(err.Error(), "no local tunnel address") {
		t.Fatal(err)
	}
	many := []Addr{{Iface: "eth1", IP: "10.1.0.1"}, {Iface: "eth2", IP: "10.1.0.2"}}
	if _, err := ChooseBind(map[string]bool{}, many, "eth0"); err == nil || !strings.Contains(err.Error(), "iface address") {
		t.Fatal(err)
	}
	mixed := []Addr{{Iface: "eth1", IP: "10.1.0.1"}, {Iface: "wg-quick", IP: "10.9.0.2"}}
	got, err = ChooseBind(map[string]bool{}, mixed, "eth0")
	if err != nil || got != "10.9.0.2" {
		t.Fatal(got, err)
	}
}

func TestParseDefaultAndRoute(t *testing.T) {
	gw, dev, err := ParseDefault("default via 192.168.1.1 dev eth0\n")
	if err != nil || gw != "192.168.1.1" || dev != "eth0" {
		t.Fatal(gw, dev, err)
	}
	if _, _, err := ParseDefault("1.1.1.1 via 10.0.0.1 dev eth0\n"); err == nil {
		t.Fatal("missing default accepted")
	}
	if RouteDev("192.168.1.1 via 192.168.1.1 dev eth0 src 172.17.0.2") != "eth0" {
		t.Fatal(RouteDev("192.168.1.1 via 192.168.1.1 dev eth0 src 172.17.0.2"))
	}
	p := netip.MustParsePrefix("192.168.1.0/24")
	if FirstHost(p).String() != "192.168.1.1" {
		t.Fatal(FirstHost(p))
	}
	if !WidePrefix(netip.MustParsePrefix("10.0.0.0/8")) || WidePrefix(p) {
		t.Fatal("wide")
	}
	fam, gw, dev, err := RouteFamily(p, "192.168.1.1", "eth0", "", "")
	if err != nil || fam != "-4" || gw != "192.168.1.1" || dev != "eth0" {
		t.Fatal(fam, gw, dev, err)
	}
	v6 := netip.MustParsePrefix("fd00::/64")
	if _, _, _, err := RouteFamily(v6, "192.168.1.1", "eth0", "", ""); err == nil {
		t.Fatal("ipv6 prefix used the ipv4 gateway")
	}
	fam, gw, dev, err = RouteFamily(v6, "192.168.1.1", "eth0", "fe80::1", "eth0")
	if err != nil || fam != "-6" || gw != "fe80::1" || dev != "eth0" {
		t.Fatal(fam, gw, dev, err)
	}
}
