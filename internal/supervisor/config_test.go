package supervisor

import (
	"strings"
	"testing"
)

func TestDefaults(t *testing.T) {
	cfg, err := LoadFrom(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Protocol != "wireguard" || cfg.Location != "best" || !cfg.Firewall || !cfg.AllowLAN || cfg.PUID != 1000 || cfg.Port != 0 {
		t.Fatalf("%+v", cfg)
	}
	if cfg.ExpectedPort() != 443 {
		t.Fatalf("expected port %d", cfg.ExpectedPort())
	}
	if cfg.CacheMiB != nil {
		t.Fatalf("cache default %#v", cfg.CacheMiB)
	}
}

func TestDenylistEmptyValue(t *testing.T) {
	names := []string{"SELFHEAL", "WINDSCRIBE_PASSWORD", "PORT_FORWARDING", "WS_AUTO_UPDATE", "OPENVPN_CONFIG", "ENABLE_UFW"}
	for _, name := range names {
		_, err := LoadFrom([]string{name + "="})
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestPUID61000(t *testing.T) {
	if _, err := LoadFrom([]string{"PUID=61000"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestRPCPair(t *testing.T) {
	_, err := LoadFrom([]string{"TRANSMISSION_RPC_USERNAME=a"})
	if err == nil || !strings.Contains(err.Error(), "both") {
		t.Fatal(err)
	}
}

func TestCache(t *testing.T) {
	cfg, err := LoadFrom([]string{"TRANSMISSION_CACHE_SIZE_MIB=0"})
	if err != nil || cfg.CacheMiB == nil || *cfg.CacheMiB != 0 {
		t.Fatal(err)
	}
	cfg, err = LoadFrom([]string{"TRANSMISSION_CACHE_SIZE_MB=512"})
	if err != nil || cfg.CacheMiB == nil || *cfg.CacheMiB != 512 {
		t.Fatal(err)
	}
	cfg, err = LoadFrom([]string{"TRANSMISSION_CACHE_SIZE_MB=512", "TRANSMISSION_CACHE_SIZE_MIB=512"})
	if err != nil || cfg.CacheMiB == nil || *cfg.CacheMiB != 512 {
		t.Fatal(err)
	}
	if _, err := LoadFrom([]string{"TRANSMISSION_CACHE_SIZE_MIB=512", "TRANSMISSION_CACHE_SIZE_MB=256"}); err == nil || !strings.Contains(err.Error(), "disagree") {
		t.Fatal(err)
	}
	if _, err := LoadFrom([]string{"TRANSMISSION_CACHE_SIZE_MIB=-1"}); err == nil {
		t.Fatal("expected cache rejection")
	}
	if _, err := LoadFrom([]string{"TRANSMISSION_CACHE_SIZE_MB=nope"}); err == nil {
		t.Fatal("expected cache rejection")
	}
}

func TestLocationRules(t *testing.T) {
	if _, err := LoadFrom([]string{"WS_LOCATION=Toronto"}); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFrom([]string{"WS_LOCATION=bad/name"}); err == nil {
		t.Fatal("slash accepted")
	}
	if _, err := LoadFrom([]string{"WS_LOCATION=-n"}); err == nil {
		t.Fatal("leading dash accepted")
	}
}

func TestPGIDZero(t *testing.T) {
	if _, err := LoadFrom([]string{"PUID=1000", "PGID=0"}); err == nil {
		t.Fatal("pgid 0 accepted")
	}
	cfg, err := LoadFrom([]string{"PUID=0"})
	if err != nil || !cfg.RootWarned || cfg.PGID != 0 {
		t.Fatal(err, cfg.PGID, cfg.RootWarned)
	}
}

func TestProtocol(t *testing.T) {
	cfg, err := LoadFrom([]string{"WS_PROTOCOL=UDP"})
	if err != nil || cfg.Protocol != "udp" {
		t.Fatal(err, cfg.Protocol)
	}
	if _, err := LoadFrom([]string{"WS_PROTOCOL=ikev2"}); err == nil {
		t.Fatal("ikev2 accepted")
	}
}

func TestLocalNetwork(t *testing.T) {
	cfg, err := LoadFrom([]string{"LOCAL_NETWORK=192.168.1.0/24,10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Local) != 2 || cfg.Local[0].String() != "192.168.1.0/24" || cfg.Local[1].String() != "10.0.0.0/8" {
		t.Fatalf("%v", cfg.Local)
	}
	if _, err := LoadFrom([]string{"LOCAL_NETWORK=0.0.0.0/0"}); err == nil {
		t.Fatal("default route accepted")
	}
	if _, err := LoadFrom([]string{"LOCAL_NETWORK=2001:db8::/32"}); err == nil {
		t.Fatal("ipv6 accepted")
	}
}

func TestPortZeroWhenUnset(t *testing.T) {
	cfg, err := LoadFrom([]string{"WS_PORT="})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 0 {
		t.Fatal(cfg.Port)
	}
	cfg, err = LoadFrom([]string{"WS_PORT=443"})
	if err != nil || cfg.Port != 443 {
		t.Fatal(err, cfg.Port)
	}
}
