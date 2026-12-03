package supervisor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveChoice(t *testing.T) {
	cfg := Config{Location: "best", Protocol: "wireguard", Port: 0}
	dir := t.TempDir()
	path := filepath.Join(dir, "wrapper.json")
	loc, proto, port, static, warn := ResolveChoice(cfg, path)
	if warn != nil || loc != "best" || proto != "wireguard" || port != 0 || static {
		t.Fatalf("%s %s %d %v %v", loc, proto, port, static, warn)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	loc, proto, port, static, warn = ResolveChoice(cfg, path)
	if warn == nil || loc != "best" || proto != "wireguard" || port != 0 {
		t.Fatalf("invalid: %s %s %d %v", loc, proto, port, warn)
	}
	if err := os.WriteFile(path, []byte("{\"static\":true,\"location\":\"Toronto\",\"protocol\":\"udp\",\"port\":0}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loc, proto, port, static, warn = ResolveChoice(cfg, path)
	if warn != nil || loc != "Toronto" || proto != "udp" || port != 0 || !static {
		t.Fatalf("valid: %s %s %d %v %v", loc, proto, port, static, warn)
	}
}
