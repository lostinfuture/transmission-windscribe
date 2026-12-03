package windscribe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteFresh(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "windscribe_cli.conf")
	if err := Write(path, Conf{AllowLAN: true, Protocol: "wireguard", Firewall: true}, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if !strings.Contains(text, "ManualConnectionPort=443") || strings.Contains(text, "DNSManager") {
		t.Fatalf("%s", text)
	}
	if !strings.Contains(text, "FirewallMode=Auto") || !strings.Contains(text, "FirewallWhen=Before Connection") {
		t.Fatalf("%s", text)
	}
}

func TestWritePreservesDNSAndDropsFirewallWhen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "windscribe_cli.conf")
	if err := os.WriteFile(path, []byte("[Connection]\nDNSManager=Auto\nFirewallWhen=Before Connection\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, Conf{Protocol: "udp", Port: 1194, Firewall: false}, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	text := string(b)
	if !strings.Contains(text, "DNSManager=Auto") {
		t.Fatalf("dns dropped: %s", text)
	}
	if strings.Contains(text, "FirewallWhen=") {
		t.Fatalf("firewall when kept: %s", text)
	}
	if !strings.Contains(text, "FirewallMode=Manual") || !strings.Contains(text, "ManualConnectionPort=1194") || !strings.Contains(text, "ManualConnectionProtocol=UDP") {
		t.Fatalf("%s", text)
	}
}

func TestWriteReplacesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "windscribe_cli.conf")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, Conf{AllowLAN: true, Protocol: "wireguard", Firewall: true}, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "secret" {
		t.Fatalf("symlink target changed: %q", got)
	}
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		t.Fatal("conf is still a symlink")
	}
	text, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(text), "ManualConnectionPort=443") {
		t.Fatalf("%v %s", err, text)
	}
}

func TestMergeInsertsBeforeNextSection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "windscribe_cli.conf")
	in := "[General]\nCustom=1\n[Connection]\nDNSManager=Auto\n[Extra]\nKeep=yes\n"
	if err := os.WriteFile(path, []byte(in), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, Conf{AllowLAN: true, Protocol: "wireguard", Firewall: true}, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(text)
	gen := strings.Index(s, "[General]")
	launch := strings.Index(s, "LaunchOnStartup=false")
	conn := strings.Index(s, "[Connection]")
	fw := strings.Index(s, "FirewallWhen=Before Connection")
	extra := strings.Index(s, "[Extra]")
	if gen < 0 || launch < 0 || conn < 0 || fw < 0 || extra < 0 {
		t.Fatal(s)
	}
	if !(gen < launch && launch < conn && conn < fw && fw < extra) {
		t.Fatal(s)
	}
	if !strings.Contains(s, "DNSManager=Auto") || !strings.Contains(s, "Keep=yes") || !strings.Contains(s, "Custom=1") {
		t.Fatal(s)
	}
}
