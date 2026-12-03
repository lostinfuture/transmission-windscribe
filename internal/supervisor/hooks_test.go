package supervisor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecretEnv(t *testing.T) {
	if !secretEnvName("TRANSMISSION_RPC_PASSWORD") || !secretEnvName("MY_TOKEN") || secretEnvName("LOCAL_NETWORK") {
		t.Fatal("secret name match")
	}
	env := childEnv([]string{"LOCAL_NETWORK=192.168.1.0/24", "TRANSMISSION_RPC_PASSWORD=x", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/bus", "PATH=/bin"})
	if len(env) != 2 {
		t.Fatal(env)
	}
	stripped := dropEnv([]string{"HOME=/root", "PATH=/usr/bin", "FOO=bar"}, "HOME", "PATH")
	if len(stripped) != 1 || stripped[0] != "FOO=bar" {
		t.Fatal(stripped)
	}
}

func TestScriptFile(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("script owner checks need root")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "windscribe-pre-start.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := scriptFile(st); err != nil {
		t.Fatal(err)
	}
	if err := scriptDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o775); err != nil {
		t.Fatal(err)
	}
	st, err = os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := scriptFile(st); err == nil {
		t.Fatal("group writable accepted")
	}
	link := filepath.Join(dir, "link.sh")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	st, err = os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := scriptFile(st); err == nil {
		t.Fatal("symlink accepted")
	}
	missing := filepath.Join(dir, "nope.sh")
	r := NewReaper()
	defer r.Stop()
	if err := runScript(r, missing, hookArgs("", "best", "init"), nil); err != nil {
		t.Fatal(err)
	}
}
