package windscribe

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveChoiceModeAndReload(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("chown 61000 needs root")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "wrapper.json")
	in := Choice{Static: true, Location: "Toronto", Protocol: "wireguard", Port: 0}
	if err := SaveChoice(path, in, 61000, 61000); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	got, err := LoadChoice(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != in {
		t.Fatalf("%+v", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temp file left behind: %d", len(entries))
	}
}

func TestLoadChoiceInvalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wrapper.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadChoice(path); err == nil {
		t.Fatal("invalid json accepted")
	}
}
