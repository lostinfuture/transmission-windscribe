//go:build linux

package supervisor

import (
	"path/filepath"
	"testing"
	"time"
)

func TestPageHoldDoesNotStartFlockBudget(t *testing.T) {
	h := &cliHold{path: filepath.Join(t.TempDir(), "cli.lock")}
	if err := h.lock(time.Second, nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- h.lock(15*time.Millisecond, nil)
	}()
	time.Sleep(80 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatal("poll returned while the page held the lock", err)
	default:
	}
	h.unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("poll did not continue after the page released the lock")
	}
}

func TestFlockBudgetWhileFileIsBusy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.lock")
	outer := &cliHold{path: path}
	if err := outer.lock(time.Second, nil); err != nil {
		t.Fatal(err)
	}
	outer.releaseMu()
	inner := &cliHold{path: path}
	start := time.Now()
	err := inner.lock(80*time.Millisecond, nil)
	if err != errFlock {
		t.Fatal(err)
	}
	if time.Since(start) < 60*time.Millisecond {
		t.Fatal("flock budget did not wait")
	}
	outer.drop()
}
