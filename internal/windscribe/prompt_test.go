package windscribe

import (
	"strings"
	"testing"
	"time"
)

type chunkThenBlock struct {
	b    []byte
	done bool
	hold chan struct{}
}

func (c *chunkThenBlock) Read(p []byte) (int, error) {
	if !c.done {
		c.done = true
		return copy(p, c.b), nil
	}
	<-c.hold
	return 0, nil
}

func TestMFAChunkWithoutNewline(t *testing.T) {
	r := &chunkThenBlock{b: []byte("2FA code:"), hold: make(chan struct{})}
	start := time.Now()
	kind, text := ReadPrompt(r, time.Second)
	if kind != "mfa" {
		t.Fatalf("kind %q text %q", kind, text)
	}
	if strings.Contains(text, "\n") {
		t.Fatalf("waited for a newline: %q", text)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("blocked after the chunk")
	}
}

func TestClassifyLoggedInAfterPrompt(t *testing.T) {
	if got := Classify("2FA code: 000000\nLogged in"); got != "logged-in" {
		t.Fatal(got)
	}
	if got := Classify("2FA code: 1\n2FA code:"); got != "mfa" {
		t.Fatal(got)
	}
	if got := Classify("Please type the numbers above to continue:"); got != "captcha" {
		t.Fatal(got)
	}
}
