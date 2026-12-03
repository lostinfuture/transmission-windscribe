//go:build linux

package supervisor

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestOpenPtyLoopback(t *testing.T) {
	master, slave, err := openPty()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 32)
		n, err := slave.Read(buf)
		if err != nil && n == 0 {
			got <- err.Error()
			return
		}
		got <- string(buf[:n])
	}()
	if _, err := master.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-got:
		if !strings.Contains(s, "hello") {
			t.Fatalf("%q", s)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

func TestStdinPtyReachesChild(t *testing.T) {
	r := NewReaper()
	defer r.Stop()
	// Closing the master hangs up the pty and discards unread input.
	// The child has to be blocked in read before the line is written,
	// which is what the MFA prompt does.
	p, err := startProc(r, procSpec{
		Path:  "/bin/sh",
		Args:  []string{"-c", "if [ -t 0 ]; then echo tty; else echo notty; fi; read line; printf '%s\n' \"$line\""},
		Stdin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseStdin()
	if err := p.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	out, code, err := p.collect(2 * time.Second)
	if err != nil || code != 0 || !strings.Contains(out, "tty") || strings.Contains(out, "notty") || !strings.Contains(out, "hello") {
		t.Fatalf("code %d err %v out %q", code, err, out)
	}
}

func TestReaperRegisteredExit(t *testing.T) {
	r := NewReaper()
	defer r.Stop()
	p, err := startProc(r, procSpec{Path: "/bin/true"})
	if err != nil {
		t.Fatal(err)
	}
	out, code, err := p.collect(2 * time.Second)
	if err != nil || code != 0 {
		t.Fatalf("code %d err %v out %q", code, err, out)
	}
}

func TestReaperCollectsGrandchild(t *testing.T) {
	// 36 is PR_SET_CHILD_SUBREAPER.
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, 36, 1, 0, 0, 0, 0); errno != 0 {
		t.Fatal(errno)
	}
	r := NewReaper()
	defer r.Stop()
	p, err := startProc(r, procSpec{Path: "/bin/sh", Args: []string{"-c", "( /bin/sleep 0.05 ) &"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.collect(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if zombiesOf(os.Getpid()) == 0 && r.Orphans() > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := zombiesOf(os.Getpid()); n != 0 {
		t.Fatalf("zombies %d orphans %d", n, r.Orphans())
	}
}

func TestWaitKindNoNewline(t *testing.T) {
	a := newAccum()
	go func() {
		time.Sleep(30 * time.Millisecond)
		_, _ = a.Write([]byte("2FA code:"))
	}()
	start := time.Now()
	kind, text := a.waitKind(0, time.Now().Add(time.Second), nil)
	if kind != "mfa" || strings.Contains(text, "\n") {
		t.Fatalf("%s %q", kind, text)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("waited for a newline")
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		_, _ = a.Write([]byte("\nLogged in\n"))
		a.close()
	}()
	kind, _ = a.waitKind(len(text), time.Now().Add(time.Second), nil)
	if kind != "logged-in" {
		t.Fatal(kind)
	}
}

func zombiesOf(ppid int) int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	n := 0
	want := "PPid:\t" + strconv.Itoa(ppid)
	for _, e := range entries {
		b, err := os.ReadFile("/proc/" + e.Name() + "/status")
		if err != nil {
			continue
		}
		text := string(b)
		if strings.Contains(text, "State:\tZ") && strings.Contains(text, want) {
			n++
		}
	}
	return n
}

func TestCollectKeepsOutput(t *testing.T) {
	r := NewReaper()
	defer r.Stop()
	p, err := startProc(r, procSpec{Path: "/bin/echo", Args: []string{"hello-drain"}})
	if err != nil {
		t.Fatal(err)
	}
	out, code, err := p.collect(2 * time.Second)
	if err != nil || code != 0 || strings.TrimSpace(out) != "hello-drain" {
		t.Fatalf("code %d err %v out %q", code, err, out)
	}
}

func TestLogAsDoesNotAccumulate(t *testing.T) {
	r := NewReaper()
	defer r.Stop()
	p, err := startProc(r, procSpec{Path: "/bin/echo", Args: []string{"should-not-stick"}, LogAs: "helper"})
	if err != nil {
		t.Fatal(err)
	}
	out, code, err := p.collect(2 * time.Second)
	if err != nil || code != 0 || out != "" {
		t.Fatalf("code %d err %v out %q", code, err, out)
	}
}

func TestCredentialGroups(t *testing.T) {
	if _, err := vpnCredential(0); err == nil {
		t.Fatal("gid 0 accepted")
	}
	c, err := vpnCredential(42)
	if err != nil {
		t.Fatal(err)
	}
	if c.Uid != 61000 || c.Gid != 61000 || len(c.Groups) != 1 || c.Groups[0] != 42 || c.NoSetGroups {
		t.Fatalf("%+v", c)
	}
}
