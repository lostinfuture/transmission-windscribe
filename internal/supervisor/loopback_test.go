package supervisor

import (
	"net"
	"testing"
	"time"
)

func TestDialLoopbackAcceptsOpenPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	// Accept and do not write. A port check must succeed without an HTTP status.
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(200 * time.Millisecond)
			c.Close()
		}
	}()
	if err := dialLoopback(port, time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestDialLoopbackRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if err := dialLoopback(port, 200*time.Millisecond); err == nil {
		t.Fatal("refused port accepted")
	}
}

func TestLoopbackOneMissAfterListen(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	s := &Sup{cfg: Config{RPCPort: port}}
	if err := s.loopback(); err != nil || !s.loopOK {
		t.Fatalf("first dial: ok=%v err=%v", s.loopOK, err)
	}
	ln.Close()
	start := time.Now()
	err = s.loopback()
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("err=%v elapsed=%s", err, time.Since(start))
	}
	if err.Error() != "loopback rpc blocked" {
		t.Fatal(err)
	}
}

func TestDialLoopbackBadPort(t *testing.T) {
	if err := dialLoopback(0, time.Second); err == nil {
		t.Fatal("port 0 accepted")
	}
}
