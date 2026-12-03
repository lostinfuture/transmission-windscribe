package supervisor

import (
	"testing"
	"time"
)

func aliveYes(int) bool { return true }

func TestValidateSnapshot(t *testing.T) {
	now := int64(1_000_000)
	ok := Snapshot{
		ConnectState: "Connected", FirewallState: "On", Protocol: "WireGuard", ProtocolPort: 443,
		LoginState: "Logged in", ExitIP: "203.0.113.5", BindIPv4: "10.14.0.2",
		HelperPID: 1, EnginePID: 2, TransmissionPID: 3, RPCPort: 9091,
		FirewallRequired: true, TunnelUp: true, UpdatedUnix: now,
		ExpectProtocol: "wireguard", ExpectPort: 443,
	}
	if err := ValidateSnapshot(ok, now, 30*time.Second, aliveYes); err != nil {
		t.Fatal(err)
	}
	city := ok
	city.ConnectState = "Connected to Toronto"
	if err := ValidateSnapshot(city, now, 30*time.Second, aliveYes); err != nil {
		t.Fatal(err)
	}
	checking := ok
	checking.ConnectState = "Connected to Toronto (checking the connection)"
	if err := ValidateSnapshot(checking, now, 30*time.Second, aliveYes); err == nil {
		t.Fatal("checking accepted")
	}
	stale := ok
	stale.UpdatedUnix = now - 120
	if err := ValidateSnapshot(stale, now, 30*time.Second, aliveYes); err == nil {
		t.Fatal("stale accepted")
	}
	paused := stale
	paused.OperatorAction = true
	if err := ValidateSnapshot(paused, now, 30*time.Second, aliveYes); err != nil {
		t.Fatal(err)
	}
	down := ok
	down.TunnelUp = false
	if err := ValidateSnapshot(down, now, 30*time.Second, aliveYes); err == nil {
		t.Fatal("down accepted")
	}
	off := ok
	off.FirewallRequired = false
	off.FirewallState = "On"
	if err := ValidateSnapshot(off, now, 30*time.Second, aliveYes); err == nil {
		t.Fatal("firewall on accepted when off is required")
	}
	off.FirewallState = "Off"
	if err := ValidateSnapshot(off, now, 30*time.Second, aliveYes); err != nil {
		t.Fatal(err)
	}
	port := ok
	port.ProtocolPort = 1194
	if err := ValidateSnapshot(port, now, 30*time.Second, aliveYes); err == nil || err.Error() != "port fallback rejected" {
		t.Fatal(err)
	}
	if err := ValidateSnapshot(ok, now, 30*time.Second, func(int) bool { return false }); err == nil {
		t.Fatal("dead pid accepted")
	}
}
