package supervisor

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"transmission-windscribe/internal/nofollow"
	"transmission-windscribe/internal/windscribe"
)

// Snapshot is /run/ws-supervisor/status.json.
type Snapshot struct {
	ConnectState     string `json:"connect_state"`
	FirewallState    string `json:"firewall_state"`
	Protocol         string `json:"protocol"`
	ProtocolPort     int    `json:"protocol_port"`
	LoginState       string `json:"login_state"`
	ExitIP           string `json:"exit_ip"`
	BindIPv4         string `json:"bind_ipv4"`
	Location         string `json:"location"`
	HelperSocket     string `json:"helper_socket"`
	HelperPID        int    `json:"helper_pid"`
	EnginePID        int    `json:"engine_pid"`
	TransmissionPID  int    `json:"transmission_pid"`
	RPCPort          int    `json:"rpc_port"`
	FirewallRequired bool   `json:"firewall_required"`
	TunnelUp         bool   `json:"tunnel_up"`
	UpdatedUnix      int64  `json:"updated_unix"`
	OperatorAction   bool   `json:"operator_action,omitempty"`
	ExpectProtocol   string `json:"expect_protocol,omitempty"`
	ExpectPort       int    `json:"expect_port,omitempty"`
}

// ValidateSnapshot checks the tunnel half of the health contract.
// alive reports whether /proc/<pid> exists. operator_action skips the freshness check.
func ValidateSnapshot(st Snapshot, now int64, interval time.Duration, alive func(int) bool) error {
	if !st.OperatorAction {
		window := int64(interval / time.Second * 2)
		if window < 1 {
			window = 1
		}
		if st.UpdatedUnix <= 0 || now-st.UpdatedUnix > window {
			return fmt.Errorf("status is stale")
		}
	}
	if !st.TunnelUp {
		return fmt.Errorf("tunnel is down")
	}
	if !windscribe.ConnectReady(st.ConnectState) {
		return fmt.Errorf("connect state %q", st.ConnectState)
	}
	wantProto := st.ExpectProtocol
	if wantProto == "" {
		wantProto = "wireguard"
	}
	if !strings.EqualFold(st.Protocol, wantProto) {
		return fmt.Errorf("protocol %q", st.Protocol)
	}
	wantPort := st.ExpectPort
	if wantPort == 0 {
		wantPort = 443
	}
	if st.ProtocolPort != wantPort {
		return fmt.Errorf("port fallback rejected")
	}
	if st.FirewallRequired {
		if st.FirewallState != "On" && st.FirewallState != "Always On" {
			return fmt.Errorf("firewall state %q", st.FirewallState)
		}
	} else if st.FirewallState != "Off" {
		return fmt.Errorf("firewall state %q", st.FirewallState)
	}
	if st.ExitIP == "" || st.BindIPv4 == "" {
		return fmt.Errorf("exit ip or bind address is empty")
	}
	for _, pid := range []int{st.HelperPID, st.EnginePID, st.TransmissionPID} {
		if pid <= 0 || !alive(pid) {
			return fmt.Errorf("pid %d is not alive", pid)
		}
	}
	if st.RPCPort < 1 {
		return fmt.Errorf("rpc port is missing")
	}
	return nil
}

func pidAlive(pid int) bool {
	_, err := os.Stat("/proc/" + strconv.Itoa(pid))
	return err == nil
}

// Healthcheck reads the status file and probes Transmission on loopback. It does not call windscribe-cli.
func Healthcheck() error {
	cfg, err := Load()
	if err != nil {
		return err
	}
	return healthcheckAt(cfg.Status, cfg, time.Now())
}

func healthcheckAt(path string, cfg Config, now time.Time) error {
	b, err := nofollow.ReadFile(path)
	if err != nil {
		return fmt.Errorf("no status: %w", err)
	}
	var st Snapshot
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	if c, err := windscribe.LoadChoice(filepathChoice(cfg)); err == nil {
		if c.Protocol != "" {
			st.ExpectProtocol = c.Protocol
		}
		if c.Port != 0 {
			st.ExpectPort = c.Port
		}
	}
	if st.ExpectProtocol == "" {
		st.ExpectProtocol = cfg.Protocol
	}
	if st.ExpectPort == 0 {
		st.ExpectPort = cfg.ExpectedPort()
	}
	if err := ValidateSnapshot(st, now.Unix(), cfg.StatusInterval, pidAlive); err != nil {
		return err
	}
	return dialLoopback(st.RPCPort, loopbackDial)
}

func filepathChoice(cfg Config) string {
	return cfg.HomeVPN + "/wrapper.json"
}

func writeSnapshot(path string, st Snapshot) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return nofollow.WriteFile(path, b, 0o600, 0, 0)
}
