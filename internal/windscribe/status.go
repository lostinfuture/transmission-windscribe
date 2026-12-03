package windscribe

import (
	"fmt"
	"net/netip"
	"strings"
)

// Status is one windscribe-cli status transcript.
type Status struct {
	ConnectState string
	Starred      bool
	Firewall     string
	Protocol     string
	Port         int
	Login        string
	ExitIP       netip.Addr
	ExitLabel    string
}

// ParseStatus reads CLI stdout. Exit code 0 is not success. A missing IP label is not a parse error.
func ParseStatus(stdout string) (Status, error) {
	var st Status
	var vpn, pub string
	var vpnSet, pubSet bool
	required := map[string]bool{}
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.Contains(line, "Aborting:") {
			return Status{}, fmt.Errorf("%s", line)
		}
		label, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		label = strings.TrimSpace(label)
		value = strings.TrimSpace(value)
		switch label {
		case "Connect state", "Connection":
			required["connection"] = true
			if strings.HasPrefix(value, "*") {
				st.Starred = true
				value = strings.TrimSpace(strings.TrimPrefix(value, "*"))
			}
			st.ConnectState = value
		case "Firewall state", "Firewall":
			required["firewall"] = true
			st.Firewall = value
		case "Protocol":
			required["protocol"] = true
			name, port, err := splitProtocol(value)
			if err != nil {
				return Status{}, err
			}
			st.Protocol = name
			st.Port = port
		case "Login state", "Login":
			required["login"] = true
			st.Login = value
		case "VPN IP":
			if redactedIP(value) {
				break
			}
			vpn, vpnSet = value, true
		case "Public IP":
			if redactedIP(value) {
				break
			}
			pub, pubSet = value, true
		case "IP":
			addr, kind := splitMarkedIP(value)
			if redactedIP(addr) {
				break
			}
			switch kind {
			case "vpn":
				vpn, vpnSet = addr, true
			case "public":
				pub, pubSet = addr, true
			}
		}
	}
	// v2.25.7 prints Login, Connection, Firewall, and IP "<addr> (VPN)" or
	// "<addr> (public)". It omits Connection and Protocol while logged out,
	// and omits Protocol until the tunnel is connected. A value that starts
	// with Connected still requires Protocol. The v2.24.13 label names parse
	// the same way. Healthy rejects the disconnected shape.
	need := []string{"firewall", "login"}
	if st.Login == "Logged in" {
		need = append(need, "connection")
		if strings.HasPrefix(st.ConnectState, "Connected") {
			need = append(need, "protocol")
		}
	}
	for _, label := range need {
		if !required[label] {
			return Status{}, fmt.Errorf("status missing %s", label)
		}
	}
	switch {
	case vpnSet && pubSet && vpn != pub:
		return Status{}, fmt.Errorf("VPN IP %s and Public IP %s differ", vpn, pub)
	case vpnSet:
		addr, err := netip.ParseAddr(vpn)
		if err != nil {
			return Status{}, fmt.Errorf("VPN IP %q", vpn)
		}
		st.ExitIP = addr
		st.ExitLabel = "VPN IP"
	case pubSet:
		addr, err := netip.ParseAddr(pub)
		if err != nil {
			return Status{}, fmt.Errorf("Public IP %q", pub)
		}
		st.ExitIP = addr
		st.ExitLabel = "Public IP"
	}
	return st, nil
}

func redactedIP(value string) bool {
	return value == "---.---.---.---"
}

// splitMarkedIP reads the v2.25.7 IP value. kind is "vpn", "public", or "".
func splitMarkedIP(value string) (string, string) {
	switch {
	case strings.HasSuffix(value, " (VPN)"):
		return strings.TrimSuffix(value, " (VPN)"), "vpn"
	case strings.HasSuffix(value, " (public)"):
		return strings.TrimSuffix(value, " (public)"), "public"
	default:
		return value, ""
	}
}

// ConnectReady reports a tunnel the status gate can accept.
// A leading asterisk, "(checking the connection)", or "(network interference detected)" is not ready.
func ConnectReady(state string) bool {
	state = strings.TrimSpace(state)
	if state == "" || strings.HasPrefix(state, "*") || !strings.HasPrefix(state, "Connected") {
		return false
	}
	if strings.Contains(state, "(checking the connection)") || strings.Contains(state, "(network interference detected)") {
		return false
	}
	return true
}

func splitProtocol(value string) (string, int, error) {
	name := value
	port := 0
	if i := strings.LastIndex(value, ":"); i >= 0 {
		name = value[:i]
		p, err := parsePort(value[i+1:])
		if err != nil {
			return "", 0, fmt.Errorf("protocol %q", value)
		}
		port = p
	}
	return strings.TrimSpace(name), port, nil
}

func parsePort(s string) (int, error) {
	n := 0
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("bad")
		}
		n = n*10 + int(r-'0')
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("range")
	}
	return n, nil
}

// Healthy reports whether the status gate accepts this transcript for the requested protocol and port.
func (s Status) Healthy(protocol string, port int, firewallOn, ipv6 bool) error {
	if s.Starred || !ConnectReady(s.ConnectState) {
		return fmt.Errorf("connect state %q", s.ConnectState)
	}
	if s.Login != "Logged in" {
		return fmt.Errorf("login state %q", s.Login)
	}
	if firewallOn {
		if s.Firewall != "On" && s.Firewall != "Always On" {
			return fmt.Errorf("firewall state %q", s.Firewall)
		}
	} else if s.Firewall != "Off" {
		return fmt.Errorf("firewall state %q", s.Firewall)
	}
	if !strings.EqualFold(s.Protocol, protocol) {
		return fmt.Errorf("protocol %q", s.Protocol)
	}
	if s.Port != port {
		return fmt.Errorf("port fallback rejected")
	}
	if !s.ExitIP.IsValid() {
		return fmt.Errorf("exit ip missing")
	}
	if !ipv6 && !s.ExitIP.Is4() {
		return fmt.Errorf("exit ip %s is not ipv4", s.ExitIP)
	}
	return nil
}
