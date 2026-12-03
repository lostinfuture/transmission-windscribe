package windscribe

import (
	"fmt"
	"strconv"
)

// ConnectArgs builds argv. It does not apply defaults. Port 0 omits the port token.
func ConnectArgs(location, protocol string, port int) ([]string, error) {
	if location == "" {
		return nil, fmt.Errorf("empty location")
	}
	if protocol == "" {
		return nil, fmt.Errorf("empty protocol")
	}
	switch protocol {
	case "wireguard", "udp", "tcp", "stealth", "wstunnel":
	default:
		return nil, fmt.Errorf("protocol %q", protocol)
	}
	token := protocol
	if port != 0 {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("port %d", port)
		}
		token = protocol + ":" + strconv.Itoa(port)
	}
	return []string{"connect", location, token}, nil
}

// LastLocationArgs is connect with no location argument.
func LastLocationArgs(protocol string, port int) ([]string, error) {
	args, err := ConnectArgs("best", protocol, port)
	if err != nil {
		return nil, err
	}
	return append([]string{"connect"}, args[2:]...), nil
}
