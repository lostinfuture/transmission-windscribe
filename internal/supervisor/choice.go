package supervisor

import (
	"fmt"
	"os"

	"transmission-windscribe/internal/windscribe"
)

// ResolveChoice returns wrapper.json when it is valid. Invalid JSON falls back to the environment.
func ResolveChoice(cfg Config, path string) (location, protocol string, port int, static bool, warn error) {
	c, err := windscribe.LoadChoice(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg.Location, cfg.Protocol, cfg.Port, false, nil
		}
		return cfg.Location, cfg.Protocol, cfg.Port, false, err
	}
	if c.Location != "" {
		if err := validLocation(c.Location); err != nil {
			return cfg.Location, cfg.Protocol, cfg.Port, false, err
		}
	}
	switch c.Protocol {
	case "wireguard", "udp", "tcp", "stealth", "wstunnel":
	default:
		return cfg.Location, cfg.Protocol, cfg.Port, false, fmt.Errorf("wrapper protocol %q", c.Protocol)
	}
	if c.Port < 0 || c.Port > 65535 {
		return cfg.Location, cfg.Protocol, cfg.Port, false, fmt.Errorf("wrapper port %d", c.Port)
	}
	return c.Location, c.Protocol, c.Port, c.Static, nil
}
