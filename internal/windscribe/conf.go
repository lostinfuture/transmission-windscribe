package windscribe

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"transmission-windscribe/internal/nofollow"
)

// Conf is the managed windscribe_cli.conf content.
type Conf struct {
	AllowLAN bool
	Protocol string
	Port     int
	Firewall bool
	IPv6     bool
}

var protocolName = map[string]string{
	"wireguard": "WireGuard",
	"udp":       "UDP",
	"tcp":       "TCP",
	"stealth":   "Stealth",
	"wstunnel":  "WStunnel",
}

// Write merges managed keys into path and leaves every other key, including DNSManager, alone.
// The file is created with O_EXCL and renamed over path, so a symlink is replaced and not followed.
func Write(path string, c Conf, uid, gid int) error {
	proto, ok := protocolName[c.Protocol]
	if !ok {
		return fmt.Errorf("protocol %q", c.Protocol)
	}
	port := c.Port
	if port == 0 {
		port = 443
	}
	allow := "false"
	if c.AllowLAN {
		allow = "true"
	}
	stack := "IPv4 Only"
	if c.IPv6 {
		stack = "Auto"
	}
	fw := "Manual"
	if c.Firewall {
		fw = "Auto"
	}
	managed := map[string]string{
		"LaunchOnStartup":          "false",
		"UpdateChannel":            "Release",
		"AllowLANTraffic":          allow,
		"Autoconnect":              "false",
		"ConnectionMode":           "Manual",
		"ManualConnectionProtocol": proto,
		"ManualConnectionPort":     strconv.Itoa(port),
		"FirewallMode":             fw,
		"IpStackEgress":            stack,
		"SplitTunnelingEnabled":    "false",
		"CircumventCensorship":     "false",
	}
	if c.Firewall {
		managed["FirewallWhen"] = "Before Connection"
	}
	text, err := mergeINI(path, managed, !c.Firewall)
	if err != nil {
		return err
	}
	return nofollow.WriteFile(path, []byte(text), 0o600, uid, gid)
}

var sectionKeys = map[string][]string{
	"[General]": {"LaunchOnStartup", "UpdateChannel"},
	"[Connection]": {
		"AllowLANTraffic", "Autoconnect", "ConnectionMode", "ManualConnectionProtocol",
		"ManualConnectionPort", "FirewallMode", "FirewallWhen", "IpStackEgress",
		"SplitTunnelingEnabled", "CircumventCensorship",
	},
}

func sectionOf(key string) string {
	for sec, keys := range sectionKeys {
		for _, k := range keys {
			if k == key {
				return sec
			}
		}
	}
	return ""
}

func mergeINI(path string, managed map[string]string, dropFirewallWhen bool) (string, error) {
	b, err := nofollow.ReadFile(path)
	if errors.Is(err, nofollow.ErrSymlink) {
		b, err = nil, nil
	}
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	seen := map[string]bool{}
	var out []string
	section := ""
	flush := func(sec string) {
		for _, k := range sectionKeys[sec] {
			if seen[k] {
				continue
			}
			v, ok := managed[k]
			if !ok {
				continue
			}
			out = append(out, k+"="+v)
			seen[k] = true
		}
	}
	for _, line := range strings.Split(string(b), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" && len(out) == 0 {
			continue
		}
		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			if section != "" {
				flush(section)
			}
			section = trim
			out = append(out, trim)
			continue
		}
		key, _, ok := strings.Cut(trim, "=")
		if !ok {
			out = append(out, line)
			continue
		}
		key = strings.TrimSpace(key)
		if dropFirewallWhen && key == "FirewallWhen" && (section == "[Connection]" || section == "") {
			continue
		}
		if v, ok := managed[key]; ok && sectionOf(key) == section {
			out = append(out, key+"="+v)
			seen[key] = true
			continue
		}
		out = append(out, line)
	}
	if section != "" {
		flush(section)
	}
	for _, sec := range []string{"[General]", "[Connection]"} {
		if hasSection(out, sec) {
			continue
		}
		if len(out) > 0 && out[len(out)-1] != "" {
			out = append(out, "")
		}
		out = append(out, sec)
		flush(sec)
	}
	text := strings.Join(out, "\n")
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return text, nil
}

func hasSection(out []string, header string) bool {
	for _, line := range out {
		if line == header {
			return true
		}
	}
	return false
}
