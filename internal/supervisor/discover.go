package supervisor

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Addr is one global address from `ip -o addr`.
type Addr struct {
	Iface string
	IP    string
}

// Nameservers returns every nameserver address in a resolv.conf document.
func Nameservers(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && fields[0] == "nameserver" {
			out = append(out, fields[1])
		}
	}
	return out
}

// ResolvProblem lists nameservers that are 127.0.0.11, were in the start snapshot, or reports an empty file.
func ResolvProblem(before, after []string) []string {
	if len(after) == 0 {
		return []string{"none"}
	}
	seen := map[string]bool{}
	for _, n := range before {
		seen[n] = true
	}
	var bad []string
	for _, n := range after {
		if n == "127.0.0.11" || seen[n] {
			bad = append(bad, n)
		}
	}
	return bad
}

// UnixPaths returns filesystem socket paths from /proc/net/unix. Abstract sockets are omitted.
func UnixPaths(text string) map[string]struct{} {
	out := map[string]struct{}{}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		path := fields[len(fields)-1]
		if path == "" || strings.HasPrefix(path, "@") {
			continue
		}
		if !strings.HasPrefix(path, "/") {
			continue
		}
		out[path] = struct{}{}
	}
	return out
}

// NewUnix returns filesystem paths present in after and absent in before.
func NewUnix(before, after map[string]struct{}) []string {
	var out []string
	for p := range after {
		if _, ok := before[p]; ok {
			continue
		}
		out = append(out, p)
	}
	return out
}

// ParseIPAddr parses `ip -o addr` lines.
func ParseIPAddr(text string) []Addr {
	var out []Addr
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		_, rest, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 3 {
			continue
		}
		ip, _, _ := strings.Cut(fields[2], "/")
		out = append(out, Addr{Iface: fields[0], IP: ip})
	}
	return out
}

// ParseDefault reads `default via <gw> dev <extif>`.
func ParseDefault(text string) (gw, dev string, err error) {
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) >= 5 && f[0] == "default" && f[1] == "via" && f[3] == "dev" {
			return f[2], f[4], nil
		}
	}
	return "", "", fmt.Errorf("no pre-tunnel default route")
}

// RouteFamily selects the pre-tunnel gateway for one LOCAL_NETWORK prefix.
// An IPv6 prefix uses the IPv6 default route.
func RouteFamily(p netip.Prefix, gw4, dev4, gw6, dev6 string) (fam, gw, dev string, err error) {
	if p.Addr().Is4() {
		if gw4 == "" || dev4 == "" {
			return "", "", "", errors.New("no pre-tunnel default route")
		}
		return "-4", gw4, dev4, nil
	}
	if gw6 == "" || dev6 == "" {
		return "", "", "", errors.New("no pre-tunnel ipv6 default route")
	}
	return "-6", gw6, dev6, nil
}

// ChooseBind picks the tunnel address. prev holds the pre-connect addresses.
func ChooseBind(prev map[string]bool, rows []Addr, extif string) (string, error) {
	var cands []Addr
	for _, r := range rows {
		if r.Iface == "lo" || r.Iface == extif || prev[r.IP] {
			continue
		}
		cands = append(cands, r)
	}
	if len(cands) == 0 {
		return "", fmt.Errorf("no local tunnel address")
	}
	if len(cands) == 1 {
		return cands[0].IP, nil
	}
	var matched []Addr
	for _, c := range cands {
		n := strings.ToLower(c.Iface)
		if strings.Contains(n, "wg") || strings.Contains(n, "wind") || strings.Contains(n, "tun") {
			matched = append(matched, c)
		}
	}
	if len(matched) == 1 {
		return matched[0].IP, nil
	}
	parts := make([]string, 0, len(cands))
	for _, c := range cands {
		parts = append(parts, c.Iface+" "+c.IP)
	}
	return "", fmt.Errorf("iface address %s", strings.Join(parts, ", "))
}

// RouteDev returns the device from `ip route get` output.
func RouteDev(text string) string {
	f := strings.Fields(text)
	for i, x := range f {
		if x == "dev" && i+1 < len(f) {
			return f[i+1]
		}
	}
	return ""
}

// FirstHost is the network address plus one when the prefix length is at most 31.
func FirstHost(p netip.Prefix) netip.Addr {
	addr := p.Masked().Addr()
	if p.Bits() <= 31 {
		return addr.Next()
	}
	return addr
}

// WidePrefix is true for lengths /8 through /15.
func WidePrefix(p netip.Prefix) bool {
	return p.Bits() >= 8 && p.Bits() <= 15
}
