package windscribe

import (
	"net/netip"
	"strings"
)

// Location is one locationsString row.
type Location struct {
	Country  string
	City     string
	Nickname string
	Pinned   string
	Disabled bool
	Pro      bool
	Raw      string
	Static   bool
	Best     bool
	NoP2P    bool
}

// ParseLocations reads locationsString output. list is "", "fav", or "static".
// A static listing marks two-field rows as static. Other listings mark them as best.
func ParseLocations(stdout, list string) []Location {
	var out []Location
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		out = append(out, parseLocation(line, list == "static"))
	}
	return out
}

func parseLocation(line string, staticList bool) Location {
	loc := Location{Raw: line}
	body := line
	for {
		trimmed := false
		if strings.HasSuffix(body, " (Pro)") {
			loc.Disabled = true
			loc.Pro = true
			body = strings.TrimSuffix(body, " (Pro)")
			trimmed = true
		}
		if strings.HasSuffix(body, " (Disabled)") {
			loc.Disabled = true
			body = strings.TrimSuffix(body, " (Disabled)")
			trimmed = true
		}
		if strings.HasSuffix(body, " (10 Gbps)") {
			body = strings.TrimSuffix(body, " (10 Gbps)")
			trimmed = true
		}
		if strings.HasSuffix(body, " (No P2P)") || strings.HasSuffix(body, " (no p2p)") || strings.HasSuffix(body, " (No-P2P)") {
			loc.NoP2P = true
			body = strings.TrimSuffix(body, " (No P2P)")
			body = strings.TrimSuffix(body, " (no p2p)")
			body = strings.TrimSuffix(body, " (No-P2P)")
			trimmed = true
		}
		if !trimmed {
			break
		}
	}
	if i := strings.LastIndex(body, " ["); i >= 0 && strings.HasSuffix(body, "]") {
		ip := strings.TrimSuffix(body[i+2:], "]")
		if addr, err := netip.ParseAddr(ip); err == nil {
			loc.Pinned = addr.String()
			body = body[:i]
		}
	}
	parts := strings.Split(body, " - ")
	switch len(parts) {
	case 3:
		loc.Country, loc.City, loc.Nickname = parts[0], parts[1], parts[2]
	case 2:
		if staticList {
			loc.Static = true
			loc.City, loc.Nickname = parts[0], parts[1]
		} else {
			loc.Best = true
			loc.Country, loc.Nickname = parts[0], parts[1]
		}
	default:
		loc.Nickname = strings.TrimSpace(body)
	}
	if !loc.NoP2P && isNoP2P(loc.Country, loc.City, loc.Nickname, loc.Raw, loc.Static) {
		loc.NoP2P = true
	}
	return loc
}

// isNoP2P reports whether a location is restricted from P2P/torrenting use according to
// Windscribe's official network status, local regulations, and datacenter policies.
func isNoP2P(country, city, nickname, raw string, static bool) bool {
	rawLower := strings.ToLower(raw)
	if strings.Contains(rawLower, "no p2p") || strings.Contains(rawLower, "nop2p") || strings.Contains(rawLower, "no-p2p") {
		return true
	}

	c := strings.ToLower(strings.TrimSpace(country))
	switch c {
	case "albania",
		"bosnia", "bosnia and herzegovina", "bosnia & herzegovina",
		"cyprus",
		"india",
		"indonesia",
		"lithuania",
		"philippines",
		"russia", "russian federation",
		"south africa",
		"south korea", "korea", "korea, republic of",
		"thailand":
		return true
	}

	cit := strings.ToLower(strings.TrimSpace(city))
	nick := strings.ToLower(strings.TrimSpace(nickname))

	// Windscribe specific server nodes and cities where P2P is blocked:
	// - Bend - Oregon Trail
	// - Santa Clara - Inside
	// - Charlotte - Earnhardt
	// - Boston - MIT
	// - Tampa - Cuban Sandwich
	// - Philadelphia - Fresh Prince & Sunny
	switch {
	case cit == "bend" && strings.Contains(nick, "oregon trail"):
		return true
	case cit == "santa clara" && strings.Contains(nick, "inside"):
		return true
	case cit == "charlotte" && strings.Contains(nick, "earnhardt"):
		return true
	case cit == "boston" && strings.Contains(nick, "mit"):
		return true
	case cit == "tampa" && strings.Contains(nick, "cuban sandwich"):
		return true
	case cit == "philadelphia" && (strings.Contains(nick, "fresh prince") || strings.Contains(nick, "sunny")):
		return true
	case strings.Contains(nick, "oregon trail") || strings.Contains(nick, "cuban sandwich") || strings.Contains(nick, "fresh prince"):
		return true
	}

	// Residential static IPs in US and Canada:
	if (static || strings.Contains(rawLower, "static")) && strings.Contains(rawLower, "residential") {
		return true
	}

	return false
}

// ConnectArgv is the connect argv for a selectable row. Disabled or non-P2P rows return nil.
func (l Location) ConnectArgv(protocol string, port int, usePinned bool) ([]string, error) {
	if l.Disabled || l.NoP2P {
		return nil, nil
	}
	base, err := ConnectArgs("best", protocol, port)
	if err != nil {
		return nil, err
	}
	token := base[2]
	if l.Static {
		target := l.City
		if usePinned && l.Pinned != "" {
			target = l.Pinned
		}
		if target == "" {
			return nil, nil
		}
		return []string{"connect", "static", target, token}, nil
	}
	if l.Nickname == "" {
		return nil, nil
	}
	return []string{"connect", l.Nickname, token}, nil
}

// SelectValue is the location a row button posts. A static row whose nickname
// is an address posts that address, so two endpoints in one city stay distinct.
func (l Location) SelectValue() string {
	if l.Static {
		if _, err := netip.ParseAddr(l.Nickname); err == nil {
			return l.Nickname
		}
		if l.City != "" {
			return l.City
		}
	}
	return l.Nickname
}
