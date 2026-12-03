package supervisor

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the container contract for one run.
type Config struct {
	Location       string
	Protocol       string
	Port           int
	AllowLAN       bool
	Firewall       bool
	IPv6           bool
	ConnectTimeout time.Duration
	StatusInterval time.Duration
	Local          []netip.Prefix
	PUID           int
	PGID           int
	ApplyPerms     bool
	Home           string
	OpenFiles      int
	LogStdout      bool
	AllowUPnP      bool
	AllowScripts   bool
	RPCUser        string
	RPCPassword    string
	RPCPort        int
	WebHome        string
	// CacheMiB is nil when neither cache variable is set. Zero turns the cache off.
	CacheMiB   *int
	RootWarned bool

	CLI     string
	Helper  string
	Engine  string
	DBus    string
	RunDir  string
	HomeVPN string
	Status  string
	Wrapper string
	IP      string
}

// Load reads the process environment.
func Load() (Config, error) {
	return LoadFrom(os.Environ())
}

// LoadFrom reads env in KEY=VALUE form.
func LoadFrom(env []string) (Config, error) {
	m := map[string]string{}
	present := map[string]bool{}
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		if !ok {
			continue
		}
		m[k] = v
		present[k] = true
	}
	if err := deny(present); err != nil {
		return Config{}, err
	}
	cfg := Config{
		Location:       "best",
		Protocol:       "wireguard",
		AllowLAN:       true,
		Firewall:       true,
		ConnectTimeout: 90 * time.Second,
		StatusInterval: 30 * time.Second,
		PUID:           1000,
		PGID:           1000,
		ApplyPerms:     true,
		Home:           "/config/transmission-home",
		OpenFiles:      8192,
		LogStdout:      true,
		RPCPort:        9091,
		CLI:            "/opt/windscribe/windscribe-cli",
		Helper:         "/opt/windscribe/helper",
		Engine:         "/opt/windscribe/Windscribe",
		DBus:           "dbus-daemon",
		RunDir:         "/run/ws-supervisor",
		HomeVPN:        "/windscribe",
		Status:         "/run/ws-supervisor/status.json",
		Wrapper:        "0.0.0.0:9090",
		IP:             "ip",
	}
	var err error
	if v, ok := m["WS_LOCATION"]; ok && strings.TrimSpace(v) != "" {
		cfg.Location = strings.TrimSpace(v)
	}
	if err = validLocation(cfg.Location); err != nil {
		return Config{}, err
	}
	if v, ok := m["WS_PROTOCOL"]; ok && v != "" {
		cfg.Protocol = strings.ToLower(v)
	}
	switch cfg.Protocol {
	case "wireguard", "udp", "tcp", "stealth", "wstunnel":
	default:
		return Config{}, fmt.Errorf("WS_PROTOCOL %q", cfg.Protocol)
	}
	if v, ok := m["WS_PORT"]; ok && v != "" {
		n, nerr := strconv.Atoi(v)
		if nerr != nil || n < 1 || n > 65535 {
			return Config{}, fmt.Errorf("WS_PORT %q", v)
		}
		cfg.Port = n
	}
	if cfg.AllowLAN, err = boolEnv(m, "WS_ALLOW_LAN", true); err != nil {
		return Config{}, err
	}
	if cfg.Firewall, err = boolEnv(m, "WS_FIREWALL", true); err != nil {
		return Config{}, err
	}
	if cfg.IPv6, err = boolEnv(m, "WS_IPV6", false); err != nil {
		return Config{}, err
	}
	if v := m["WS_CONNECT_TIMEOUT"]; v != "" {
		n, nerr := strconv.Atoi(v)
		if nerr != nil || n < 15 || n > 300 {
			return Config{}, fmt.Errorf("WS_CONNECT_TIMEOUT must be an integer from 15 to 300")
		}
		cfg.ConnectTimeout = time.Duration(n) * time.Second
	}
	if v := m["WS_STATUS_INTERVAL"]; v != "" {
		n, nerr := strconv.Atoi(v)
		if nerr != nil || n < 10 || n > 120 {
			return Config{}, fmt.Errorf("WS_STATUS_INTERVAL must be an integer from 10 to 120")
		}
		cfg.StatusInterval = time.Duration(n) * time.Second
	}
	if cfg.ApplyPerms, err = boolEnv(m, "GLOBAL_APPLY_PERMISSIONS", true); err != nil {
		return Config{}, err
	}
	if cfg.LogStdout, err = boolEnv(m, "LOG_TO_STDOUT", true); err != nil {
		return Config{}, err
	}
	if cfg.AllowUPnP, err = boolEnv(m, "ALLOW_UPNP", false); err != nil {
		return Config{}, err
	}
	if cfg.AllowScripts, err = boolEnv(m, "ALLOW_TORRENT_SCRIPTS", false); err != nil {
		return Config{}, err
	}
	if v := m["TRANSMISSION_HOME"]; v != "" {
		cfg.Home = v
	}
	if v := m["OPEN_FILES_LIMIT"]; v != "" {
		n, nerr := strconv.Atoi(v)
		if nerr != nil || n < 1 {
			return Config{}, fmt.Errorf("OPEN_FILES_LIMIT %q", v)
		}
		cfg.OpenFiles = n
	}
	cfg.RPCUser = first(m["TRANSMISSION_RPC_USERNAME"], m["TRANSMISSION_RPC_USER"])
	cfg.RPCPassword = m["TRANSMISSION_RPC_PASSWORD"]
	if (cfg.RPCUser == "") != (cfg.RPCPassword == "") {
		return Config{}, errors.New("set both TRANSMISSION_RPC_USERNAME and TRANSMISSION_RPC_PASSWORD, or neither")
	}
	if v := m["TRANSMISSION_RPC_PORT"]; v != "" {
		n, nerr := strconv.Atoi(v)
		if nerr != nil || n < 1 || n > 65535 {
			return Config{}, fmt.Errorf("TRANSMISSION_RPC_PORT %q", v)
		}
		cfg.RPCPort = n
	}
	cache, err := applyCache(m)
	if err != nil {
		return Config{}, err
	}
	cfg.CacheMiB = cache
	puidSet := m["PUID"] != ""
	pgidSet := m["PGID"] != ""
	if puidSet {
		cfg.PUID, err = strconv.Atoi(m["PUID"])
		if err != nil || cfg.PUID < 0 {
			return Config{}, fmt.Errorf("PUID %q", m["PUID"])
		}
	}
	if pgidSet {
		cfg.PGID, err = strconv.Atoi(m["PGID"])
		if err != nil || cfg.PGID < 0 {
			return Config{}, fmt.Errorf("PGID %q", m["PGID"])
		}
	}
	if puidSet && !pgidSet {
		cfg.PGID = cfg.PUID
	}
	if pgidSet && !puidSet {
		cfg.PUID = cfg.PGID
	}
	if cfg.PUID == 61000 || cfg.PGID == 61000 {
		return Config{}, errors.New("PUID and PGID must not be 61000")
	}
	if cfg.PGID == 0 && cfg.PUID != 0 {
		return Config{}, errors.New("PGID must not be 0")
	}
	cfg.RootWarned = cfg.PUID == 0
	local, err := parseNets(m["LOCAL_NETWORK"], cfg.IPv6)
	if err != nil {
		return Config{}, err
	}
	cfg.Local = local
	if m["TRANSMISSION_WEB_HOME"] != "" {
		cfg.WebHome = m["TRANSMISSION_WEB_HOME"]
	} else {
		home, err := webHome(m["TRANSMISSION_WEB_UI"])
		if err != nil {
			return Config{}, err
		}
		cfg.WebHome = home
	}
	return cfg, nil
}

func validLocation(s string) error {
	if strings.HasPrefix(s, "-") {
		return fmt.Errorf("WS_LOCATION %q", s)
	}
	if len(s) < 1 || len(s) > 64 {
		return fmt.Errorf("WS_LOCATION length must be 1 to 64")
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == ' ' || r == '-' || r == '_' || r == '\'' || r == '.':
		default:
			return fmt.Errorf("WS_LOCATION %q", s)
		}
	}
	return nil
}

func deny(present map[string]bool) error {
	groups := []struct {
		msg   string
		names []string
	}{
		{"this image is not transmission-openvpn; unset %s", []string{
			"ENABLE_UFW", "UFW_EXTRA_PORTS", "UFW_ALLOW_GW_NET", "CREATE_TUN_DEVICE",
			"OPENVPN_PROVIDER", "OPENVPN_CONFIG", "OPENVPN_USERNAME", "OPENVPN_PASSWORD",
			"OPENVPN_OPTS", "OPENVPN_DCO", "VPN_CONFIG_SOURCE", "GITHUB_CONFIG_SOURCE_REPO",
			"GITHUB_CONFIG_SOURCE_REVISION", "PORT_FORWARD", "DISABLE_PORT_UPDATER", "PIA_TOKEN",
			"NORDVPN_COUNTRY", "NORDVPN_CATEGORY", "NORDVPN_PROTOCOL",
		}},
		{"this image is not transmission-wireguard; unset %s", []string{
			"WIREGUARD_CONFIG", "WG_IMPLEMENTATION", "WG_HANDSHAKE_TIMEOUT", "ENABLE_KILLSWITCH",
			"PEER_DNS", "DROP_DEFAULT_ROUTE", "SELFHEAL", "HEALTH_CHECK_HOST", "ENABLE_RUSTNET",
			"RUSTNET_REFRESH_MS", "RUSTNET_PCAP", "ENABLE_IPV6",
		}},
		{"do not put the Windscribe account password in the environment; unset %s", []string{
			"WINDSCRIBE_USERNAME", "WINDSCRIBE_PASSWORD", "WINDSCRIBE_PASS", "WS_USERNAME", "WS_PASSWORD",
		}},
		{"the CLI cannot request a port forward; unset %s", []string{"PORT_FORWARDING", "WS_PORT_FORWARD"}},
		{"this image does not auto-update windscribe-cli; unset %s", []string{"WS_AUTO_UPDATE", "WINDSCRIBE_UPDATE"}},
	}
	for _, g := range groups {
		for _, name := range g.names {
			if present[name] {
				return fmt.Errorf(g.msg, name)
			}
		}
	}
	return nil
}

func parseNets(raw string, ipv6 bool) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("LOCAL_NETWORK %q: %w", part, err)
		}
		if p.Bits() < 8 {
			return nil, fmt.Errorf("LOCAL_NETWORK %s is rejected", p)
		}
		if !ipv6 && !p.Addr().Is4() {
			return nil, fmt.Errorf("LOCAL_NETWORK %s is rejected: ipv6 is disabled", p)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func webHome(v string) (string, error) {
	switch v {
	case "", "stock":
		return "", nil
	case "flood", "flood-for-transmission":
		return "/opt/transmission-ui/flood-for-transmission", nil
	case "transmissionic":
		return "/opt/transmission-ui/transmissionic", nil
	default:
		return "", fmt.Errorf("TRANSMISSION_WEB_UI=%q is not supported", v)
	}
}

func boolEnv(m map[string]string, key string, def bool) (bool, error) {
	v, ok := m[key]
	if !ok || v == "" {
		return def, nil
	}
	switch strings.ToLower(v) {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be true or false", key)
	}
}

func first(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func applyCache(m map[string]string) (*int, error) {
	mibRaw, hasMIB := m["TRANSMISSION_CACHE_SIZE_MIB"]
	mbRaw, hasMB := m["TRANSMISSION_CACHE_SIZE_MB"]
	if !hasMIB && !hasMB {
		return nil, nil
	}
	if hasMIB && hasMB && strings.TrimSpace(mibRaw) != strings.TrimSpace(mbRaw) {
		return nil, errors.New("TRANSMISSION_CACHE_SIZE_MIB and TRANSMISSION_CACHE_SIZE_MB disagree")
	}
	raw := mbRaw
	name := "TRANSMISSION_CACHE_SIZE_MB"
	if hasMIB {
		raw = mibRaw
		name = "TRANSMISSION_CACHE_SIZE_MIB"
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return nil, fmt.Errorf("%s: want a non-negative integer, got %q", name, raw)
	}
	return &n, nil
}

// ExpectedPort is 443 when WS_PORT is unset. Connect argv still omits the token.
func (c Config) ExpectedPort() int {
	if c.Port == 0 {
		return 443
	}
	return c.Port
}
