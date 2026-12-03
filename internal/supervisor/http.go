package supervisor

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"

	"transmission-windscribe/internal/windscribe"
)

//go:embed page.html page.css
var pageFS embed.FS

var protocols = []string{"wireguard", "udp", "tcp", "stealth", "wstunnel"}

func protocolLabel(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "wireguard":
		return "WireGuard"
	case "udp":
		return "UDP"
	case "tcp":
		return "TCP"
	case "stealth":
		return "Stealth"
	case "wstunnel":
		return "WSTunnel"
	default:
		return p
	}
}

func firewallEngaged(state string, want bool) bool {
	switch state {
	case "On", "Always On":
		return true
	case "Off":
		return false
	default:
		return want
	}
}

type view struct {
	Token         string
	Phase         string
	Flash         string
	Locations     []windscribe.Location
	List          string
	Protocol      string
	Protocols     []string
	PortField     string
	Location      string
	Static        bool
	Firewall      bool
	Tunnel        bool
	Bind          string
	Exit          string
	ExecCmd       string
	Groups        []locGroup
	ConnectState  string
	FirewallState string
}

type locGroup struct {
	Name string
	Rows []windscribe.Location
}

type pageRequest struct {
	Path string
	List string
	Form url.Values
}

type pageCall struct {
	Req   pageRequest
	Reply chan view
}

type pageServer struct {
	token  string
	calls  chan pageCall
	busy   func() bool
	ready  func() bool
	cached func() view
	tmpl   *template.Template
	css    []byte
	mux    *http.ServeMux
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func newPageServer(token string, calls chan pageCall, busy func() bool, cached func() view) (*pageServer, error) {
	html, err := pageFS.ReadFile("page.html")
	if err != nil {
		return nil, err
	}
	css, err := pageFS.ReadFile("page.css")
	if err != nil {
		return nil, err
	}
	tmpl, err := template.New("page").Funcs(template.FuncMap{
		"protocolLabel":   protocolLabel,
		"firewallEngaged": firewallEngaged,
	}).Parse(string(html))
	if err != nil {
		return nil, err
	}
	ps := &pageServer{token: token, calls: calls, busy: busy, cached: cached, tmpl: tmpl, css: css}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /page.css", ps.cssHandler)
	mux.HandleFunc("GET /{$}", ps.get)
	for _, p := range []string{
		"/login", "/login/code", "/connect", "/disconnect", "/firewall",
		"/ip/rotate", "/ip/fav", "/ip/unfav", "/logout", "/logs/send",
		"/preferences/reload", "/keylimit", "/ignoresslerrors", "/ports", "/amneziawg", "/status",
	} {
		mux.HandleFunc("POST "+p, ps.post)
	}
	ps.mux = mux
	return ps, nil
}

func (ps *pageServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	if !HostAllowed(r.Host) {
		http.Error(w, "bad host", http.StatusBadRequest)
		return
	}
	ps.mux.ServeHTTP(w, r)
}

func (ps *pageServer) cssHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(ps.css)
}

func (ps *pageServer) get(w http.ResponseWriter, r *http.Request) {
	if ps.ready != nil && !ps.ready() {
		ps.render(w, view{Phase: "boot"})
		return
	}
	if ps.busy != nil && ps.busy() {
		ps.render(w, ps.cached())
		return
	}
	v := ps.roundTrip(pageRequest{Path: "/", List: listQuery(r)})
	ps.render(w, v)
}

func (ps *pageServer) post(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if !PostAllowed(r.Host, r.Header.Get("Origin"), r.Header.Get("Referer"), r.PostForm.Get("csrf"), ps.token) {
		http.Error(w, "rejected", http.StatusForbidden)
		return
	}
	_ = ps.roundTrip(pageRequest{Path: r.URL.Path, Form: r.PostForm})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (ps *pageServer) roundTrip(req pageRequest) view {
	reply := make(chan view, 1)
	ps.calls <- pageCall{Req: req, Reply: reply}
	return <-reply
}

func (ps *pageServer) render(w http.ResponseWriter, v view) {
	if v.Protocols == nil {
		v.Protocols = protocols
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := ps.tmpl.Execute(w, v); err != nil {
		http.Error(w, "page", http.StatusInternalServerError)
	}
}

func listQuery(r *http.Request) string {
	switch r.URL.Query().Get("list") {
	case "fav", "static":
		return r.URL.Query().Get("list")
	default:
		return ""
	}
}

// HostAllowed accepts an IP or localhost, with an optional port. A DNS name is rejected.
func HostAllowed(host string) bool {
	if host == "" {
		return false
	}
	h := host
	if name, _, err := net.SplitHostPort(host); err == nil {
		h = name
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	return net.ParseIP(h) != nil
}

// PostAllowed accepts a same-host Origin or Referer, or the token from the last page.
func PostAllowed(host, origin, referer, formToken, token string) bool {
	if token != "" && len(formToken) == len(token) && subtle.ConstantTimeCompare([]byte(formToken), []byte(token)) == 1 {
		return true
	}
	return originMatches(origin, host) || originMatches(referer, host)
}

func originMatches(raw, host string) bool {
	if raw == "" || host == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, host)
}

type busyFlag struct{ v atomic.Bool }

func (b *busyFlag) set(on bool) { b.v.Store(on) }
func (b *busyFlag) get() bool   { return b.v.Load() }
