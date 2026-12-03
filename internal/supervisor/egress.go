package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"transmission-windscribe/internal/logx"
	"transmission-windscribe/internal/nofollow"
)

const (
	defaultIPAPIEndpoint = "http://ip-api.com/json/?fields=status,message,country,countryCode,region,regionName,city,isp,query"
	egressFetchTimeout   = 8 * time.Second
	egressRetryInterval  = 60 * time.Second
)

// EgressInfo matches the https://ip-api.com/docs/api:json response shape so
// web UIs can consume /run/ws-supervisor/egress.json directly.
type EgressInfo struct {
	Status      string `json:"status"`
	Message     string `json:"message,omitempty"`
	Query       string `json:"query"`
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"countryCode,omitempty"`
	Region      string `json:"region,omitempty"`
	RegionName  string `json:"regionName,omitempty"`
	City        string `json:"city,omitempty"`
	ISP         string `json:"isp,omitempty"`
	UpdatedUnix int64  `json:"updated_unix,omitempty"`
}

func fetchEgress(ctx context.Context, client *http.Client, endpoint string) (EgressInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return EgressInfo{}, err
	}
	req.Header.Set("User-Agent", "transmission-windscribe")
	resp, err := client.Do(req)
	if err != nil {
		return EgressInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return EgressInfo{}, fmt.Errorf("ip-api http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return EgressInfo{}, err
	}
	var info EgressInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return EgressInfo{}, err
	}
	if info.Status != "success" {
		if info.Message != "" {
			return EgressInfo{}, fmt.Errorf("ip-api %s", info.Message)
		}
		return EgressInfo{}, fmt.Errorf("ip-api status %q", info.Status)
	}
	info.Query = strings.TrimSpace(info.Query)
	if info.Query == "" {
		return EgressInfo{}, fmt.Errorf("ip-api empty query")
	}
	return info, nil
}

func writeEgress(path string, info EgressInfo) error {
	if err := nofollow.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(info)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return nofollow.WriteFile(path, b, 0o644, -1, -1)
}

type egressTracker struct {
	path     string
	endpoint string
	client   *http.Client
	now      func() time.Time

	mu          sync.Mutex
	gen         uint64
	inFlight    bool
	tunnelUp    bool
	targetIP    string
	resolvedIP  string
	resolvedLoc bool
	lastAttempt time.Time
}

func newEgressTracker(path string) *egressTracker {
	return &egressTracker{
		path:     path,
		endpoint: defaultIPAPIEndpoint,
		client:   &http.Client{Timeout: egressFetchTimeout},
		now:      time.Now,
	}
}

func (e *egressTracker) Update(tunnelUp bool, exitIP string) {
	if e == nil || e.path == "" {
		return
	}
	exitIP = strings.TrimSpace(exitIP)

	e.mu.Lock()
	if !tunnelUp || exitIP == "" {
		wasUp := e.tunnelUp || e.targetIP != "" || e.resolvedIP != ""
		e.gen++
		e.tunnelUp = false
		e.targetIP = ""
		e.resolvedIP = ""
		e.resolvedLoc = false
		e.mu.Unlock()
		if wasUp {
			_ = writeEgress(e.path, EgressInfo{Status: "fail", UpdatedUnix: e.now().Unix()})
		}
		return
	}

	e.tunnelUp = true
	changed := exitIP != e.targetIP
	if changed {
		e.gen++
		e.targetIP = exitIP
		if exitIP != e.resolvedIP {
			e.resolvedIP = ""
			e.resolvedLoc = false
		}
	}
	needFetch := !e.inFlight && (e.resolvedIP != exitIP || (!e.resolvedLoc && e.now().Sub(e.lastAttempt) >= egressRetryInterval))
	if !needFetch {
		e.mu.Unlock()
		return
	}
	e.inFlight = true
	e.lastAttempt = e.now()
	gen := e.gen
	e.mu.Unlock()

	if changed {
		// Publish the known VPN exit IP right away while geolocation resolves.
		_ = writeEgress(e.path, EgressInfo{
			Status:      "success",
			Query:       exitIP,
			UpdatedUnix: e.now().Unix(),
		})
	}

	go e.runLookup(gen, exitIP)
}

func (e *egressTracker) runLookup(gen uint64, exitIP string) {
	ctx, cancel := context.WithTimeout(context.Background(), egressFetchTimeout)
	defer cancel()

	info, err := fetchEgress(ctx, e.client, e.endpoint)

	e.mu.Lock()
	e.inFlight = false
	stale := !e.tunnelUp || e.gen != gen
	if stale {
		e.mu.Unlock()
		return
	}
	if err != nil {
		e.resolvedIP = exitIP
		e.resolvedLoc = false
		e.mu.Unlock()
		logx.Warn("supervisor", "egress lookup failed", "error", err.Error())
		return
	}
	info.UpdatedUnix = e.now().Unix()
	e.resolvedIP = exitIP
	e.resolvedLoc = info.City != "" || info.Country != "" || info.CountryCode != ""
	e.mu.Unlock()

	if err := writeEgress(e.path, info); err != nil {
		logx.Warn("supervisor", "egress write failed", "error", err.Error())
	}
}
