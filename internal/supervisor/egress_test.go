package supervisor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestFetchEgress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","country":"Switzerland","countryCode":"CH","region":"ZH","regionName":"Zurich","city":"Zurich","isp":"Datacamp Limited","query":"82.29.100.176"}`))
	}))
	defer srv.Close()

	info, err := fetchEgress(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if info.Query != "82.29.100.176" || info.City != "Zurich" || info.Country != "Switzerland" || info.CountryCode != "CH" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestFetchEgressRejectsFail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"fail","message":"reserved range"}`))
	}))
	defer srv.Close()

	if _, err := fetchEgress(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("expected error for fail status")
	}
}

func TestEgressTrackerWritesAndClears(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","country":"Switzerland","countryCode":"CH","regionName":"Zurich","city":"Zurich","isp":"Datacamp Limited","query":"82.29.100.176"}`))
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "egress.json")
	tr := newEgressTracker(path)
	tr.endpoint = srv.URL
	tr.client = srv.Client()

	tr.Update(true, "82.29.100.176")

	deadline := time.Now().Add(2 * time.Second)
	var got EgressInfo
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(path); err == nil {
			if json.Unmarshal(b, &got) == nil && got.City == "Zurich" {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got.Query != "82.29.100.176" || got.City != "Zurich" || got.Country != "Switzerland" {
		t.Fatalf("unexpected written egress: %+v", got)
	}

	// Repeated poll with same IP does not trigger another ip-api call.
	tr.Update(true, "82.29.100.176")
	time.Sleep(30 * time.Millisecond)
	if hits.Load() != 1 {
		t.Fatalf("expected 1 lookup, got %d", hits.Load())
	}

	// Tunnel drop marks egress offline immediately.
	tr.Update(false, "")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var down EgressInfo
	if err := json.Unmarshal(b, &down); err != nil {
		t.Fatal(err)
	}
	if down.Status != "fail" || down.Query != "" {
		t.Fatalf("expected offline marker, got %+v", down)
	}
}
