package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// fakeProvider is a provider.Provider whose PrepareRequest records that it ran
// and sets a header a client also tries to set, so ordering is observable.
type fakeProvider struct {
	target   *url.URL
	prepared *int
}

func (f fakeProvider) Name() string     { return "fake" }
func (f fakeProvider) Target() *url.URL { return f.target }
func (f fakeProvider) PrepareRequest(r *http.Request) {
	*f.prepared++
	r.Header.Set("Authorization", "Bearer provider-key")
}
func (f fakeProvider) HealthCheck(context.Context, *http.Client) error { return nil }

// seen captures what the upstream actually received.
type seen struct {
	host   string
	path   string
	query  string
	body   string
	header http.Header
}

// upstream returns a backend server plus a pointer to what it last saw.
func upstream(t *testing.T) (*httptest.Server, *seen) {
	t.Helper()
	got := &seen{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.host, got.path, got.query = r.Host, r.URL.Path, r.URL.RawQuery
		got.body = string(b)
		got.header = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

// frontend puts newUpstreamProxy in front of the given backend base URL.
func frontend(t *testing.T, base string) (*httptest.Server, *int) {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse %q: %v", base, err)
	}
	prepared := 0
	fe := httptest.NewServer(newUpstreamProxy(fakeProvider{target: u, prepared: &prepared}))
	t.Cleanup(fe.Close)
	return fe, &prepared
}

func do(t *testing.T, fe *httptest.Server, path string, mutate func(*http.Request)) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, fe.URL+path, strings.NewReader(`{"model":"m"}`))
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
}

// The reason this proxy uses Rewrite rather than the deprecated Director.
//
// Measured 2026-12-18 with the inbound query below:
//
//	r.URL.Query()  ->  map[model:[good]]                  (three params dropped)
//	Director       ->  model=good&evil=1;admin=true&a=%zz (all four forwarded)
//	Rewrite        ->  model=good
//
// `;` is not a parameter separator and `%zz` is not valid percent-encoding, so
// Query() discards both and returns no error. Under Director a guard written
// as r.URL.Query().Get(...) would read one parameter while the proxy forwarded
// four. The `model=good` assertion is not decoration: without it this test
// would also pass if the proxy dropped the entire query string.
func TestUpstreamProxy_DropsQueryParamsGoCannotParseBack(t *testing.T) {
	be, got := upstream(t)
	fe, _ := frontend(t, be.URL)

	do(t, fe, "/v1/chat/completions?model=good&evil=1;admin=true&a=%zz", nil)

	if got.query != "model=good" {
		t.Errorf("upstream query = %q, want %q", got.query, "model=good")
	}
	for _, smuggled := range []string{"evil", "admin", "%zz"} {
		if strings.Contains(got.query, smuggled) {
			t.Errorf("upstream query %q still carries %q", got.query, smuggled)
		}
	}
}

// A legitimate multi-value query must survive untouched — repeated keys are
// parsable and carry no differential, so dropping them would be a regression
// and not a hardening.
func TestUpstreamProxy_PreservesParsableQuery(t *testing.T) {
	be, got := upstream(t)
	fe, _ := frontend(t, be.URL)

	do(t, fe, "/v1/models?model=a&model=b&stream=true", nil)

	if got.query != "model=a&model=b&stream=true" {
		t.Errorf("upstream query = %q, want it unchanged", got.query)
	}
	if got.path != "/v1/models" {
		t.Errorf("upstream path = %q, want /v1/models", got.path)
	}
}

// Director appended the peer address to whatever the client claimed, so the
// upstream received "203.0.113.9, 127.0.0.1" for a client that merely said so.
func TestUpstreamProxy_ReplacesClientSuppliedForwardingHeaders(t *testing.T) {
	be, got := upstream(t)
	fe, _ := frontend(t, be.URL)

	do(t, fe, "/v1/chat/completions", func(r *http.Request) {
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		r.Header.Set("X-Forwarded-Host", "evil.example")
		r.Header.Set("X-Forwarded-Proto", "https")
	})

	xff := got.header.Get("X-Forwarded-For")
	if strings.Contains(xff, "203.0.113.9") {
		t.Errorf("X-Forwarded-For = %q, still carries the client's claim", xff)
	}
	if xff == "" {
		t.Error("X-Forwarded-For is empty; the real peer should be recorded, not nothing")
	}
	if h := got.header.Get("X-Forwarded-Host"); h == "evil.example" {
		t.Errorf("X-Forwarded-Host = %q, taken from the client", h)
	}
	if p := got.header.Get("X-Forwarded-Proto"); p != "http" {
		t.Errorf("X-Forwarded-Proto = %q, want http (the real inbound scheme)", p)
	}
}

// Under Director the outbound Host stayed the one the client sent, so a client
// picked the Host header the upstream provider saw.
func TestUpstreamProxy_SendsTargetHostNotTheClientsClaim(t *testing.T) {
	be, got := upstream(t)
	fe, _ := frontend(t, be.URL)
	want := strings.TrimPrefix(be.URL, "http://")

	do(t, fe, "/v1/chat/completions", func(r *http.Request) {
		r.Host = "client-claimed.example"
	})

	if got.host != want {
		t.Errorf("upstream Host = %q, want the target %q", got.host, want)
	}
}

// PrepareRequest must run, and must run LAST: it carries the provider
// credential, and a client that sets Authorization itself must not win.
func TestUpstreamProxy_PrepareRequestRunsAndOverridesTheClient(t *testing.T) {
	be, got := upstream(t)
	fe, prepared := frontend(t, be.URL)

	do(t, fe, "/v1/chat/completions", func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer CLIENT-SUPPLIED")
	})

	if *prepared != 1 {
		t.Fatalf("PrepareRequest ran %d times, want 1", *prepared)
	}
	if auth := got.header.Get("Authorization"); auth != "Bearer provider-key" {
		t.Errorf("Authorization = %q, want the provider's", auth)
	}
}

// --backend may carry a path prefix; NewSingleHostReverseProxy joined it ahead
// of the inbound path and SetURL must keep doing so.
func TestUpstreamProxy_JoinsABackendPathPrefix(t *testing.T) {
	be, got := upstream(t)
	fe, _ := frontend(t, be.URL+"/base")

	do(t, fe, "/v1/chat/completions", nil)

	if got.path != "/base/v1/chat/completions" {
		t.Errorf("upstream path = %q, want /base/v1/chat/completions", got.path)
	}
}

// The body is the only thing the guardrail middleware inspects, so a proxy
// change that altered it would move the whole security surface.
func TestUpstreamProxy_ForwardsTheBodyUnchanged(t *testing.T) {
	be, got := upstream(t)
	fe, _ := frontend(t, be.URL)

	do(t, fe, "/v1/chat/completions", nil)

	if got.body != `{"model":"m"}` {
		t.Errorf("upstream body = %q, want it unchanged", got.body)
	}
}
