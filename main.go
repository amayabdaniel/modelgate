package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"os"
	"time"

	"github.com/amayabdaniel/modelgate/api/v1alpha1"
	"github.com/amayabdaniel/modelgate/pkg/provider"
	"github.com/amayabdaniel/modelgate/pkg/proxy"
	"gopkg.in/yaml.v3"
)

func main() {
	addr := flag.String("listen", ":8080", "address to listen on")
	policyFile := flag.String("policy", "policy.yaml", "path to inference policy file")
	backendURL := flag.String("backend", "", "backend LLM API URL (e.g., http://localhost:8000)")
	providerName := flag.String("provider", "generic", "upstream provider: generic, nim, openai, ollama, vllm")
	flag.Parse()

	if *backendURL == "" {
		log.Fatal("modelgate: --backend is required (e.g., --backend=http://vllm:8000)")
	}

	// Load policy
	policy, err := loadPolicy(*policyFile)
	if err != nil {
		log.Fatalf("modelgate: loading policy: %v", err)
	}
	log.Printf("modelgate: loaded policy from %s", *policyFile)
	log.Printf("modelgate: %d rate limits, injection protection=%t, pii redaction=%t",
		len(policy.RateLimits),
		policy.Security.PromptInjectionProtection, policy.Security.PIIRedaction)

	// Resolve provider (generic, nim, ...). Provider encapsulates upstream
	// auth header conventions and the health probe path.
	prov, err := provider.FromName(*providerName, *backendURL)
	if err != nil {
		log.Fatalf("modelgate: provider: %v", err)
	}
	log.Printf("modelgate: provider=%s backend=%s", prov.Name(), prov.Target().String())

	// One-shot readiness probe at startup so misconfigured NIM keys fail
	// loud instead of appearing only on the first real request.
	probeCtx, cancelProbe := context.WithTimeout(context.Background(), 3*time.Second)
	if err := prov.HealthCheck(probeCtx, &http.Client{Timeout: 3 * time.Second}); err != nil {
		log.Printf("modelgate: warning: upstream not ready at startup: %v", err)
	}
	cancelProbe()

	reverseProxy := newUpstreamProxy(prov)

	// Stats tracking
	stats := proxy.NewStats()
	stats.SetProvider(prov.Name(), prov.Target().String())

	// AuditBroker fans every event out to /v1/audit/stream subscribers
	// so downstream systems (gpudab's Morpheus DFP backend) can run
	// per-request anomaly detection on the live stream. The proxy hot
	// path never blocks: a slow subscriber drops, not stalls.
	auditBroker := proxy.NewAuditBroker()
	defer auditBroker.Close()
	stats.WithAuditBroker(auditBroker)

	// Audit logging with stats integration + broker fan-out.
	auditFn := func(event proxy.AuditEvent) {
		data, _ := json.Marshal(event)
		log.Printf("modelgate: audit: %s", string(data))

		switch event.Action {
		case "allowed":
			stats.RecordAllowed(event.Tenant)
		case "blocked":
			rule := "unknown"
			if len(event.Violations) > 0 {
				rule = event.Violations[0].Rule
			} else if event.Reason == "PII detected in prompt" {
				rule = "pii_redaction"
			} else if event.Reason == "Rate limit exceeded" {
				stats.RecordRateLimited(event.Tenant)
				auditBroker.Publish(event)
				return
			}
			stats.RecordBlocked(event.Tenant, rule)
		}
		auditBroker.Publish(event)
	}

	// Create security middleware
	mw, err := proxy.NewMiddleware(*policy, reverseProxy, auditFn)
	if err != nil {
		log.Fatalf("modelgate: creating middleware: %v", err)
	}

	// Register the middleware as the rate-limiter probe so /stats
	// exposes RateLimitOverflows alongside TenantOverflows — the
	// visibility surface for the distinct-tenant cap that stops an
	// attacker from growing per-tenant maps without bound via
	// arbitrary X-Tenant headers.
	stats.WithRateLimiter(mw)

	// Start policy hot-reloader (watches file every 5 seconds)
	reloader := proxy.NewPolicyReloader(*policyFile, mw, 5*time.Second)
	reloader.Start()
	log.Println("modelgate: policy hot-reload enabled")

	// Health + stats endpoints
	mux := http.NewServeMux()
	mux.Handle("/stats", stats.Handler())
	// Live audit-event stream (SSE). Consumed by gpudab's Morpheus DFP
	// backend for per-request anomaly detection.
	mux.Handle("/v1/audit/stream", proxy.NewAuditStreamHandler(auditBroker))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		// readyz reflects upstream readiness so orchestrators only send
		// traffic once the backing provider actually responds. A 503 here
		// is the correct signal for a Kubernetes readiness probe.
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := prov.HealthCheck(ctx, &http.Client{Timeout: 2 * time.Second}); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprintf(w, "upstream not ready: %v\n", err)
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "ok")
	})
	// All other traffic goes through security middleware → backend
	mux.Handle("/", mw)

	log.Printf("modelgate: proxying to %s via provider=%s", *backendURL, prov.Name())
	log.Printf("modelgate: listening on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

// newUpstreamProxy builds the reverse proxy that carries an admitted request
// to the provider. PrepareRequest injects the provider's auth headers and any
// path rewriting, and runs last so it can override anything set before it.
//
// This uses Rewrite and not Director. Director has been deprecated since Go
// 1.26, but the reason to move is not the deprecation: Director forwards a
// request Go's own URL parser cannot read back, which for a gateway whose job
// is that nothing reaches the model unexamined is the whole problem.
//
// Measured 2026-12-18 against an httptest backend, inbound query
// `model=good&evil=1;admin=true&a=%zz`:
//
//	r.URL.Query()  ->  map[model:[good]]          three of four params dropped
//	Director       ->  model=good&evil=1;admin=true&a=%zz   all four forwarded
//	Rewrite        ->  model=good                  the unreadable remainder gone
//
// `;` is not a parameter separator (Go 1.17+) and `%zz` is not valid
// percent-encoding, so Query() silently discards both and returns no error.
// Any query-level guard written the obvious way — `r.URL.Query().Get(...)` —
// would therefore inspect one parameter while this proxy forwarded four, and
// the two halves disagree in the attacker's favour. Rewrite removes the
// unparsable remainder BEFORE the hook runs, so what a guard can read and what
// is forwarded are the same string. The guardrail middleware does not read the
// query at all today (it reads only the body, middleware.go) — that gap is
// recorded in README.md; this change is what makes closing it possible to do
// correctly.
//
// Two further differences, both measured the same way:
//
//   - Host. Director leaves the outbound Host as the one the client sent, so a
//     client chose the Host header NVIDIA NIM or OpenAI saw. SetURL rewrites it
//     to the target's host. Pointing --backend at a path-prefixed URL still
//     works: SetURL joins the prefix ahead of the inbound path, the same as
//     NewSingleHostReverseProxy did.
//   - X-Forwarded-For. Director appends the peer address to whatever the
//     client supplied, so the upstream received `203.0.113.9, 127.0.0.1` for a
//     client that simply claimed to be 203.0.113.9. SetXForwarded replaces the
//     header with the real peer and sets X-Forwarded-Host and -Proto from the
//     inbound request rather than from the client's assertion. Nothing in
//     modelgate reads these headers, so this was not a live bypass here — it
//     was a forged value handed to whatever does read them upstream.
func newUpstreamProxy(prov provider.Provider) *httputil.ReverseProxy {
	target := prov.Target()
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.SetXForwarded()
			prov.PrepareRequest(pr.Out)
		},
	}
}

func loadPolicy(path string) (*v1alpha1.InferencePolicySpec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	var policy v1alpha1.InferencePolicySpec
	if err := yaml.Unmarshal(data, &policy); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}

	if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("validating %s: %w", path, err)
	}

	return &policy, nil
}
