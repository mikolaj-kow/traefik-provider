package traefik_provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"

	"github.com/mikolaj-kow/traefik-provider/internal"
)

// captureStdout swaps os.Stdout for a pipe and returns a flusher. The status
// line goes to stdout so Traefik logs it at DEBUG rather than ERROR.
func captureStdout(t *testing.T) func() string {
	t.Helper()

	r, w, err := os.Pipe()
	require.NoError(t, err)
	old := os.Stdout
	os.Stdout = w

	var buf bytes.Buffer
	closed := false
	t.Cleanup(func() {
		if !closed {
			os.Stdout = old
			_ = w.Close()
			_ = r.Close()
		}
	})

	return func() string {
		if closed {
			return buf.String()
		}
		closed = true
		os.Stdout = old
		require.NoError(t, w.Close())
		_, err := io.Copy(&buf, r)
		require.NoError(t, err)
		require.NoError(t, r.Close())

		return buf.String()
	}
}

func payloadRouters(t *testing.T, value json.Marshaler) map[string]*dynamic.Router {
	t.Helper()

	payload, ok := value.(dynamic.JSONPayload)
	if !ok || payload.Configuration == nil || payload.HTTP == nil {
		return nil
	}

	return payload.HTTP.Routers
}

// TestProvider_panicInPollDoesNotSilenceProvider is the Go-level counterpart
// of the E2E injection: a panic must be logged and the next tick must publish.
func TestProvider_panicInPollDoesNotSilenceProvider(t *testing.T) {
	addr := serveRawData(t, "alpha")
	logs := captureLogs(t)

	e2ePanicProbeFired = false
	t.Cleanup(func() { e2ePanicProbeFired = false })
	t.Setenv("TP_S4_PANIC_PROBE", "1")

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	cfg := Config{
		ConnTimeout:  "500ms",
		PollInterval: "1s",
		Endpoints: []Endpoint{{
			Host: addr.IP.String(), API: addr.Port, WEB: addr.Port,
		}},
	}

	p, err := New(ctx, &cfg, "panic")
	require.NoError(t, err)
	require.NoError(t, p.Init())

	out := make(chan json.Marshaler, 20)
	require.NoError(t, p.Provide(out))

	name := internal.PrepareName("alpha", addr.String())
	for {
		select {
		case <-ctx.Done():
			t.Fatal("provider never published after the injected panic")
		case value := <-out:
			if _, ok := payloadRouters(t, value)[name]; ok {
				require.Contains(t, logs.String(), "ERROR: panic in poll cycle")
				require.Contains(t, logs.String(), "retrying on next tick")

				require.NoError(t, p.Stop())

				return
			}
		}
	}
}

// TestProvider_statusLine asserts the one-line summary: counts, fixed skip
// labels, and no auth values.
func TestProvider_statusLine(t *testing.T) {
	const body = `{
      "routers": {
        "weighted@file": {"entryPoints":["web"],"service":"weighted@file",
          "rule":"Host(` + "`weighted.example.com`" + `)"},
        "blocked@file": {"entryPoints":["web"],"service":"blocked@file",
          "rule":"Host(` + "`blocked.example.com`" + `)"},
        "ok@file": {"entryPoints":["web"],"service":"ok@file",
          "rule":"Host(` + "`ok.example.com`" + `)"}
      },
      "services": {
        "weighted@file": {"weighted":{"services":[{"name":"member@file"}]}},
        "blocked@file": {"loadBalancer":{"servers":[{"url":"http://127.0.0.1:1/"}]}},
        "ok@file": {"loadBalancer":{"servers":[{"url":"http://127.0.0.1:1/"}]}}
      }
    }`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		writeBody(w, body)
	}))
	t.Cleanup(srv.Close)

	addr := srv.Listener.Addr().(*net.TCPAddr)
	logs := captureLogs(t)
	stdout := captureStdout(t)
	const secret = "s4-status-line-secret-token"

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	cfg := Config{
		ConnTimeout:  "500ms",
		PollInterval: "1s",
		Auth:         &Auth{Bearer: &Bearer{Token: secret}},
		Policy: &Policy{
			Mode:         "enforce",
			AllowedHosts: []string{"weighted.example.com", "ok.example.com"},
		},
		Endpoints: []Endpoint{{
			Host: addr.IP.String(), API: addr.Port, WEB: addr.Port,
		}},
	}

	p, err := New(ctx, &cfg, "status")
	require.NoError(t, err)
	require.NoError(t, p.Init())

	out := make(chan json.Marshaler, 20)
	require.NoError(t, p.Provide(out))

	select {
	case <-ctx.Done():
		t.Fatal("provider published no configuration")
	case value := <-out:
		routers := payloadRouters(t, value)
		require.Len(t, routers, 1)
		require.Contains(t, routers, internal.PrepareName("ok", addr.String()))
	}

	require.NoError(t, p.Stop())
	report := logs.String() + stdout()
	require.Contains(
		t,
		report,
		"poll: endpoints 1/1 reached (stale 0, failed 0), routers 1 published",
	)
	require.Contains(t, report, "skipped [policy=1, weighted service=1]")
	require.NotContains(t, report, secret)
}

func writeBody(w http.ResponseWriter, body string) {
	_, _ = w.Write([]byte(body))
}

func TestProvider_staleTimeoutKeepsThenDropsRouters(t *testing.T) {
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)

			return
		}
		w.WriteHeader(http.StatusOK)
		writeBody(w, string(rawDataFor("alpha")))
	}))
	t.Cleanup(srv.Close)

	addr := srv.Listener.Addr().(*net.TCPAddr)
	stdout := captureStdout(t)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	deadline := time.NewTimer(9 * time.Second)
	defer deadline.Stop()

	cfg := Config{
		ConnTimeout:  "500ms",
		PollInterval: "1s",
		StaleTimeout: "3s",
		Endpoints: []Endpoint{{
			Host: addr.IP.String(), API: addr.Port, WEB: addr.Port,
		}},
	}

	p, err := New(ctx, &cfg, "stale")
	require.NoError(t, err)
	require.NoError(t, p.Init())

	out := make(chan json.Marshaler, 30)
	require.NoError(t, p.Provide(out))

	name := internal.PrepareName("alpha", addr.String())
	var sawFresh, sawStale, sawGone bool
	for {
		select {
		case <-deadline.C:
			require.True(t, sawFresh, "no fresh snapshot")
			require.True(t, sawStale, "no snapshot served during the grace period")
			require.True(t, sawGone, "expired snapshot was never dropped")
			report := stdout()
			require.Contains(t, report, "stale 1")
			require.Contains(t, report, "failed 1")

			require.NoError(t, p.Stop())

			return
		case value := <-out:
			_, present := payloadRouters(t, value)[name]
			if present && !fail.Load() {
				sawFresh = true
				fail.Store(true)

				continue
			}
			if present {
				sawStale = true
			} else {
				sawGone = true
				data, err := value.MarshalJSON()
				require.NoError(t, err)
				require.JSONEq(t,
					`{"http":{"routers":{},"services":{},"middlewares":{}}}`,
					string(data),
					"Traefik ignores an empty JSON payload")
			}
		}
	}
}

// TestProvider_rejectedSnapshotIsNotCached proves that S2 enforcement cannot
// be undone by the stale cache: a violating response never becomes last good.
func TestProvider_rejectedSnapshotIsNotCached(t *testing.T) {
	const body = `{
      "routers": {"evil@file": {"entryPoints":["web"],"service":"evil@file",
        "rule":"Host(` + "`evil.example.com`" + `)"}},
      "services": {"evil@file": {"loadBalancer":{"servers":[{"url":"http://127.0.0.1:1/"}]}}}
    }`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		writeBody(w, body)
	}))
	t.Cleanup(srv.Close)

	addr := srv.Listener.Addr().(*net.TCPAddr)
	logs := captureLogs(t)
	stdout := captureStdout(t)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	cfg := Config{
		ConnTimeout:  "500ms",
		PollInterval: "1s",
		StaleTimeout: "5s",
		Policy: &Policy{
			Mode:         "enforce",
			AllowedHosts: []string{"allowed.example.com"},
		},
		Endpoints: []Endpoint{{
			Host: addr.IP.String(), API: addr.Port, WEB: addr.Port,
		}},
	}

	p, err := New(ctx, &cfg, "reject")
	require.NoError(t, err)
	require.NoError(t, p.Init())

	out := make(chan json.Marshaler, 20)
	require.NoError(t, p.Provide(out))

	for range 3 {
		select {
		case <-ctx.Done():
			t.Fatal("provider published no configuration")
		case value := <-out:
			require.Empty(t, payloadRouters(t, value),
				"a policy-rejected snapshot must never be served from cache")
		}
	}

	require.NoError(t, p.Stop())
	require.Contains(t, logs.String(), "rejected by policy")
	require.NotContains(t, stdout(), "stale 1")
}

func TestProvider_secureEntryPoints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		writeBody(w, s4SecureRawData())
	}))
	t.Cleanup(srv.Close)

	addr := srv.Listener.Addr().(*net.TCPAddr)
	resolver := "s4resolver"

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	cfg := Config{
		ConnTimeout:       "500ms",
		PollInterval:      "1s",
		TLSResolver:       &resolver,
		SecureEntryPoints: []string{"websecure"},
		Endpoints: []Endpoint{{
			Host: addr.IP.String(), API: addr.Port, WEB: addr.Port,
		}},
	}

	p, err := New(ctx, &cfg, "secure")
	require.NoError(t, err)
	require.NoError(t, p.Init())

	out := make(chan json.Marshaler, 20)
	require.NoError(t, p.Provide(out))

	select {
	case <-ctx.Done():
		t.Fatal("provider published no configuration")
	case value := <-out:
		routers := payloadRouters(t, value)
		plain := internal.PrepareName("plain", addr.String())
		secure := internal.PrepareName("secure", addr.String())

		require.Contains(t, routers, plain)
		require.NotContains(t, routers, plain+"-secure")
		require.Contains(t, routers, secure+"-secure")
		require.Equal(t, []string{"websecure"}, routers[secure+"-secure"].EntryPoints)
		require.Equal(t, resolver, routers[secure+"-secure"].TLS.CertResolver)
		require.Contains(t, routers[secure].Middlewares,
			internal.PrepareName("http2https", addr.String()))
		require.NotContains(t, routers[plain].Middlewares,
			internal.PrepareName("http2https", addr.String()))
	}

	require.NoError(t, p.Stop())
}

// TestProvider_secureEntryPointsWithoutTLSResolver covers the S6b EP-TLS
// mode end to end at provider level: secureEntryPoints without tlsResolver
// publishes the -secure twin with no tls block, so TLS comes from the
// entry point itself, while the plain router keeps the redirect middleware.
func TestProvider_secureEntryPointsWithoutTLSResolver(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		writeBody(w, s4SecureRawData())
	}))
	t.Cleanup(srv.Close)

	addr := srv.Listener.Addr().(*net.TCPAddr)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	cfg := Config{
		ConnTimeout:       "500ms",
		PollInterval:      "1s",
		SecureEntryPoints: []string{"websecure"},
		Endpoints: []Endpoint{{
			Host: addr.IP.String(), API: addr.Port, WEB: addr.Port,
		}},
	}

	p, err := New(ctx, &cfg, "secure-eptls")
	require.NoError(t, err)
	require.NoError(t, p.Init())

	out := make(chan json.Marshaler, 20)
	require.NoError(t, p.Provide(out))

	select {
	case <-ctx.Done():
		t.Fatal("provider published no configuration")
	case value := <-out:
		routers := payloadRouters(t, value)
		plain := internal.PrepareName("plain", addr.String())
		secure := internal.PrepareName("secure", addr.String())

		require.Contains(t, routers, plain)
		require.Contains(t, routers, secure+"-secure")
		require.Nil(t, routers[secure+"-secure"].TLS, "twin must inherit entry point TLS")
		require.Equal(t, []string{"websecure"}, routers[secure+"-secure"].EntryPoints)
		require.Contains(t, routers[secure].Middlewares,
			internal.PrepareName("http2https", addr.String()))
	}

	require.NoError(t, p.Stop())
}

func s4SecureRawData() string {
	return fmt.Sprintf(`{
      "routers": {
        "plain@file": {"entryPoints":["web"],"service":"plain@file",
          "rule":"Host(` + "`plain.example.com`" + `)"},
        "secure@file": {"entryPoints":["websecure"],"service":"secure@file",
          "rule":"Host(` + "`secure.example.com`" + `)"}
      },
      "services": {
        "plain@file": {"loadBalancer":{"servers":[{"url":"http://127.0.0.1:1/"}]}},
        "secure@file": {"loadBalancer":{"servers":[{"url":"http://127.0.0.1:1/"}]}}
      }
    }`)
}

// TestProvider_stopReturnsNil covers the benign path without relying on the
// Traefik log line that used to say "Failed to stop the provider".
func TestProvider_stopReturnsNil(t *testing.T) {
	addr := serveRawData(t, "alpha")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	cfg := Config{
		ConnTimeout:  "500ms",
		PollInterval: "1s",
		Endpoints: []Endpoint{{
			Host: addr.IP.String(), API: addr.Port, WEB: addr.Port,
		}},
	}

	p, err := New(ctx, &cfg, "stop")
	require.NoError(t, err)
	require.NoError(t, p.Init())

	out := make(chan json.Marshaler, 10)
	require.NoError(t, p.Provide(out))

	select {
	case <-ctx.Done():
		t.Fatal("provider published no configuration")
	case <-out:
	}

	require.NoError(t, p.Stop())
	require.NoError(t, p.Stop(), "Stop must be idempotent")
}
