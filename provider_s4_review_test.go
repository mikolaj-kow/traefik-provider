package traefik_provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"

	"github.com/mikolaj-kow/traefik-provider/internal"
)

// configWithRouters builds a snapshot with one named router for fail-safe
// tests. The service map is irrelevant to applyFailSafe.
func configWithRouters(name string) *dynamic.Configuration {
	return &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers: map[string]*dynamic.Router{
			name: {Service: name, Rule: "Host(`" + name + "`)", EntryPoints: []string{"web"}},
		},
		Services:    make(map[string]*dynamic.Service),
		Middlewares: make(map[string]*dynamic.Middleware),
	}}
}

// TestApplyFailSafe_expiredBeatsIncompletePoll is the hook-free regression for
// the HIGH finding: a panicking second endpoint makes complete=false, but an
// expired stale endpoint must still not be resurrected from lastGood.
func TestApplyFailSafe_expiredBeatsIncompletePoll(t *testing.T) {
	stale := configWithRouters("expired@file")
	fresh := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers:     make(map[string]*dynamic.Router),
		Services:    make(map[string]*dynamic.Service),
		Middlewares: make(map[string]*dynamic.Middleware),
	}}

	p := &Provider{
		config:   &internal.Config{StaleTimeout: 3 * time.Second},
		lastGood: stale,
	}
	result := pollResult{config: fresh, complete: false, failed: 1}
	payload := dynamic.JSONPayload{Configuration: fresh}
	p.applyFailSafe(result, &payload)

	require.Same(t, fresh, payload.Configuration,
		"incomplete poll must not restore an expired endpoint")
	require.Same(t, fresh, p.lastGood,
		"lastGood must be refreshed so later polls cannot restore it either")
	require.NotContains(t, payload.HTTP.Routers, "expired@file")
}

// TestApplyFailSafe_emptyLastGood covers both sides of the empty-snapshot
// finding: a snapshot cached when nobody answered must not be published as if
// it were healthy, but a fresh empty snapshot must still replace lastGood so
// already-withdrawn routers cannot be resurrected later.
func TestApplyFailSafe_emptyLastGood(t *testing.T) {
	t.Run("all endpoints failed cannot silence a later incomplete poll", func(t *testing.T) {
		empty := &dynamic.Configuration{}
		p := &Provider{config: new(internal.Config)}
		first := dynamic.JSONPayload{Configuration: empty}
		p.applyFailSafe(pollResult{config: empty, complete: true, reached: 0}, &first)

		require.True(t, emptyPublication(p.lastGood),
			"a poll nobody answered must not cache an empty snapshot as lastGood")
		require.True(t, emptyPublication(first.Configuration))

		collected := configWithRouters("healthy@file")
		second := dynamic.JSONPayload{Configuration: collected}
		p.applyFailSafe(pollResult{config: collected, complete: false}, &second)

		require.Same(t, collected, second.Configuration,
			"an empty lastGood must not silence routers collected in a later incomplete poll")
	})

	t.Run("fresh empty snapshot still withdraws old routers", func(t *testing.T) {
		old := configWithRouters("old@file")
		empty := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
			Routers:     make(map[string]*dynamic.Router),
			Services:    make(map[string]*dynamic.Service),
			Middlewares: make(map[string]*dynamic.Middleware),
		}}
		p := &Provider{config: new(internal.Config), lastGood: old}
		first := dynamic.JSONPayload{Configuration: empty}
		p.applyFailSafe(pollResult{config: empty, complete: true, reached: 1}, &first)

		require.Same(t, empty, p.lastGood,
			"a fresh empty snapshot must overwrite lastGood")
		require.Same(t, empty, first.Configuration)

		// A later poll is incomplete because one endpoint panicked. The
		// responder has no routers either, so the collected snapshot is
		// empty: the withdrawal must stand, never the cached old routers.
		collected := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
			Routers:     make(map[string]*dynamic.Router),
			Services:    make(map[string]*dynamic.Service),
			Middlewares: make(map[string]*dynamic.Middleware),
		}}
		second := dynamic.JSONPayload{Configuration: collected}
		p.applyFailSafe(pollResult{config: collected, complete: false}, &second)

		require.True(t, emptyPublication(second.Configuration),
			"a later incomplete poll must publish the withdrawal, not the old routers")
		require.NotContains(t, second.HTTP.Routers, "old@file")
		require.Same(t, empty, p.lastGood,
			"an incomplete poll must not restore the old routers into lastGood")
	})
}

func TestApplyFailSafe_otherBranches(t *testing.T) {
	t.Run("incomplete poll without staleTimeout keeps lastGood", func(t *testing.T) {
		good := configWithRouters("good@file")
		collected := configWithRouters("partial@file")
		p := &Provider{config: new(internal.Config), lastGood: good}
		payload := dynamic.JSONPayload{Configuration: collected}

		p.applyFailSafe(pollResult{config: collected}, &payload)

		require.Same(t, good, payload.Configuration)
		require.Same(t, good, p.lastGood)
	})

	t.Run("first poll incomplete publishes collected config", func(t *testing.T) {
		collected := configWithRouters("partial@file")
		p := &Provider{config: new(internal.Config)}
		payload := dynamic.JSONPayload{Configuration: collected}

		p.applyFailSafe(pollResult{config: collected}, &payload)

		require.Same(t, collected, payload.Configuration)
		require.Nil(t, p.lastGood)
	})

	t.Run("complete all failed keeps lastGood without staleTimeout", func(t *testing.T) {
		good := configWithRouters("good@file")
		empty := &dynamic.Configuration{}
		p := &Provider{config: new(internal.Config), lastGood: good}
		payload := dynamic.JSONPayload{Configuration: empty}

		p.applyFailSafe(pollResult{config: empty, complete: true, reached: 0}, &payload)

		require.Same(t, good, payload.Configuration)
		require.Same(t, good, p.lastGood)
	})

	t.Run("complete and stale only refreshes lastGood", func(t *testing.T) {
		stale := configWithRouters("cached@file")
		p := &Provider{config: new(internal.Config), lastGood: configWithRouters("old@file")}
		payload := dynamic.JSONPayload{Configuration: stale}

		p.applyFailSafe(pollResult{config: stale, complete: true, stale: 1}, &payload)

		require.Same(t, stale, payload.Configuration)
		require.Same(t, stale, p.lastGood)
	})

	t.Run("complete poll refreshes lastGood", func(t *testing.T) {
		fresh := configWithRouters("fresh@file")
		p := &Provider{config: new(internal.Config)}
		payload := dynamic.JSONPayload{Configuration: fresh}

		p.applyFailSafe(pollResult{config: fresh, complete: true, reached: 1}, &payload)

		require.Same(t, fresh, p.lastGood)
	})
}

// TestProvider_stopErrors are hook-free: they exercise Stop directly with a
// runner-built cause and are valid even after the E2E seam is removed.
func TestProvider_stopErrors(t *testing.T) {
	t.Run("ordinary stop", func(t *testing.T) {
		p := &Provider{routine: newRunner(t.Context())}
		require.NoError(t, p.Stop())
	})

	t.Run("runner error is returned", func(t *testing.T) {
		want := errors.New("real failure")
		run := newRunner(t.Context()).(*routine)
		run.Go(func(context.Context) error { return want })
		require.Eventually(t, func() bool {
			return errors.Is(context.Cause(run.Context), want)
		}, time.Second, time.Millisecond, "runner must record the real error")

		p := &Provider{routine: run}
		require.ErrorIs(t, p.Stop(), want)
	})

	t.Run("parent cause is returned", func(t *testing.T) {
		parent, cancel := context.WithCancelCause(t.Context())
		want := errors.New("parent gone")
		cancel(want)

		p := &Provider{routine: newRunner(parent)}
		require.ErrorIs(t, p.Stop(), want)
	})
}

func drainMarshalers(out <-chan json.Marshaler) {
	for {
		select {
		case <-out:
		default:
			return
		}
	}
}

// togglePanicTransport is a test-only transport: flipping `on` panics inside
// the fetch goroutine, which routine.go turns into a cancellation of that
// poll's runner -- the same shape as the reviewed HIGH scenario.
type togglePanicTransport struct {
	base http.RoundTripper
	on   atomic.Bool
}

func (t *togglePanicTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.on.Load() {
		panic("test: panic in fetch goroutine")
	}

	return t.base.RoundTrip(req)
}

// TestProvider_expiredStaleBeatsPanickingEndpoint is the two-endpoint
// integration regression. A's cache expires while B panics in its fetch
// goroutine; A's routers must not come back through the incomplete-poll
// fallback.
func TestProvider_expiredStaleBeatsPanickingEndpoint(t *testing.T) {
	var fail atomic.Bool
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)

			return
		}
		w.WriteHeader(http.StatusOK)
		writeBody(w, string(rawDataFor("alpha")))
	}))
	t.Cleanup(srvA.Close)

	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		writeBody(w, string(rawDataFor("beta")))
	}))
	t.Cleanup(srvB.Close)

	addrA, ok := srvA.Listener.Addr().(*net.TCPAddr)
	require.True(t, ok)
	addrB, ok := srvB.Listener.Addr().(*net.TCPAddr)
	require.True(t, ok)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	cfg := Config{
		ConnTimeout:  "500ms",
		PollInterval: "1s",
		// Very short TTL makes A's cache expire in the SAME poll in which B
		// panics. With a longer TTL an earlier poll would already have
		// cleared lastGood and the regression would be invisible.
		StaleTimeout: "1ms",
		Endpoints: []Endpoint{
			{Host: addrA.IP.String(), API: addrA.Port, WEB: addrA.Port},
			{Host: addrB.IP.String(), API: addrB.Port, WEB: addrB.Port},
		},
	}

	p, err := New(ctx, &cfg, "stale-panic")
	require.NoError(t, err)
	require.NoError(t, p.Init())

	probe := &togglePanicTransport{base: http.DefaultTransport}
	p.clients[1].Transport = probe

	stdout := captureStdout(t)
	out := make(chan json.Marshaler, 50)
	require.NoError(t, p.Provide(out))

	nameA := internal.PrepareName("alpha", addrA.String())
	wantDeadline := time.NewTimer(4 * time.Second)
	defer wantDeadline.Stop()
	gotFirst := false
	for !gotFirst {
		select {
		case <-wantDeadline.C:
			t.Fatal("no initial snapshot from endpoint A")
		case value := <-out:
			_, gotFirst = payloadRouters(t, value)[nameA]
		}
	}

	// Trigger A's expiry and B's panic in the next poll, while lastGood still
	// holds A's routers from the first poll.
	drainMarshalers(out)
	fail.Store(true)
	probe.on.Store(true)

	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case <-deadline.C:
			require.Contains(t, stdout(), "failed 1",
				"endpoint A must be counted as failed after its cache expired")
			require.NoError(t, p.Stop())

			return
		case value := <-out:
			require.NotContains(t, payloadRouters(t, value), nameA,
				"expired router was resurrected by the incomplete-poll fallback")
		}
	}
}

// TestProvider_badPinSnapshotIsNotServedFromStaleCache proves that a TLS pin
// rejection (S3) never creates a cache entry: with staleTimeout enabled there
// is nothing for the provider to refresh from.
func TestProvider_badPinSnapshotIsNotServedFromStaleCache(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		writeBody(w, string(rawDataFor("alpha")))
	}))
	t.Cleanup(srv.Close)

	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	require.True(t, ok)

	wrong := sha256.Sum256([]byte("not-the-leaf-certificate"))
	cfg := Config{
		ConnTimeout:  "500ms",
		PollInterval: "1s",
		StaleTimeout: "5s",
		TLS:          &TLS{PinSha256: hex.EncodeToString(wrong[:])},
		Endpoints: []Endpoint{{
			Host: addr.IP.String(), API: addr.Port, WEB: addr.Port,
		}},
	}

	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()

	p, err := New(ctx, &cfg, "bad-pin-stale")
	require.NoError(t, err)
	require.NoError(t, p.Init())

	stdout := captureStdout(t)
	out := make(chan json.Marshaler, 20)
	require.NoError(t, p.Provide(out))

	for range 2 {
		select {
		case <-ctx.Done():
			t.Fatal("provider published no configuration")
		case value := <-out:
			require.Empty(t, payloadRouters(t, value),
				"a snapshot rejected by pin must never be published or cached")
		}
	}

	require.NoError(t, p.Stop())
	require.NotContains(t, stdout(), "stale 1")
}
