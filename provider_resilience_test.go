package traefik_provider

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"

	"github.com/mikolaj-kow/traefik-provider/internal"
)

// TestProvider_keepsLastGoodWhenEveryEndpointFails covers the destructive case
// behind M1: every poll used to publish an empty configuration when all hosts
// failed, and Traefik then removed every router owned by this provider.
func TestProvider_keepsLastGoodWhenEveryEndpointFails(t *testing.T) {
	data := rawDataFor("alpha")
	var fail atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)

			return
		}

		w.WriteHeader(http.StatusOK)
		assert.NoError(t, catchError(w.Write(data)))
	}))
	defer srv.Close()

	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	require.True(t, ok)

	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()

	cfg := Config{
		ConnTimeout:  "150ms",
		PollInterval: "1s",
		Endpoints: []Endpoint{
			{Host: addr.IP.String(), API: addr.Port, WEB: addr.Port},
		},
	}

	p, err := New(ctx, &cfg, "test")
	require.NoError(t, err)
	require.NoError(t, p.Init())

	out := make(chan json.Marshaler, 50)
	require.NoError(t, p.Provide(out))

	name := internal.PrepareName("alpha", addr.String())

	select {
	case <-ctx.Done():
		t.Fatal("provider published no initial snapshot")
	case result := <-out:
		payload, okPayload := result.(dynamic.JSONPayload)
		require.True(t, okPayload)
		require.NotNil(t, payload.HTTP)
		require.Contains(t, payload.HTTP.Routers, name)
	}

	fail.Store(true)

	for i := 0; i < 5; i++ {
		select {
		case <-ctx.Done():
			t.Fatal("provider stopped publishing")
		case result := <-out:
			payload, okPayload := result.(dynamic.JSONPayload)
			require.True(t, okPayload)
			require.NotNil(t, payload.Configuration)
			require.NotNil(t, payload.HTTP,
				"all endpoints failing must not publish an empty configuration")
			require.Contains(t, payload.HTTP.Routers, name,
				"last known good configuration was dropped")
		}
	}
}

// TestProvider_slowEndpointDoesNotHideHealthyOnes asserts that a slow endpoint
// no longer consumes the whole poll budget: the per-fetch deadline is
// ConnTimeout, so the healthy endpoint's routers still get published.
func TestProvider_slowEndpointDoesNotHideHealthyOnes(t *testing.T) {
	fast := serveRawData(t, "alpha")

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusOK)

		assert.NoError(t, catchError(w.Write(rawDataFor("beta"))))
	}))
	defer slow.Close()

	slowAddr, ok := slow.Listener.Addr().(*net.TCPAddr)
	require.True(t, ok)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	cfg := Config{
		ConnTimeout:  "200ms",
		PollInterval: "5s",
		Endpoints: []Endpoint{
			{Host: fast.IP.String(), API: fast.Port, WEB: fast.Port},
			{Host: slowAddr.IP.String(), API: slowAddr.Port, WEB: slowAddr.Port},
		},
	}

	p, err := New(ctx, &cfg, "test")
	require.NoError(t, err)
	require.NoError(t, p.Init())

	out := make(chan json.Marshaler, 50)
	require.NoError(t, p.Provide(out))

	select {
	case <-ctx.Done():
		t.Fatal("provider published no configuration")
	case result := <-out:
		payload, okPayload := result.(dynamic.JSONPayload)
		require.True(t, okPayload)
		require.NotNil(t, payload.HTTP)

		require.Contains(t, payload.HTTP.Routers, internal.PrepareName("alpha", fast.String()),
			"healthy endpoint's routers were lost to a slow endpoint")
	}
}

// TestRoutine_recoversFromPanic asserts that a panic in a plugin goroutine is
// turned into a cancellation and does not hang Wait()/Stop() forever.
func TestRoutine_recoversFromPanic(t *testing.T) {
	r := newRunner(context.Background())
	r.Go(func(context.Context) error { panic("boom") })

	done := make(chan error, 1)
	go func() { done <- r.Wait() }()

	select {
	case err := <-done:
		require.ErrorContains(t, err, "panic in plugin routine")
	case <-time.After(time.Second):
		t.Fatal("Wait() hung after a handler panicked")
	}
}
