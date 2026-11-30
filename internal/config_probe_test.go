package internal

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const probeAuthValue = "B1_PROBE_SECRET_MUST_NOT_LEAK"

// probeTarget is a startup-probe target that counts the requests that
// carried the auth header and those that did not. The handlers run on the
// server goroutines, hence the atomics.
type probeTarget struct {
	srv      *httptest.Server
	withAuth atomic.Int32
	plain    atomic.Int32
}

func newProbeTarget(t *testing.T, tls bool) *probeTarget {
	t.Helper()

	target := &probeTarget{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Provider-Token") != "" {
			target.withAuth.Add(1)
		} else {
			target.plain.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	})
	if tls {
		target.srv = httptest.NewTLSServer(handler)
	} else {
		target.srv = httptest.NewServer(handler)
	}
	t.Cleanup(func() {
		target.srv.CloseClientConnections()
		target.srv.Close()
	})

	return target
}

func (p *probeTarget) port() int {
	return p.srv.Listener.Addr().(*net.TCPAddr).Port
}

// B1 regression (introduced with the apiPort/webPort scheme split): the
// startup probe attached the auth credential to both ports, and the webPort
// probe goes out over plain HTTP, so the token travelled in clear text to
// whatever listens on webPort at every hub start.
func TestProbeEndpoint_authHeaderOnlyOnAPIPort(t *testing.T) {
	headerAuth := &Auth{Header: &Header{Name: "X-Provider-Token", Value: probeAuthValue}}

	prepare := func(t *testing.T, auth *Auth, tls *TLS, api, web int) {
		t.Helper()

		logs := nsCaptureLogs(t)

		cfg := &Config{
			ConnTimeout:  time.Second,
			PollInterval: time.Second,
			Auth:         auth,
			TLS:          tls,
			Endpoints: []Endpoint{
				{Host: "127.0.0.1", API: api, WEB: web},
			},
		}
		clients, err := cfg.PrepareClients(t.Context())
		require.NoError(t, err)
		require.Len(t, clients, 1)
		require.NotContains(
			t,
			logs.String(),
			probeAuthValue,
			"the credential never reaches the log",
		)
	}

	t.Run("apiPort carries the credential, webPort does not", func(t *testing.T) {
		api := newProbeTarget(t, false)
		web := newProbeTarget(t, false)

		prepare(t, headerAuth, nil, api.port(), web.port())

		require.Equal(t, int32(1), api.withAuth.Load(), "the apiPort probe carries the credential")
		require.Zero(t, api.plain.Load())
		require.Zero(t, web.withAuth.Load(), "the webPort probe must not carry the credential")
		require.Equal(t, int32(1), web.plain.Load(), "the webPort is still probed")
	})

	t.Run("same over tls on the apiPort", func(t *testing.T) {
		api := newProbeTarget(t, true)
		web := newProbeTarget(t, false)

		prepare(t, headerAuth, &TLS{IgnoreInsecure: true}, api.port(), web.port())

		require.Equal(
			t,
			int32(1),
			api.withAuth.Load(),
			"the https apiPort probe carries the credential",
		)
		require.Zero(t, api.plain.Load())
		require.Zero(
			t,
			web.withAuth.Load(),
			"the plain http webPort probe must not carry the credential",
		)
		require.Equal(t, int32(1), web.plain.Load(), "the webPort probe stays plain http")
	})

	// When both ports are equal the listener is the API's own, so the WEB
	// iteration of the loop is the API port as well and carries the
	// credential too: nothing is ever sent to a port that is not the API.
	t.Run("one listener for both ports is the API", func(t *testing.T) {
		shared := newProbeTarget(t, false)

		prepare(t, headerAuth, nil, shared.port(), shared.port())

		require.Equal(
			t,
			int32(2),
			shared.withAuth.Load(),
			"both probes go to the API port, with the credential",
		)
		require.Zero(t, shared.plain.Load())
	})

	// Negative control: without an auth block both probes are plain, exactly
	// as before.
	t.Run("without auth nothing is sent to either port", func(t *testing.T) {
		api := newProbeTarget(t, false)
		web := newProbeTarget(t, false)

		prepare(t, nil, nil, api.port(), web.port())

		require.Zero(t, api.withAuth.Load())
		require.Zero(t, web.withAuth.Load())
		require.Equal(t, int32(1), api.plain.Load())
		require.Equal(t, int32(1), web.plain.Load())
	})

	// Negative control: B1 is about the probe only. The poll itself still
	// authenticates, and a leaf that requires the header still answers.
	t.Run("the poll still authenticates", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Provider-Token") != probeAuthValue {
				w.WriteHeader(http.StatusForbidden)

				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"routers":{},"services":{}}`))
		}))
		t.Cleanup(func() {
			srv.CloseClientConnections()
			srv.Close()
		})
		addr := srv.Listener.Addr().(*net.TCPAddr)

		cfg := &Config{
			ConnTimeout:  time.Second,
			PollInterval: time.Second,
			Auth:         headerAuth,
			Endpoints: []Endpoint{
				{Host: addr.IP.String(), API: addr.Port, WEB: addr.Port},
			},
		}
		clients, err := cfg.PrepareClients(t.Context())
		require.NoError(t, err)

		res, err := clients[0].httpCall(t.Context())
		require.NoError(t, err, "the rawdata poll is served with the credential")
		require.NotNil(t, res)
	})
}

// B1 negative control at the client level: with an apiPort nothing listens
// on, the probe of a separate webPort still runs, and carries no credential.
func TestPrepareClients_probeDoesNotAuthenticateWebPort(t *testing.T) {
	web := newProbeTarget(t, false)

	cfg := &Config{
		ConnTimeout:  time.Second,
		PollInterval: time.Second,
		Auth:         &Auth{Header: &Header{Name: "X-Provider-Token", Value: probeAuthValue}},
		Endpoints: []Endpoint{
			{Host: "127.0.0.1", API: 1, WEB: web.port()},
		},
	}
	clients, err := cfg.PrepareClients(t.Context())
	require.NoError(t, err)
	require.Len(t, clients, 1)

	require.Zero(t, web.withAuth.Load(), "no credential on the plain http webPort probe")
	require.Equal(t, int32(1), web.plain.Load(), "the webPort probe itself is unchanged")
}
