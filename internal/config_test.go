package internal

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	defaultTestConnTimeout  = time.Second
	defaultTestPollInterval = time.Second
)

func TestConfig_validate(t *testing.T) {
	var cfg *Config
	require.EqualError(t, cfg.Validate(), "empty config")

	cfg = new(Config)
	require.ErrorContains(t, cfg.Validate(), "wrong connection timeout")

	cfg.ConnTimeout = defaultTestConnTimeout
	require.ErrorContains(t, cfg.Validate(), "wrong poll interval")

	cfg.PollInterval = defaultTestPollInterval
	require.ErrorContains(t, cfg.Validate(), "empty endpoints")

	cfg.Endpoints = make([]Endpoint, 1)
	require.ErrorContains(t, cfg.Validate(), "empty #0 endpoint host")

	cfg.Endpoints[0].Host = "localhost"
	require.ErrorContains(t, cfg.Validate(), "empty #0 endpoint apiPort")

	cfg.Endpoints[0].API = 8080
	require.ErrorContains(t, cfg.Validate(), "empty #0 endpoint webPort")

	cfg.Endpoints[0].WEB = 8080
	require.NoError(t, cfg.Validate())

	cfg.Endpoints[0].API = 65536
	require.ErrorContains(t, cfg.Validate(), "invalid #0 endpoint apiPort: 65536")
	cfg.Endpoints[0].API = 8080

	cfg.Endpoints[0].WEB = 65536
	require.ErrorContains(t, cfg.Validate(), "invalid #0 endpoint webPort: 65536")
}

func TestEndpoint_buildURI_ipv6(t *testing.T) {
	e := Endpoint{Host: "::1", API: 8080, WEB: 8081}
	require.Equal(t, "http://[::1]:8080/", e.buildURI(e.API, "/"))
	require.Equal(t, "http://[::1]:8081/api/rawdata", e.buildURI(e.WEB, "/api/rawdata"))

	e.TLS = &TLS{}
	require.Equal(t, "https://[::1]:8080/", e.buildURI(e.API, "/"))
	// S6b fix: even with a tls block the published backend stays plain http.
	require.Equal(t, "http://[::1]:8081/", e.buildURI(e.WEB, "/"))
}

func TestPrepareClients_probeStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	buf := nsCaptureLogs(t)

	cfg := &Config{
		ConnTimeout:  time.Second,
		PollInterval: time.Second,
		Endpoints:    []Endpoint{{Host: "127.0.0.1", API: 1, WEB: 1}},
	}
	// Point the probes at the 5xx test server without changing the published
	// endpoint (which would need a real port).
	host, portText, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	require.NoError(t, err)
	port := 0
	_, err = fmt.Sscanf(portText, "%d", &port)
	require.NoError(t, err)
	cfg.Endpoints[0].Host = host
	cfg.Endpoints[0].API = port
	cfg.Endpoints[0].WEB = port

	clients, err := cfg.PrepareClients(context.Background())
	require.NoError(t, err)
	require.Len(t, clients, 1)
	require.Contains(t, buf.String(), "endpoint unhealthy at startup (HTTP 500)")
}

func TestPrepareClients_clonesDefaultTransport(t *testing.T) {
	cfg := &Config{
		ConnTimeout:  time.Second,
		PollInterval: time.Second,
		Endpoints: []Endpoint{{
			Host: "127.0.0.1", API: 1, WEB: 1, TLS: &TLS{IgnoreInsecure: true},
		}},
	}

	clients, err := cfg.PrepareClients(context.Background())
	require.NoError(t, err)
	require.Len(t, clients, 1)

	transport, ok := clients[0].Transport.(*http.Transport)
	require.True(t, ok)
	require.True(t, transport.TLSClientConfig.InsecureSkipVerify)
	require.Greater(t, transport.MaxIdleConns, 0, "default transport settings must be preserved")
	require.Greater(t, transport.IdleConnTimeout, time.Duration(0))
	require.True(t, transport.ForceAttemptHTTP2)
}

func TestConfig_s4Validation(t *testing.T) {
	base := func() *Config {
		return &Config{
			ConnTimeout:  time.Second,
			PollInterval: time.Second,
			Endpoints:    []Endpoint{{Host: "127.0.0.1", API: 1, WEB: 1}},
		}
	}

	cfg := base()
	require.NoError(t, cfg.Validate())
	require.Zero(t, cfg.StaleTimeout)
	require.Empty(t, cfg.SecureEntryPoints)

	cfg = base()
	cfg.SecureEntryPoints = []string{"bad name"}
	require.ErrorContains(t, cfg.Validate(), "invalid secureEntryPoints entry")

	// S6b: without a resolver the -secure twin inherits the entry point's
	// TLS, so both an absent and an empty tlsResolver are accepted.
	cfg = base()
	cfg.SecureEntryPoints = []string{"websecure"}
	require.NoError(t, cfg.Validate())

	emptyResolver := ""
	cfg = base()
	cfg.SecureEntryPoints = []string{"websecure"}
	cfg.TLSResolver = &emptyResolver
	require.NoError(t, cfg.Validate())

	resolver := "s4resolver"
	cfg = base()
	cfg.SecureEntryPoints = []string{"websecure"}
	cfg.TLSResolver = &resolver
	require.NoError(t, cfg.Validate())

	cfg = base()
	cfg.StaleTimeout = -time.Second
	require.ErrorContains(t, cfg.Validate(), "wrong stale timeout")

	cfg = base()
	cfg.StaleTimeout = MaxStaleTimeout + time.Second
	require.ErrorContains(t, cfg.Validate(), "wrong stale timeout")
}

func TestPrepareClients_s4Options(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	require.True(t, ok)

	resolver := "s4resolver"
	cfg := &Config{
		ConnTimeout:       time.Second,
		PollInterval:      time.Second,
		StaleTimeout:      4 * time.Second,
		TLSResolver:       &resolver,
		SecureEntryPoints: []string{"websecure"},
		Endpoints: []Endpoint{{
			Host: addr.IP.String(), API: addr.Port, WEB: addr.Port,
		}},
	}

	clients, err := cfg.PrepareClients(context.Background())
	require.NoError(t, err)
	require.Len(t, clients, 1)
	require.Equal(t, 4*time.Second, clients[0].staleTimeout)
	require.Equal(t, []string{"websecure"}, clients[0].secureEntryPoints)
}
