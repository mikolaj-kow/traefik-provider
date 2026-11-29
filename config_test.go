package traefik_provider

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"
)

func TestConfig_validate(t *testing.T) {
	var cfg *Config
	require.EqualError(t, cfg.validate(), "empty config")

	cfg = CreateConfig()
	require.ErrorContains(t, cfg.validate(), "time: invalid duration", "empty connTimeout")

	cfg.ConnTimeout = "5s"
	require.ErrorContains(t, cfg.validate(), "time: invalid duration", "empty pollTimeout")

	cfg.PollInterval = "5s"
	require.ErrorContains(t, cfg.validate(), "empty endpoints", "empty endpoints")

	cfg.Endpoints = make([]Endpoint, 1)
	require.ErrorContains(t, cfg.validate(), "empty #0 endpoint host")

	cfg.Endpoints[0].Host = "localhost"
	require.ErrorContains(t, cfg.validate(), "empty #0 endpoint apiPort")

	cfg.Endpoints[0].API = 8080
	require.ErrorContains(t, cfg.validate(), "empty #0 endpoint webPort")

	cfg.Endpoints[0].WEB = 8080
	cfg.Endpoints[0].API = 65536
	require.ErrorContains(t, cfg.validate(), "invalid #0 endpoint apiPort: 65536")
	cfg.Endpoints[0].API = 8080

	cfg.Endpoints[0].WEB = 65536
	require.ErrorContains(t, cfg.validate(), "invalid #0 endpoint webPort: 65536")
}

func TestConfig_validate_tlsDefault(t *testing.T) {
	cfg := CreateConfig()
	cfg.ConnTimeout = "15s"
	cfg.PollInterval = "5s"
	cfg.Endpoints = []Endpoint{{Host: "localhost", API: 8080, WEB: 8080}}

	require.NoError(t, cfg.validate())
	require.Nil(t, cfg.Config.Endpoints[0].TLS, "tls must stay optional for existing configs")
}

func TestConfig_tlsIgnoreInsecure(t *testing.T) {
	data, err := os.ReadFile("fixtures/jaeger-api-rawdata.json")
	require.NoError(t, err)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)

		assert.NoError(t, catchError(w.Write(data)))
	}))
	t.Cleanup(srv.Close)

	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	require.True(t, ok)

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	cfg := Config{
		ConnTimeout:  "15s",
		PollInterval: "5s",
		Endpoints: []Endpoint{{
			Host: addr.IP.String(),
			API:  addr.Port,
			WEB:  addr.Port,
			TLS:  &TLS{IgnoreInsecure: true},
		}},
	}

	p, err := New(ctx, &cfg, "https")
	require.NoError(t, err)
	require.Len(t, p.config.Endpoints, 1)
	require.NotNil(t, p.config.Endpoints[0].TLS)
	require.True(t, p.config.Endpoints[0].TLS.IgnoreInsecure)

	out := make(chan *dynamic.Configuration, 1)
	require.NoError(t, p.clients[0].FetchRaw(t.Context(), out))

	select {
	case msg := <-out:
		require.NotEmpty(t, msg)
	default:
		t.Fatal("no configuration fetched over HTTPS with a self-signed certificate")
	}
}
