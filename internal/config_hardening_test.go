package internal

import (
	"bytes"
	"context"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConfig_validateHardening(t *testing.T) {
	ptr := func(v int) *int { return &v }

	valid := func() *Config {
		return &Config{
			ConnTimeout:  defaultTestConnTimeout,
			PollInterval: defaultTestPollInterval,
			Endpoints:    []Endpoint{{Host: "127.0.0.1", API: 8080, WEB: 80}},
		}
	}

	add := func(host string, api, web int) func(*Config) {
		return func(c *Config) {
			c.Endpoints = append(c.Endpoints, Endpoint{Host: host, API: api, WEB: web})
		}
	}

	tests := []struct {
		name   string
		modify func(*Config)
		want   string
	}{
		{
			name:   "poll interval 500ms",
			modify: func(c *Config) { c.PollInterval = 500 * time.Millisecond },
			want:   "wrong poll interval",
		},
		{
			name:   "connection timeout 10ms",
			modify: func(c *Config) { c.ConnTimeout = 10 * time.Millisecond },
			want:   "wrong connection timeout",
		},
		{
			name:   "max redirects 11",
			modify: func(c *Config) { c.MaxRedirects = ptr(11) },
			want:   "wrong max redirects: 11",
		},
		{
			name:   "max redirects minus one",
			modify: func(c *Config) { c.MaxRedirects = ptr(-1) },
			want:   "wrong max redirects: -1",
		},
		{
			name:   "max response bytes 1024",
			modify: func(c *Config) { c.MaxResponseBytes = 1024 },
			want:   "wrong max response bytes: 1024",
		},
		{
			name:   "max response bytes over limit",
			modify: func(c *Config) { c.MaxResponseBytes = 1<<30 + 1 },
			want:   "wrong max response bytes",
		},
		{
			name:   "bad host slash",
			modify: func(c *Config) { c.Endpoints[0].Host = "a/b" },
			want:   "invalid #0 endpoint host",
		},
		{
			name:   "bad host credentials",
			modify: func(c *Config) { c.Endpoints[0].Host = "u:p@h" },
			want:   "invalid #0 endpoint host",
		},
		{
			name:   "bad host query",
			modify: func(c *Config) { c.Endpoints[0].Host = "h?x" },
			want:   "invalid #0 endpoint host",
		},
		{
			name:   "bad host fragment",
			modify: func(c *Config) { c.Endpoints[0].Host = "h#f" },
			want:   "invalid #0 endpoint host",
		},
		{
			name:   "bad host whitespace",
			modify: func(c *Config) { c.Endpoints[0].Host = "h i" },
			want:   "invalid #0 endpoint host",
		},
		{
			name:   "bad host leading hyphen",
			modify: func(c *Config) { c.Endpoints[0].Host = "-bad" },
			want:   "invalid #0 endpoint host",
		},
		{
			name:   "bad host trailing hyphen",
			modify: func(c *Config) { c.Endpoints[0].Host = "bad-" },
			want:   "invalid #0 endpoint host",
		},
		{
			name:   "duplicate endpoint",
			modify: add("127.0.0.1", 8080, 8081),
			want:   "duplicate #1 endpoint",
		},
		{name: "duplicate hostname case", modify: func(c *Config) {
			c.Endpoints[0].Host = "leaf"
			c.Endpoints = append(c.Endpoints, Endpoint{Host: "LEAF", API: 8080, WEB: 8081})
		}, want: "duplicate #1 endpoint"},
		{name: "duplicate IPv6", modify: func(c *Config) {
			c.Endpoints[0].Host = "::1"
			c.Endpoints = append(c.Endpoints, Endpoint{Host: "[::1]", API: 8080, WEB: 8081})
		}, want: "duplicate #1 endpoint"},
		{name: "65 endpoints", modify: func(c *Config) {
			for i := range 64 {
				c.Endpoints = append(
					c.Endpoints,
					Endpoint{Host: "localhost", API: 9000 + i, WEB: 80},
				)
			}
		}, want: "too many endpoints: 65"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := valid()
			tt.modify(cfg)

			require.ErrorContains(t, cfg.Validate(), tt.want)
		})
	}
}

func TestConfig_validateDefaultsAndHosts(t *testing.T) {
	cfg := &Config{
		ConnTimeout:  defaultTestConnTimeout,
		PollInterval: defaultTestPollInterval,
		Endpoints:    []Endpoint{{Host: "[::1]", API: 8080, WEB: 80}},
	}

	require.NoError(t, cfg.Validate())
	require.Equal(t, DefaultMaxResponseBytes, cfg.MaxResponseBytes)
	require.NotNil(t, cfg.MaxRedirects)
	require.Equal(t, DefaultMaxRedirects, *cfg.MaxRedirects)

	zero := 0
	cfg.MaxRedirects = &zero
	require.NoError(t, cfg.Validate())
	require.Zero(t, *cfg.MaxRedirects, "an explicit zero must survive validation")

	cfg.Endpoints[0].Host = "leaf.example.com."
	require.NoError(t, cfg.Validate())
}

func TestPrepareClients_probeIgnoresRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.invalid/", http.StatusFound)
	}))
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})

	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })

	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	require.True(t, ok)

	cfg := &Config{
		ConnTimeout:  time.Second,
		PollInterval: time.Second,
		Endpoints:    []Endpoint{{Host: addr.IP.String(), API: addr.Port, WEB: addr.Port}},
	}

	clients, err := cfg.PrepareClients(context.Background())
	require.NoError(t, err)
	require.Len(t, clients, 1)
	require.NotContains(t, buf.String(), "unreachable")
	require.NotContains(t, buf.String(), "unhealthy")
}

func TestPrepareClients_transportSettings(t *testing.T) {
	cfg := &Config{
		ConnTimeout:  time.Second,
		PollInterval: time.Second,
		Endpoints:    []Endpoint{{Host: "127.0.0.1", API: 1, WEB: 1}},
	}

	clients, err := cfg.PrepareClients(context.Background())
	require.NoError(t, err)
	require.Len(t, clients, 1)

	transport, ok := clients[0].Transport.(*http.Transport)
	require.True(t, ok)
	require.Equal(t, 10*time.Second, transport.TLSHandshakeTimeout)
	require.Equal(t, int64(1<<20), transport.MaxResponseHeaderBytes)
	require.Equal(t, 4, transport.MaxIdleConns)
	require.Equal(t, 2, transport.MaxIdleConnsPerHost)
	require.Equal(t, 60*time.Second, transport.IdleConnTimeout)
	if transport.TLSClientConfig != nil {
		require.False(t, transport.TLSClientConfig.InsecureSkipVerify)
	}
	require.Greater(t, transport.MaxIdleConns, 0, "default transport settings must be preserved")
	require.True(t, transport.ForceAttemptHTTP2)
}
