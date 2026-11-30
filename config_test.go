package traefik_provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"

	"github.com/mikolaj-kow/traefik-provider/internal"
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

func TestConfig_jsonDecode(t *testing.T) {
	const decoded = `{"connTimeout":"15s","pollInterval":"5s","maxResponseBytes":1048576,"maxRedirects":0,` +
		`"endpoints":[{"host":"127.0.0.1","apiPort":8080,"webPort":80}]}`

	var cfg Config
	require.NoError(t, json.Unmarshal([]byte(decoded), &cfg))
	require.NoError(t, cfg.validate())
	require.Equal(t, 1048576, cfg.Config.MaxResponseBytes)
	require.NotNil(t, cfg.MaxRedirects)
	require.Zero(t, *cfg.MaxRedirects)
	require.NotNil(t, cfg.Config.MaxRedirects)
	require.Zero(t, *cfg.Config.MaxRedirects)

	const absent = `{"connTimeout":"15s","pollInterval":"5s",` +
		`"endpoints":[{"host":"127.0.0.1","apiPort":8080,"webPort":80}]}`

	var defaults Config
	require.NoError(t, json.Unmarshal([]byte(absent), &defaults))
	require.NoError(t, defaults.validate())
	require.Equal(t, internal.DefaultMaxResponseBytes, defaults.Config.MaxResponseBytes)
	require.NotNil(t, defaults.MaxRedirects)
	require.Equal(t, internal.DefaultMaxRedirects, *defaults.MaxRedirects)
	require.NotNil(t, defaults.Config.MaxRedirects)
	require.Equal(t, internal.DefaultMaxRedirects, *defaults.Config.MaxRedirects)
}

func TestConfig_jsonDecodePassthrough(t *testing.T) {
	const explicit = `{"connTimeout":"15s","pollInterval":"5s",` +
		`"passthroughMiddlewares":["ipAllowList","forwardAuth"],` +
		`"endpoints":[{"host":"127.0.0.1","apiPort":8080,"webPort":80}]}`

	var cfg Config
	require.NoError(t, json.Unmarshal([]byte(explicit), &cfg))
	require.NoError(t, cfg.validate())
	require.Equal(t, []string{"ipAllowList", "forwardAuth"}, cfg.Config.PassthroughMiddlewares)

	const absent = `{"connTimeout":"15s","pollInterval":"5s",` +
		`"endpoints":[{"host":"127.0.0.1","apiPort":8080,"webPort":80}]}`

	var defaults Config
	require.NoError(t, json.Unmarshal([]byte(absent), &defaults))
	require.NoError(t, defaults.validate())
	require.Equal(t, internal.DefaultMiddlewareTypes(), defaults.Config.PassthroughMiddlewares)
}

func TestConfig_jsonDecodePolicy(t *testing.T) {
	const explicit = `{"connTimeout":"15s","pollInterval":"5s",` +
		`"policy":{"mode":"enforce","allowedHosts":["*.example.com"],"allowedHostRegexp":["^a\\.example\\.com$"],` +
		`"requireHost":false,"maxPriority":100,"maxRouters":50},` +
		`"endpoints":[{"host":"127.0.0.1","apiPort":8080,"webPort":80}]}`

	var cfg Config
	require.NoError(t, json.Unmarshal([]byte(explicit), &cfg))
	require.NoError(t, cfg.validate())
	require.NotNil(t, cfg.Config.Policy)
	require.Equal(t, "enforce", cfg.Config.Policy.Mode)
	require.Equal(t, []string{"*.example.com"}, cfg.Config.Policy.AllowedHosts)
	require.Equal(t, 100, cfg.Config.Policy.MaxPriority)
	require.Equal(t, 50, cfg.Config.Policy.MaxRouters)
	require.NotNil(t, cfg.Config.Policy.RequireHost)
	require.False(t, *cfg.Config.Policy.RequireHost)

	const perEndpoint = `{"connTimeout":"15s","pollInterval":"5s",` +
		`"policy":{"mode":"warn","allowedHosts":["*.example.com"]},` +
		`"endpoints":[{"host":"127.0.0.1","apiPort":8080,"webPort":80},` +
		`{"host":"127.0.0.2","apiPort":8081,"webPort":80,"policy":{"mode":"off"}}]}`

	var mixed Config
	require.NoError(t, json.Unmarshal([]byte(perEndpoint), &mixed))
	require.NoError(t, mixed.validate())
	require.Equal(t, "warn", mixed.Config.Policy.Mode)
	require.Nil(t, mixed.Config.Endpoints[0].Policy)
	require.NotNil(t, mixed.Config.Endpoints[1].Policy)
	require.Equal(t, "off", mixed.Config.Endpoints[1].Policy.Mode)
}

func TestConfig_validatePolicy(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*Config)
		want   string
	}{
		{
			name:   "unknown mode",
			modify: func(c *Config) { c.Policy = &Policy{Mode: "bogus"} },
			want:   "invalid policy: wrong policy mode",
		},
		{
			name:   "negative priority",
			modify: func(c *Config) { c.Policy = &Policy{MaxPriority: -5} },
			want:   "wrong policy maxPriority",
		},
		{
			name:   "bad host entry",
			modify: func(c *Config) { c.Policy = &Policy{AllowedHosts: []string{"h i"}} },
			want:   "invalid allowedHosts entry",
		},
		{
			name:   "bad regexp",
			modify: func(c *Config) { c.Policy = &Policy{AllowedHostRegexp: []string{"(x"}} },
			want:   "invalid allowedHostRegexp",
		},
		{
			name: "endpoint policy invalid",
			modify: func(c *Config) {
				c.Endpoints = []Endpoint{
					{Host: "localhost", API: 8080, WEB: 80, Policy: &Policy{Mode: "nope"}},
				}
			},
			want: "invalid #0 endpoint policy",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{
				ConnTimeout:  "15s",
				PollInterval: "5s",
				Endpoints:    []Endpoint{{Host: "localhost", API: 8080, WEB: 80}},
			}
			tt.modify(cfg)

			require.ErrorContains(t, cfg.validate(), tt.want)
		})
	}
}

func TestConfig_redirectBudget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/rawdata" {
			http.Redirect(w, r, "/api/rawdata-final", http.StatusFound)

			return
		}

		_, _ = w.Write(rawDataFor("app"))
	}))
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})

	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	require.True(t, ok)

	tests := []struct {
		name    string
		field   string
		refused bool
	}{
		{name: "explicit zero refuses the redirect", field: `,"maxRedirects":0`, refused: true},
		{name: "absent field follows the redirect", field: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := fmt.Sprintf(`{"connTimeout":"15s","pollInterval":"5s"%s,`+
				`"endpoints":[{"host":%q,"apiPort":%d,"webPort":%d}]}`,
				tt.field, addr.IP.String(), addr.Port, addr.Port)

			var cfg Config
			require.NoError(t, json.Unmarshal([]byte(payload), &cfg))

			p, err := New(t.Context(), &cfg, tt.name)
			require.NoError(t, err)

			out := make(chan *dynamic.Configuration, 1)
			err = p.clients[0].FetchRaw(t.Context(), out)

			if tt.refused {
				require.ErrorIs(t, err, internal.ErrRedirectRefused)
				require.Len(t, out, 1)
				require.Nil(t, <-out, "redirected content must not be published")

				return
			}

			require.NoError(t, err)
			require.Len(t, out, 1)

			msg := <-out
			require.NotNil(t, msg)
			require.Contains(t, msg.HTTP.Routers, internal.PrepareName("app", addr.String()))
		})
	}
}

func TestConfig_validateHardening(t *testing.T) {
	ptr := func(v int) *int { return &v }

	valid := func() *Config {
		return &Config{
			ConnTimeout:  "15s",
			PollInterval: "5s",
			Endpoints:    []Endpoint{{Host: "localhost", API: 8080, WEB: 80}},
		}
	}

	tests := []struct {
		name   string
		modify func(*Config)
		want   string
	}{
		{
			name:   "poll interval 500ms",
			modify: func(c *Config) { c.PollInterval = "500ms" },
			want:   "wrong poll interval",
		},
		{
			name:   "connection timeout 10ms",
			modify: func(c *Config) { c.ConnTimeout = "10ms" },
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
			name:   "unknown middleware type",
			modify: func(c *Config) { c.PassthroughMiddlewares = []string{"bogus"} },
			want:   "unknown middleware type",
		},
		{
			name:   "duplicate middleware type",
			modify: func(c *Config) { c.PassthroughMiddlewares = []string{"compress", "compress"} },
			want:   "duplicate middleware type",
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
		{name: "duplicate endpoint", modify: func(c *Config) {
			c.Endpoints = append(c.Endpoints, Endpoint{Host: "localhost", API: 8080, WEB: 8081})
		}, want: "duplicate #1 endpoint"},
		{name: "duplicate hostname case", modify: func(c *Config) {
			c.Endpoints[0].Host = "leaf"
			c.Endpoints = append(c.Endpoints, Endpoint{Host: "LEAF", API: 8080, WEB: 8081})
		}, want: "duplicate #1 endpoint"},
		{name: "duplicate IPv6", modify: func(c *Config) {
			c.Endpoints = []Endpoint{
				{Host: "::1", API: 8080, WEB: 80},
				{Host: "[::1]", API: 8080, WEB: 81},
			}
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

			require.ErrorContains(t, cfg.validate(), tt.want)
		})
	}
}

func TestConfig_jsonDecodeTLSAuth(t *testing.T) {
	pin := strings.Repeat("ab", 32)

	raw := `{"connTimeout":"15s","pollInterval":"5s",` +
		`"tls":{"pinSha256":"` + pin + `","serverName":"leaf.local"},` +
		`"auth":{"header":{"name":"X-Provider-Token","valueEnv":"S3_PUBLIC_TOKEN_ENV"}},` +
		`"endpoints":[{"host":"127.0.0.1","apiPort":18082,"webPort":18082,` +
		`"tls":{"caFile":"/tmp/opencode/tp-v2/ca.pem"},"auth":{"bearer":{"tokenEnv":"S3_LEAF_TOKEN"}}}]}`

	var cfg Config
	require.NoError(t, json.Unmarshal([]byte(raw), &cfg))
	require.NoError(t, cfg.validate())
	require.NotNil(t, cfg.Config.TLS)
	require.Equal(t, pin, cfg.Config.TLS.PinSha256)
	require.Equal(t, "leaf.local", cfg.Config.TLS.ServerName)
	require.Equal(t, "X-Provider-Token", cfg.Config.Auth.Header.Name)
	require.Equal(t, "S3_PUBLIC_TOKEN_ENV", cfg.Config.Auth.Header.ValueEnv)
	require.Equal(t, "/tmp/opencode/tp-v2/ca.pem", cfg.Config.Endpoints[0].TLS.CAFile)
	require.Equal(t, "S3_LEAF_TOKEN", cfg.Config.Endpoints[0].Auth.Bearer.TokenEnv)
}

func TestConfig_validateTLSAuth(t *testing.T) {
	const marker = "S3_PUBLIC_SECRET_MARKER"

	tests := []struct {
		name   string
		modify func(*Config)
		want   string
	}{
		{
			name:   "conflicting insecure aliases",
			modify: func(c *Config) { c.TLS = &TLS{IgnoreInsecure: true, InsecureSkipVerify: true} },
			want:   "ignoreInsecure conflicts",
		},
		{
			name:   "bad pin",
			modify: func(c *Config) { c.TLS = &TLS{PinSha256: "abc"} },
			want:   "pinSha256",
		},
		{
			name: "two auth methods",
			modify: func(c *Config) {
				c.Auth = &Auth{
					Basic:  &Basic{Username: "u", Password: marker},
					Bearer: &Bearer{Token: marker},
				}
			},
			want: "only one of basic, bearer, header",
		},
		{
			name:   "bad header name",
			modify: func(c *Config) { c.Auth = &Auth{Header: &Header{Name: "X Bad", Value: marker}} },
			want:   "invalid header name",
		},
		{
			name: "endpoint tls invalid",
			modify: func(c *Config) {
				c.Endpoints[0].TLS = &TLS{Cert: marker}
			},
			want: "invalid #0 endpoint tls",
		},
		{
			name: "endpoint auth invalid",
			modify: func(c *Config) {
				c.Endpoints[0].Auth = &Auth{
					Header: &Header{Name: "X", Value: marker, ValueEnv: "ENV"},
				}
			},
			want: "invalid #0 endpoint auth",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{
				ConnTimeout:  "15s",
				PollInterval: "5s",
				Endpoints:    []Endpoint{{Host: "localhost", API: 8080, WEB: 80}},
			}
			tt.modify(cfg)

			err := cfg.validate()
			require.ErrorContains(t, err, tt.want)
			require.NotContains(t, err.Error(), marker)
		})
	}
}

func TestConfig_s4Options(t *testing.T) {
	const decoded = `{"connTimeout":"15s","pollInterval":"5s","staleTimeout":"7s",` +
		`"tlsResolver":"s4resolver","secureEntryPoints":["websecure"],"endpoints":` +
		`[{"host":"127.0.0.1","apiPort":8080,"webPort":80}]}`

	var cfg Config
	require.NoError(t, json.Unmarshal([]byte(decoded), &cfg))
	require.NoError(t, cfg.validate())
	require.Equal(t, 7*time.Second, cfg.Config.StaleTimeout)
	require.Equal(t, []string{"websecure"}, cfg.Config.SecureEntryPoints)

	const absent = `{"connTimeout":"15s","pollInterval":"5s",` +
		`"endpoints":[{"host":"127.0.0.1","apiPort":8080,"webPort":80}]}`

	var defaults Config
	require.NoError(t, json.Unmarshal([]byte(absent), &defaults))
	require.NoError(t, defaults.validate())
	require.Zero(t, defaults.Config.StaleTimeout, "staleTimeout stays optional")
	require.Empty(t, defaults.Config.SecureEntryPoints, "secureEntryPoints stays optional")
}

func TestConfig_s4OptionValidation(t *testing.T) {
	base := func() *Config {
		return &Config{
			ConnTimeout:  "15s",
			PollInterval: "5s",
			Endpoints:    []Endpoint{{Host: "localhost", API: 8080, WEB: 80}},
		}
	}

	cfg := base()
	cfg.StaleTimeout = "bogus"
	require.ErrorContains(t, cfg.validate(), "wrong stale timeout")

	cfg = base()
	cfg.StaleTimeout = "-1s"
	require.ErrorContains(t, cfg.validate(), "wrong stale timeout")

	cfg = base()
	cfg.StaleTimeout = "25h"
	require.ErrorContains(t, cfg.validate(), "wrong stale timeout")

	cfg = base()
	cfg.SecureEntryPoints = []string{"web secure"}
	require.ErrorContains(t, cfg.validate(), "invalid secureEntryPoints entry")

	// S6b: the negative control for the resolver requirement is gone — an
	// absent or empty tlsResolver now selects entry-point TLS inheritance
	// for the -secure twin instead of a startup error.
	cfg = base()
	cfg.SecureEntryPoints = []string{"websecure"}
	require.NoError(t, cfg.validate())

	emptyResolver := ""
	cfg = base()
	cfg.SecureEntryPoints = []string{"websecure"}
	cfg.TLSResolver = &emptyResolver
	require.NoError(t, cfg.validate())

	resolver := "s4resolver"
	cfg = base()
	cfg.SecureEntryPoints = []string{"websecure"}
	cfg.TLSResolver = &resolver
	require.NoError(t, cfg.validate())

	cfg = base()
	cfg.TLSResolver = &resolver
	require.NoError(t, cfg.validate(), "resolver alone stays optional")

	cfg = base()
	require.NoError(t, cfg.validate(),
		"no secureEntryPoints and no resolver keeps the old behaviour")
}
