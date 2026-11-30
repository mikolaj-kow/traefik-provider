package internal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"
)

func s3Cert(t *testing.T) ([]byte, []byte, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), der
}

func s3TLSServer(t *testing.T, certPEM, keyPEM []byte, handler http.HandlerFunc) *httptest.Server {
	t.Helper()

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})

	return srv
}

func s3Config(port int, tlsCfg *TLS) *Config {
	return &Config{
		ConnTimeout:  defaultTestConnTimeout,
		PollInterval: defaultTestPollInterval,
		TLS:          tlsCfg,
		Endpoints:    []Endpoint{{Host: "127.0.0.1", API: port, WEB: port, TLS: tlsCfg}},
	}
}

func TestValidateTLS(t *testing.T) {
	pin := hex.EncodeToString(make([]byte, 32))

	tests := []struct {
		name string
		tls  *TLS
		want string
	}{
		{name: "empty", tls: nil},
		{name: "legacy alias only", tls: &TLS{IgnoreInsecure: true}},
		{name: "valid pin", tls: &TLS{PinSha256: strings.ToUpper(pin)}},
		{
			name: "conflicting aliases",
			tls:  &TLS{IgnoreInsecure: true, InsecureSkipVerify: true},
			want: "ignoreInsecure conflicts with insecureSkipVerify",
		},
		{
			name: "short pin",
			tls:  &TLS{PinSha256: "abcd"},
			want: "pinSha256 must be 64 hexadecimal characters",
		},
		{name: "non hex pin", tls: &TLS{PinSha256: strings.Repeat("z", 64)}, want: "pinSha256"},
		{
			name: "two ca sources",
			tls:  &TLS{CA: "x", CAFile: "file"},
			want: "ca and caFile are mutually exclusive",
		},
		{
			name: "pin with ca",
			tls:  &TLS{PinSha256: pin, CA: "x"},
			want: "pinSha256 and ca/caFile are mutually exclusive",
		},
		{
			name: "pin with caFile",
			tls:  &TLS{PinSha256: pin, CAFile: "file"},
			want: "configure exactly one trust anchor",
		},
		{
			name: "cert without key",
			tls:  &TLS{Cert: "x"},
			want: "cert and key must be configured together",
		},
		{
			name: "two cert sources",
			tls:  &TLS{Cert: "x", CertEnv: "Y", Key: "z"},
			want: "mutually exclusive",
		},
		{
			name: "two key sources",
			tls:  &TLS{Cert: "x", Key: "z", KeyFile: "f"},
			want: "mutually exclusive",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateTLS(tt.tls)
			if tt.want == "" {
				require.NoError(t, err)

				return
			}
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func TestTLS_pinOKAndMismatch(t *testing.T) {
	certPEM, keyPEM, der := s3Cert(t)
	sum := sha256.Sum256(der)
	pin := hex.EncodeToString(sum[:])

	srv := s3TLSServer(t, certPEM, keyPEM, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"routers":{},"services":{}}`))
	})
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	t.Run("correct pin", func(t *testing.T) {
		clients, err := s3Config(port, &TLS{PinSha256: pin}).PrepareClients(t.Context())
		require.NoError(t, err)

		res, err := clients[0].httpCall(t.Context())
		require.NoError(t, err)
		require.NotNil(t, res)
	})

	t.Run("wrong pin", func(t *testing.T) {
		logs := nsCaptureLogs(t)
		wrong := sha256.Sum256([]byte("other"))
		cfg := s3Config(port, &TLS{PinSha256: hex.EncodeToString(wrong[:])})
		cfg.Auth = &Auth{Header: &Header{Name: "X-Token", Value: "S3_SECRET_SHOULD_NOT_LEAK"}}

		clients, err := cfg.PrepareClients(t.Context())
		require.NoError(t, err)

		out := make(chan *dynamic.Configuration, 1)
		err = clients[0].FetchRaw(t.Context(), out)
		require.ErrorIs(t, err, ErrPinMismatch)
		require.Len(t, out, 1)
		require.Nil(t, <-out)
		require.NotContains(t, err.Error(), "S3_SECRET_SHOULD_NOT_LEAK")
		require.NotContains(t, logs.String(), "S3_SECRET_SHOULD_NOT_LEAK")
	})
}

func TestTLS_caAndClientCertificate(t *testing.T) {
	certPEM, keyPEM, _ := s3Cert(t)

	cfg, err := buildTLSConfig(&TLS{CA: string(certPEM), ServerName: "localhost"})
	require.NoError(t, err)
	require.NotNil(t, cfg.RootCAs)
	require.Equal(t, "localhost", cfg.ServerName)
	require.False(t, cfg.InsecureSkipVerify)

	t.Setenv("S3_TEST_CERT", string(certPEM))
	t.Setenv("S3_TEST_KEY", string(keyPEM))

	cfg, err = buildTLSConfig(&TLS{CertEnv: "S3_TEST_CERT", KeyEnv: "S3_TEST_KEY"})
	require.NoError(t, err)
	require.Len(t, cfg.Certificates, 1)

	cfg, err = buildTLSConfig(&TLS{IgnoreInsecure: true})
	require.NoError(t, err)
	require.True(t, cfg.InsecureSkipVerify)
}

// S6b fix regression: a tls block protects only the poll connection to the
// API port. The published backend must stay on plain http:// because the
// leaf's webPort speaks plain HTTP (webPort TLS is not configurable and never
// was), and the startup probe must reach the WEB port over http as well.
func TestTLS_apiHttpsWebHttp(t *testing.T) {
	cfg := &Config{
		ConnTimeout:  defaultTestConnTimeout,
		PollInterval: defaultTestPollInterval,
		TLS:          &TLS{PinSha256: strings.Repeat("ab", 32)},
		Endpoints:    []Endpoint{{Host: "127.0.0.1", API: 18082, WEB: 18080}},
	}

	clients, err := cfg.PrepareClients(t.Context())
	require.NoError(t, err)
	require.Len(t, clients, 1)
	require.NotNil(t, clients[0].endpoint.TLS)

	apiURI := clients[0].endpoint.buildURI(clients[0].endpoint.API, defaultRawPath)
	webURI := clients[0].endpoint.buildURI(clients[0].endpoint.WEB, defaultPath)

	// Poll side: https against the API port.
	require.True(t, strings.HasPrefix(apiURI, "https://"),
		"poll URI must use https: %s", apiURI)
	// Published backend side: the same tls block must NOT change the scheme.
	require.True(t, strings.HasPrefix(webURI, "http://"),
		"published backend URI must use plain http: %s", webURI)
	require.False(t, strings.HasPrefix(webURI, "https://"),
		"published backend URI must never use https: %s", webURI)
}

// Negative: without a tls block nothing upgrades to https, neither the poll
// URI nor the published backend URI.
func TestTLS_noBlockStaysHttp(t *testing.T) {
	e := Endpoint{Host: "127.0.0.1", API: 18082, WEB: 18080}

	require.Equal(t, "http://127.0.0.1:18082/api/rawdata", e.buildURI(e.API, defaultRawPath))
	require.Equal(t, "http://127.0.0.1:18080/", e.buildURI(e.WEB, defaultPath))
}

func TestTLS_insecureWarning(t *testing.T) {
	logs := nsCaptureLogs(t)

	clients, err := s3Config(1, &TLS{IgnoreInsecure: true}).PrepareClients(t.Context())
	require.NoError(t, err)
	require.Len(t, clients, 1)
	require.True(t, clients[0].Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify)
	require.Contains(t, logs.String(), "WARN: tls.insecureSkipVerify enabled")
}

// A7: a CA configured together with insecureSkipVerify/ignoreInsecure is
// never consulted, because InsecureSkipVerify skips the verification that
// would read RootCAs. The combination is insecure, not invalid: it still
// starts, exactly as before, but it is no longer silent.
func TestTLS_caIgnoredUnderInsecureWarning(t *testing.T) {
	certPEM, _, _ := s3Cert(t)
	caFile := t.TempDir() + "/ca.pem"
	require.NoError(t, os.WriteFile(caFile, certPEM, 0o600))

	t.Run("ignoreInsecure with ca", func(t *testing.T) {
		logs := nsCaptureLogs(t)

		clients, err := s3Config(
			1,
			&TLS{IgnoreInsecure: true, CA: string(certPEM)},
		).PrepareClients(t.Context())
		require.NoError(t, err, "not an error: existing configurations must keep starting")
		require.Len(t, clients, 1)

		cfg := clients[0].Transport.(*http.Transport).TLSClientConfig
		require.True(t, cfg.InsecureSkipVerify)
		require.NotNil(
			t,
			cfg.RootCAs,
			"the CA is still loaded; it just takes no part in verification",
		)
		require.Contains(
			t,
			logs.String(),
			"WARN: tls.ca/caFile is ignored for 127.0.0.1:1: "+
				"insecureSkipVerify (or ignoreInsecure) skips certificate verification",
		)
		require.Contains(t, logs.String(), "WARN: tls.insecureSkipVerify enabled for 127.0.0.1:1")
	})

	t.Run("insecureSkipVerify with caFile", func(t *testing.T) {
		logs := nsCaptureLogs(t)

		clients, err := s3Config(
			1,
			&TLS{InsecureSkipVerify: true, CAFile: caFile},
		).PrepareClients(t.Context())
		require.NoError(t, err)
		require.Len(t, clients, 1)
		require.Contains(t, logs.String(), "WARN: tls.ca/caFile is ignored for 127.0.0.1:1")
	})

	// Negative controls: the warning is about the mixture only.
	t.Run("ca alone is trusted and does not warn", func(t *testing.T) {
		logs := nsCaptureLogs(t)

		clients, err := s3Config(1, &TLS{CA: string(certPEM)}).PrepareClients(t.Context())
		require.NoError(t, err)

		cfg := clients[0].Transport.(*http.Transport).TLSClientConfig
		require.False(t, cfg.InsecureSkipVerify)
		require.NotNil(t, cfg.RootCAs)
		require.NotContains(t, logs.String(), "is ignored")
		require.NotContains(t, logs.String(), "insecureSkipVerify enabled")
	})

	t.Run("insecure alone warns about verification only", func(t *testing.T) {
		logs := nsCaptureLogs(t)

		_, err := s3Config(1, &TLS{IgnoreInsecure: true}).PrepareClients(t.Context())
		require.NoError(t, err)
		require.Contains(t, logs.String(), "WARN: tls.insecureSkipVerify enabled")
		require.NotContains(t, logs.String(), "is ignored")
	})

	t.Run("validation is unchanged", func(t *testing.T) {
		require.NoError(t, ValidateTLS(&TLS{IgnoreInsecure: true, CA: string(certPEM)}))
		require.NoError(t, ValidateTLS(&TLS{InsecureSkipVerify: true, CAFile: caFile}))
		require.False(t, (&TLS{}).ignoresCA())
		require.False(t, (*TLS)(nil).ignoresCA())
	})
}

func TestValidateAuth(t *testing.T) {
	tests := []struct {
		name string
		auth *Auth
		want string
	}{
		{name: "nil"},
		{name: "basic inline", auth: &Auth{Basic: &Basic{Username: "u", Password: "S3_SECRET_A"}}},
		{name: "bearer env", auth: &Auth{Bearer: &Bearer{TokenEnv: "S3_TOKEN_ENV"}}},
		{
			name: "header inline",
			auth: &Auth{Header: &Header{Name: "X-Token", Value: "S3_SECRET_B"}},
		},
		{
			name: "two methods",
			auth: &Auth{
				Basic:  &Basic{Username: "u", Password: "S3_SECRET_C"},
				Bearer: &Bearer{Token: "S3_SECRET_D"},
			},
			want: "only one of basic, bearer, header",
		},
		{
			name: "missing username",
			auth: &Auth{Basic: &Basic{Password: "S3_SECRET_E"}},
			want: "username is required",
		},
		{
			name: "both passwords",
			auth: &Auth{Basic: &Basic{Username: "u", Password: "S3_SECRET_F", PasswordEnv: "ENV"}},
			want: "exactly one of password",
		},
		{
			name: "both tokens",
			auth: &Auth{Bearer: &Bearer{Token: "S3_SECRET_G", TokenEnv: "ENV"}},
			want: "exactly one of token",
		},
		{
			name: "bad header name",
			auth: &Auth{Header: &Header{Name: "X Bad", Value: "S3_SECRET_H"}},
			want: "invalid header name",
		},
		{
			name: "both values",
			auth: &Auth{Header: &Header{Name: "X", Value: "S3_SECRET_I", ValueEnv: "ENV"}},
			want: "exactly one of value",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateAuth(tt.auth)
			if tt.want == "" {
				require.NoError(t, err)

				return
			}
			require.ErrorContains(t, err, tt.want)
			markers := []string{
				"S3_SECRET_A", "S3_SECRET_B", "S3_SECRET_C", "S3_SECRET_D", "S3_SECRET_E",
				"S3_SECRET_F", "S3_SECRET_G", "S3_SECRET_H", "S3_SECRET_I",
			}
			for _, marker := range markers {
				require.NotContains(t, err.Error(), marker)
			}
		})
	}
}

func TestAuth_requestHeaders(t *testing.T) {
	tests := []struct {
		name     string
		auth     *Auth
		header   string
		expected string
	}{
		{
			name:     "basic",
			auth:     &Auth{Basic: &Basic{Username: "u", Password: "S3_BASIC_SECRET"}},
			header:   "Authorization",
			expected: "Basic " + base64.StdEncoding.EncodeToString([]byte("u:S3_BASIC_SECRET")),
		},
		{
			name:     "bearer env",
			auth:     &Auth{Bearer: &Bearer{TokenEnv: "S3_BEARER_SECRET_ENV"}},
			header:   "Authorization",
			expected: "Bearer S3_BEARER_SECRET_VALUE",
		},
		{
			name: "header env",
			auth: &Auth{
				Header: &Header{Name: "x-provider-token", ValueEnv: "S3_HEADER_SECRET_ENV"},
			},
			header:   "X-Provider-Token",
			expected: "S3_HEADER_SECRET_VALUE",
		},
	}

	t.Setenv("S3_BEARER_SECRET_ENV", "S3_BEARER_SECRET_VALUE")
	t.Setenv("S3_HEADER_SECRET_ENV", "S3_HEADER_SECRET_VALUE")

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got http.Header
			srv := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					got = r.Header.Clone()
					_, _ = w.Write([]byte(`{"routers":{},"services":{}}`))
				}),
			)
			t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })

			port := srv.Listener.Addr().(*net.TCPAddr).Port
			cfg := s3Config(port, nil)
			cfg.Auth = tt.auth

			clients, err := cfg.PrepareClients(t.Context())
			require.NoError(t, err)

			res, err := clients[0].httpCall(t.Context())
			require.NoError(t, err)
			require.NotNil(t, res)
			require.Equal(t, tt.expected, got.Get(tt.header))
			require.Equal(t, "application/json", got.Get("Accept"))
			require.Equal(t, userAgent, got.Get("User-Agent"))
		})
	}
}

func TestAuth_secretRedaction(t *testing.T) {
	logs := nsCaptureLogs(t)
	marker := "S3_REDACTION_MARKER"

	err := ValidateAuth(&Auth{Header: &Header{Name: "X-Token", Value: marker, ValueEnv: "S3_ENV"}})
	require.Error(t, err)
	require.NotContains(t, err.Error(), marker)

	t.Setenv("S3_HEADER_SECRET_ENV", marker)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"routers":{},"services":{}}`))
	}))
	t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })

	port := srv.Listener.Addr().(*net.TCPAddr).Port
	cfg := s3Config(port, nil)
	cfg.Auth = &Auth{Header: &Header{Name: "X-Token", ValueEnv: "S3_HEADER_SECRET_ENV"}}

	clients, err := cfg.PrepareClients(t.Context())
	require.NoError(t, err)

	res, err := clients[0].httpCall(t.Context())
	require.NoError(t, err)
	require.NotNil(t, res)
	require.NotContains(t, logs.String(), marker)
}

func TestResolveAuth_missingEnvironmentVariable(t *testing.T) {
	const name = "S3_ABSENT_SECRET"
	t.Setenv(name, "placeholder")
	require.NoError(t, os.Unsetenv(name))

	a := &Auth{Header: &Header{Name: "X-Token", ValueEnv: name}}
	_, err := resolveAuth(a)
	require.Error(t, err)
	require.Contains(t, err.Error(), name)

	resolved, err := resolveAuth(&Auth{Header: &Header{Name: "X-Token", Value: "S3_VALUE"}})
	require.NoError(t, err)
	require.Equal(t, "X-Token", resolved.name)
	require.NotEmpty(t, resolved.value)
}

func TestBuildTLSConfig_invalidPEM(t *testing.T) {
	nsCaptureLogs(t)

	_, err := buildTLSConfig(&TLS{CA: "not a PEM certificate"})
	require.ErrorContains(t, err, "could not parse CA certificate")
	require.NotContains(t, err.Error(), "not a PEM certificate")

	_, err = buildTLSConfig(&TLS{Cert: "not a PEM certificate", Key: "also not a PEM key"})
	require.ErrorContains(t, err, "invalid client certificate or key")
}

// TestBuildTLSConfig_pinAndCaRefused pins down the S6b rule: the pin would
// silently replace chain verification when a CA is configured as well, so the
// mixture must fail before any file is read instead of guessing.
func TestBuildTLSConfig_pinAndCaRefused(t *testing.T) {
	pin := strings.Repeat("ab", 32)

	cfg, err := buildTLSConfig(&TLS{PinSha256: pin, CA: "anything"})
	require.Error(t, err)
	require.Nil(t, cfg)
	require.ErrorContains(t, err, "mutually exclusive")

	_, err = buildTLSConfig(&TLS{PinSha256: pin, CAFile: "/etc/hosts"})
	require.Error(t, err)
	require.ErrorContains(t, err, "mutually exclusive")
}
