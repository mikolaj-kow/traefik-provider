package internal

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"
)

func TestServiceType(t *testing.T) {
	tests := []struct {
		name    string
		service *dynamic.Service
		want    string
	}{
		{"nil", nil, "missing"},
		{"empty", &dynamic.Service{}, "unsupported"},
		{"weighted", &dynamic.Service{Weighted: &dynamic.WeightedRoundRobin{}}, "weighted"},
		{"failover", &dynamic.Service{Failover: &dynamic.Failover{}}, "failover"},
		{"mirroring", &dynamic.Service{Mirroring: &dynamic.Mirroring{}}, "mirroring"},
		{"loadBalancer", &dynamic.Service{LoadBalancer: &dynamic.ServersLoadBalancer{}}, ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.want, serviceType(test.service))
		})
	}
}

func TestFilterSecureEntryPoints(t *testing.T) {
	tests := []struct {
		name   string
		source []string
		allow  []string
		want   []string
	}{
		{"no restriction", []string{"web"}, nil, nil},
		{"match", []string{"web", "websecure"}, []string{"websecure"}, []string{"websecure"}},
		{"no match", []string{"web"}, []string{"websecure"}, []string{}},
		{"source empty means all", nil, []string{"websecure"}, []string{"websecure"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.want, filterSecureEntryPoints(test.source, test.allow))
		})
	}
}

// TestPrepareResponse_secureEntryPointsWithTwoSourcePoints documents the
// reviewed INFO finding: the plain router keeps both source entry points,
// while only the -secure twin is restricted to the configured TLS points.
func TestPrepareResponse_secureEntryPointsWithTwoSourcePoints(t *testing.T) {
	const key = "both@file"
	res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers: map[string]*dynamic.Router{
			key: {
				Service:     key,
				Rule:        "Host(`both.example.com`)",
				EntryPoints: []string{"web", "websecure"},
			},
		},
		Services: map[string]*dynamic.Service{
			key: {LoadBalancer: &dynamic.ServersLoadBalancer{}},
		},
		Middlewares: make(map[string]*dynamic.Middleware),
	}}

	resolver := "s4resolver"
	cli := nsClient("127.0.0.1", 8080)
	cli.resolver = &resolver
	cli.secureEntryPoints = []string{"websecure"}

	out := cli.prepareResponse(res)
	require.Len(t, out.HTTP.Routers, 2)

	plain := out.HTTP.Routers["both-127_0_0_1__8080"]
	secure := out.HTTP.Routers["both-127_0_0_1__8080-secure"]
	require.NotNil(t, plain)
	require.NotNil(t, secure)
	require.Equal(t, []string{"web", "websecure"}, plain.EntryPoints)
	require.Equal(t, []string{"websecure"}, secure.EntryPoints)
	require.Equal(t, resolver, secure.TLS.CertResolver)
	require.Contains(t, plain.Middlewares, "http2https-127_0_0_1__8080")
}

// TestPrepareResponse_secureEntryPointsWithoutResolver covers the S6b EP-TLS
// mode: with secureEntryPoints configured but no tlsResolver, the -secure
// twin must still be published, without a tls block of its own, so it
// inherits the TLS of its entry point (private CA / wildcard on the default
// certificate store, no ACME).
func TestPrepareResponse_secureEntryPointsWithoutResolver(t *testing.T) {
	const key = "secure@file"
	res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers: map[string]*dynamic.Router{
			key: {
				Service:     key,
				Rule:        "Host(`secure.example.com`)",
				EntryPoints: []string{"websecure"},
			},
		},
		Services: map[string]*dynamic.Service{
			key: {LoadBalancer: &dynamic.ServersLoadBalancer{}},
		},
		Middlewares: make(map[string]*dynamic.Middleware),
	}}

	t.Run("no resolver inherits entry point TLS", func(t *testing.T) {
		cli := nsClient("127.0.0.1", 8080)
		cli.secureEntryPoints = []string{"websecure"}

		out := cli.prepareResponse(res)
		require.Len(t, out.HTTP.Routers, 2)

		secure := out.HTTP.Routers["secure-127_0_0_1__8080-secure"]
		require.NotNil(t, secure)
		require.Nil(t, secure.TLS, "tls must stay unset so the entry point TLS applies")
		require.Equal(t, []string{"websecure"}, secure.EntryPoints)
		require.Contains(t, out.HTTP.Routers["secure-127_0_0_1__8080"].Middlewares,
			"http2https-127_0_0_1__8080", "redirect middleware kept")
		require.Contains(t, out.HTTP.Routers["secure-127_0_0_1__8080"].Middlewares,
			"http2https-127_0_0_1__8080", "redirect middleware kept on the plain router")
		require.NotContains(t, secure.Middlewares, "http2https-127_0_0_1__8080",
			"the TLS twin must not redirect to itself")
	})

	t.Run("empty string resolver behaves like no resolver", func(t *testing.T) {
		empty := ""
		cli := nsClient("127.0.0.1", 8080)
		cli.resolver = &empty
		cli.secureEntryPoints = []string{"websecure"}

		out := cli.prepareResponse(res)
		secure := out.HTTP.Routers["secure-127_0_0_1__8080-secure"]
		require.NotNil(t, secure)
		require.Nil(t, secure.TLS, "an empty resolver name must not reach the twin")
	})

	// Negative control: the no-resolver configuration changes nothing on
	// its own — without secureEntryPoints there is no twin, exactly as
	// before S6b. A resolver alone still creates twins on all of the
	// source router's entry points, also unchanged.
	t.Run("old combinations unchanged", func(t *testing.T) {
		resolver := "s4resolver"
		neither := nsClient("127.0.0.1", 8080)
		out := neither.prepareResponse(res)
		require.Len(t, out.HTTP.Routers, 1)
		require.NotContains(t, out.HTTP.Routers, "secure-127_0_0_1__8080-secure")

		resolverOnly := nsClient("127.0.0.1", 8080)
		resolverOnly.resolver = &resolver
		out = resolverOnly.prepareResponse(res)
		secure := out.HTTP.Routers["secure-127_0_0_1__8080-secure"]
		require.NotNil(t, secure, "resolver alone keeps the old all-entry-points twin")
		require.Equal(t, resolver, secure.TLS.CertResolver)
		require.Nil(t, secure.EntryPoints, "twin follows the source router's entry points")
	})

	// A secureEntryPoints list that does not intersect the source router's
	// entry points still publishes no twin, with and without a resolver.
	t.Run("disjoint entry points mean no twin", func(t *testing.T) {
		resolver := "s4resolver"
		cli := nsClient("127.0.0.1", 8080)
		cli.resolver = &resolver
		cli.secureEntryPoints = []string{"othersecure"}

		out := cli.prepareResponse(res)
		require.Len(t, out.HTTP.Routers, 1)
	})
}

func TestPrepareResponse_skipsUnsupportedServiceWithReason(t *testing.T) {
	const key = "weighted@file"
	res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers: map[string]*dynamic.Router{
			key: {Service: key, Rule: "Host(`weighted.example.com`)", EntryPoints: []string{"web"}},
		},
		Services: map[string]*dynamic.Service{
			key: {Weighted: &dynamic.WeightedRoundRobin{}},
		},
		Middlewares: make(map[string]*dynamic.Middleware),
	}}

	buf := nsCaptureLogs(t)

	stats := PollStats{Fresh: true}
	out := nsClient("127.0.0.1", 8080).prepareResponseWithStats(res, &stats)

	require.Nil(t, out.HTTP)
	require.Equal(t, 1, stats.Skipped["weighted service"])
	require.Contains(t, buf.String(),
		`router "weighted@file" skipped: service "weighted@file" type "weighted"`)
}

func TestFetchRaw_statsAndStaleBoundaries(t *testing.T) {
	t.Run("empty answer is fresh, not stale", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}))
		t.Cleanup(srv.Close)

		addr := srv.Listener.Addr().(*net.TCPAddr)
		cli := &Client{
			endpoint: Endpoint{Host: addr.IP.String(), API: addr.Port},
			Client:   srv.Client(), staleTimeout: time.Second,
		}
		out := make(chan *dynamic.Configuration, 1)

		require.ErrorIs(t, cli.FetchRaw(t.Context(), out), ErrEmptyResponse)
		require.True(t, cli.Stats().Fresh)
		require.False(t, cli.Stats().Stale)
		require.False(t, cli.Stats().Failed)
	})

	t.Run("failure without a cached snapshot is failed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(srv.Close)

		addr := srv.Listener.Addr().(*net.TCPAddr)
		cli := &Client{
			endpoint: Endpoint{Host: addr.IP.String(), API: addr.Port},
			Client:   srv.Client(), staleTimeout: time.Second,
		}
		out := make(chan *dynamic.Configuration, 1)

		require.ErrorContains(t, cli.FetchRaw(context.Background(), out), "unexpected status 500")
		require.True(t, cli.Stats().Failed)
		require.False(t, cli.Stats().Fresh)
		require.False(t, cli.Stats().Stale)
	})

	t.Run("cached snapshot expires", func(t *testing.T) {
		cli := &Client{
			endpoint:     Endpoint{Host: "127.0.0.1", API: 8080},
			staleTimeout: 20 * time.Millisecond,
		}
		cli.remember(&dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
			Routers: map[string]*dynamic.Router{
				"cached@file": {Service: "cached@file"},
			},
		}})

		cfg, expired := cli.staleSnapshot()
		require.NotNil(t, cfg)
		require.False(t, expired)

		time.Sleep(25 * time.Millisecond)
		cfg, expired = cli.staleSnapshot()
		require.Nil(t, cfg)
		require.True(t, expired)
	})
}
