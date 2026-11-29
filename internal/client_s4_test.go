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

	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })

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
