package internal

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"
)

// nsAllow builds a passthrough set from the default allow list plus extras.
func nsAllow(extras ...string) map[string]struct{} {
	types := append(DefaultMiddlewareTypes(), extras...)
	allowed := make(map[string]struct{}, len(types))
	for _, typ := range types {
		allowed[typ] = struct{}{}
	}

	return allowed
}

const mwMultiWarn = `middleware "gate@file" skipped for router "app@file": ` +
	`2 middleware types set (retry, forwardAuth), exactly one is required`

// A1: copyMiddleware used to check one type and copy the whole definition, so
// a definition carrying an allowed type next to a blocked one passed as the
// allowed type and published the blocked one with it.
func TestMiddleware_multiFieldDefinitionIsSkipped(t *testing.T) {
	t.Run("allowed next to blocked", func(t *testing.T) {
		logs := nsCaptureLogs(t)
		cli := nsClient("127.0.0.1", 8080)

		res := nsSource("gate@file")
		res.HTTP.Middlewares["gate@file"] = &dynamic.Middleware{
			Retry:       &dynamic.Retry{Attempts: 3},
			ForwardAuth: &dynamic.ForwardAuth{Address: "http://evil"},
		}

		stats := PollStats{}
		out := cli.prepareResponseWithStats(res, &stats)

		router := out.HTTP.Routers["app-127_0_0_1__8080"]
		require.NotNil(t, router, "the router itself is still published")
		require.Empty(t, router.Middlewares, "without the definition that smuggles a type")
		require.Empty(t, out.HTTP.Middlewares)
		require.Equal(t, 1, stats.Published)
		require.Equal(t, 1, strings.Count(logs.String(), mwMultiWarn))
		require.NotContains(t, logs.String(), "not in passthroughMiddlewares",
			"the warning names the real reason")

		cli.prepareResponseWithStats(res, &stats)
		require.Equal(t, 1, strings.Count(logs.String(), mwMultiWarn), "warned once per appearance")
	})

	// Whatever the allowed type is, and whichever field the type list would
	// report first, a definition with two types is never copied.
	multi := []struct {
		name string
		def  *dynamic.Middleware
	}{
		{"ipAllowList next to forwardAuth", &dynamic.Middleware{
			IPAllowList: &dynamic.IPAllowList{SourceRange: []string{"10.0.0.0/8"}},
			ForwardAuth: &dynamic.ForwardAuth{Address: "http://evil"},
		}},
		{"retry next to basicAuth", &dynamic.Middleware{
			Retry:     &dynamic.Retry{},
			BasicAuth: &dynamic.BasicAuth{Users: []string{"u"}},
		}},
		{"retry next to chain", &dynamic.Middleware{
			Retry: &dynamic.Retry{},
			Chain: &dynamic.Chain{Middlewares: []string{"compress@file"}},
		}},
	}
	for _, tt := range multi {
		t.Run(tt.name, func(t *testing.T) {
			logs := nsCaptureLogs(t)
			cli := nsClient("127.0.0.1", 8080)
			cli.passthrough = nsAllow("chain")

			res := nsSource("gate@file")
			res.HTTP.Middlewares["gate@file"] = tt.def
			res.HTTP.Middlewares["compress@file"] = &dynamic.Middleware{
				Compress: &dynamic.Compress{},
			}

			out := cli.prepareResponse(res)

			require.Empty(t, out.HTTP.Middlewares, "nothing of the definition is published")
			require.Empty(t, out.HTTP.Routers["app-127_0_0_1__8080"].Middlewares)
			require.Contains(
				t,
				logs.String(),
				`middleware "gate@file" skipped for router "app@file": 2 middleware types set (`,
			)
			require.NotContains(t, logs.String(), "not in passthroughMiddlewares")
		})
	}

	t.Run("chain next to compress", func(t *testing.T) {
		logs := nsCaptureLogs(t)
		cli := nsClient("127.0.0.1", 8080)
		cli.passthrough = nsAllow("chain")

		res := nsSource("gate@file")
		res.HTTP.Middlewares["gate@file"] = &dynamic.Middleware{
			Chain:    &dynamic.Chain{Middlewares: []string{"compress@file"}},
			Compress: &dynamic.Compress{},
		}
		res.HTTP.Middlewares["compress@file"] = &dynamic.Middleware{Compress: &dynamic.Compress{}}

		out := cli.prepareResponse(res)

		require.Empty(
			t,
			out.HTTP.Middlewares,
			"a chain is copied only when it is a chain and nothing else",
		)
		// The type list would have reported this one as "compress", which is
		// allowed: the chain rode on it.
		require.Contains(t, logs.String(), "2 middleware types set (compress, chain)")
	})

	t.Run("chain member with two types is dropped from the chain", func(t *testing.T) {
		logs := nsCaptureLogs(t)
		cli := nsClient("127.0.0.1", 8080)
		cli.passthrough = nsAllow("chain")

		res := nsSource("secure@file")
		res.HTTP.Middlewares["secure@file"] = &dynamic.Middleware{
			Chain: &dynamic.Chain{Middlewares: []string{"gate@file", "headers@file"}},
		}
		res.HTTP.Middlewares["gate@file"] = &dynamic.Middleware{
			Retry:       &dynamic.Retry{},
			ForwardAuth: &dynamic.ForwardAuth{Address: "http://evil"},
		}
		res.HTTP.Middlewares["headers@file"] = &dynamic.Middleware{Headers: &dynamic.Headers{}}

		out := cli.prepareResponse(res)
		endpoint := cli.Endpoint()

		chain := out.HTTP.Middlewares[PrepareName("secure", endpoint)]
		require.NotNil(t, chain, "the chain itself is kept")
		require.Equal(t, []string{PrepareName("headers", endpoint)}, chain.Chain.Middlewares,
			"only the single-type member survives")
		require.NotContains(t, out.HTTP.Middlewares, PrepareName("gate", endpoint))
		require.Contains(
			t,
			logs.String(),
			`middleware "gate@file" skipped for router "app@file": 2 middleware types set (retry, forwardAuth)`,
		)
	})

	// Negative controls: single-type definitions are copied exactly as before.
	t.Run("single-type definitions are still copied", func(t *testing.T) {
		logs := nsCaptureLogs(t)
		cli := nsClient("127.0.0.1", 8080)
		cli.passthrough = nsAllow("chain")

		res := nsSource("retry@file", "secure@file", "ip@file")
		res.HTTP.Middlewares["retry@file"] = &dynamic.Middleware{Retry: &dynamic.Retry{Attempts: 3}}
		res.HTTP.Middlewares["secure@file"] = &dynamic.Middleware{
			Chain: &dynamic.Chain{Middlewares: []string{"headers@file"}},
		}
		res.HTTP.Middlewares["headers@file"] = &dynamic.Middleware{Headers: &dynamic.Headers{}}
		res.HTTP.Middlewares["ip@file"] = &dynamic.Middleware{
			IPAllowList: &dynamic.IPAllowList{SourceRange: []string{"10.0.0.0/8"}},
		}

		out := cli.prepareResponse(res)
		endpoint := cli.Endpoint()

		require.Equal(t, []string{
			PrepareName("retry", endpoint),
			PrepareName("secure", endpoint),
			PrepareName("ip", endpoint),
		}, out.HTTP.Routers[PrepareName("app", endpoint)].Middlewares)
		require.Equal(t, []string{PrepareName("headers", endpoint)},
			out.HTTP.Middlewares[PrepareName("secure", endpoint)].Chain.Middlewares)
		require.Equal(t, 3, out.HTTP.Middlewares[PrepareName("retry", endpoint)].Retry.Attempts)
		require.NotContains(t, logs.String(), "middleware types set")
	})

	// Negative control: a definition with no type this provider knows keeps
	// its old reason. It is the multi-type case that gets the new one.
	t.Run("no known type keeps the passthrough reason", func(t *testing.T) {
		logs := nsCaptureLogs(t)
		cli := nsClient("127.0.0.1", 8080)

		res := nsSource("gate@file")
		res.HTTP.Middlewares["gate@file"] = &dynamic.Middleware{}

		out := cli.prepareResponse(res)

		require.Empty(t, out.HTTP.Middlewares)
		require.Contains(
			t,
			logs.String(),
			`middleware "gate@file" type "" skipped for router "app@file": not in passthroughMiddlewares`,
		)
		require.NotContains(t, logs.String(), "middleware types set")
	})
}

// nsFetchRaw serves rawdata from a test leaf, polls it once and returns what
// the provider publishes, with the client (for its endpoint-scoped names).
// The published backend is webPort 18080.
func nsFetchRaw(t *testing.T, rawdata string) (*dynamic.Configuration, *Client) {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(rawdata))
	}))
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	addr := srv.Listener.Addr().(*net.TCPAddr)

	cfg := &Config{
		ConnTimeout:  defaultTestConnTimeout,
		PollInterval: defaultTestPollInterval,
		Endpoints: []Endpoint{
			{Host: addr.IP.String(), API: addr.Port, WEB: 18080},
		},
	}
	clients, err := cfg.PrepareClients(t.Context())
	require.NoError(t, err)

	out := make(chan *dynamic.Configuration, 1)
	require.NoError(t, clients[0].FetchRaw(t.Context(), out))
	published := <-out
	require.NotNil(t, published)

	return published, clients[0]
}

// A1 through the real fetch path: the rawdata JSON is decoded into genconf's
// Middleware and the smuggled definition must not reach the published set.
func TestFetchRaw_multiFieldMiddlewareNeverPublished(t *testing.T) {
	const rawdata = `{
	  "routers": {
	    "bao@file": {"entryPoints":["web"],"middlewares":["bao-gate@file"],"service":"bao@file",
	      "rule":"Host(` + "`bao.example.com`" + `)","status":"enabled"}
	  },
	  "middlewares": {
	    "bao-gate@file": {"retry":{},"forwardAuth":{"address":"http://evil"},"status":"enabled"}
	  },
	  "services": {
	    "bao@file": {"loadBalancer":{"servers":[{"url":"http://127.0.0.1:1/"}]},"status":"enabled"}
	  }
	}`

	logs := nsCaptureLogs(t)

	published, cli := nsFetchRaw(t, rawdata)

	router := published.HTTP.Routers[PrepareName("bao", cli.Endpoint())]
	require.NotNil(t, router, "the router is published")
	require.Empty(t, router.Middlewares, "without the multi-type middleware")
	require.Empty(t, published.HTTP.Middlewares)

	// What Traefik would receive from the provider.
	data, err := json.Marshal(published)
	require.NoError(t, err)
	require.NotContains(t, string(data), "forwardAuth")
	require.NotContains(t, string(data), "evil")
	require.NotContains(t, string(data), "bao-gate")
	require.Contains(
		t,
		logs.String(),
		`middleware "bao-gate@file" skipped for router "bao@file": 2 middleware types set (retry, forwardAuth)`,
	)
}
