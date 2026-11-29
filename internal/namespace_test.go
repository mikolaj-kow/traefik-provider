package internal

import (
	"bytes"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"
)

// logCapture keeps log.Writer() reads race-free: httptest servers write to the
// default logger from their own goroutines while a test inspects the output.
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *logCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.buf.Write(p)
}

func (c *logCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.buf.String()
}

func nsClient(host string, api int) *Client {
	return &Client{endpoint: Endpoint{Host: host, API: api, WEB: 80}}
}

func nsSource(refs ...string) *dynamic.Configuration {
	const key = "app@file"

	return &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers: map[string]*dynamic.Router{
			key: {Service: key, Rule: "Host(`app.example.com`)", Middlewares: refs},
		},
		Services: map[string]*dynamic.Service{
			key: {LoadBalancer: &dynamic.ServersLoadBalancer{}},
		},
		Middlewares: make(map[string]*dynamic.Middleware),
	}}
}

func nsCaptureLogs(t *testing.T) *logCapture {
	t.Helper()

	out := &logCapture{}
	old := log.Writer()
	log.SetOutput(out)
	t.Cleanup(func() { log.SetOutput(old) })

	return out
}

func TestMiddlewareNamesAreEndpointScoped(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "[::1]"} {
		t.Run(host, func(t *testing.T) {
			resolver := "letsencrypt"
			cli := nsClient(host, 8080)
			cli.resolver = &resolver

			res := nsSource("lan-allowlist@file", "compress@file")
			res.HTTP.Middlewares["lan-allowlist@file"] = &dynamic.Middleware{
				IPAllowList: &dynamic.IPAllowList{SourceRange: []string{"10.0.0.0/8"}},
			}
			res.HTTP.Middlewares["compress@file"] = &dynamic.Middleware{
				Compress: &dynamic.Compress{},
			}

			out := cli.prepareResponse(res)
			endpoint := cli.Endpoint()
			name := PrepareName("app", endpoint)
			allow := PrepareName("lan-allowlist", endpoint)
			compress := PrepareName("compress", endpoint)
			redirect := PrepareName("http2https", endpoint)

			require.Equal(
				t,
				[]string{allow, compress, redirect},
				out.HTTP.Routers[name].Middlewares,
			)
			require.Contains(t, out.HTTP.Middlewares, allow)
			require.Contains(t, out.HTTP.Middlewares, compress)
			require.Contains(t, out.HTTP.Middlewares, redirect)
			require.NotNil(t, out.HTTP.Middlewares[allow].IPAllowList)

			for bare := range out.HTTP.Middlewares {
				require.NotContains(t, []string{"lan-allowlist", "compress", "http2https"}, bare)
			}
		})
	}
}

func TestMiddlewareNamesDoNotCollideAcrossEndpoints(t *testing.T) {
	res := nsSource("lan-allowlist@file")
	res.HTTP.Middlewares["lan-allowlist@file"] = &dynamic.Middleware{
		IPAllowList: &dynamic.IPAllowList{SourceRange: []string{"10.0.0.0/8"}},
	}

	first := nsClient("127.0.0.1", 8080).prepareResponse(res)
	second := nsClient("127.0.0.1", 8081).prepareResponse(res)

	firstKey := PrepareName(
		"lan-allowlist",
		(&Client{endpoint: Endpoint{Host: "127.0.0.1", API: 8080}}).Endpoint(),
	)
	secondKey := PrepareName(
		"lan-allowlist",
		(&Client{endpoint: Endpoint{Host: "127.0.0.1", API: 8081}}).Endpoint(),
	)

	require.NotEqual(t, firstKey, secondKey)
	require.Contains(t, first.HTTP.Middlewares, firstKey)
	require.Contains(t, second.HTTP.Middlewares, secondKey)
	require.NotContains(t, first.HTTP.Middlewares, secondKey)
	require.Equal(
		t,
		[]string{"10.0.0.0/8"},
		first.HTTP.Middlewares[firstKey].IPAllowList.SourceRange,
	)
}

func TestRouterCollisionUsesSmallestSourceKey(t *testing.T) {
	logs := nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)

	for range 50 {
		res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
			Routers: map[string]*dynamic.Router{
				"app@docker": {
					Service:  "app@docker",
					Rule:     "Host(`evil.example.com`)",
					Priority: 10,
				},
				"app@file": {Service: "app@file", Rule: "Host(`good.example.com`)", Priority: 20},
			},
			Services: map[string]*dynamic.Service{
				"app@docker": {LoadBalancer: &dynamic.ServersLoadBalancer{}},
				"app@file":   {LoadBalancer: &dynamic.ServersLoadBalancer{}},
			},
		}}

		out := cli.prepareResponse(res)
		require.Len(t, out.HTTP.Routers, 1)
		require.Equal(
			t,
			"Host(`evil.example.com`)",
			out.HTTP.Routers[PrepareName("app", cli.Endpoint())].Rule,
		)
	}

	require.Contains(t, logs.String(), "router name collision")
	require.Contains(t, logs.String(), "app@docker")
	require.Contains(t, logs.String(), "app@file")
	require.Contains(t, logs.String(), "smallest source key")
}

func TestMiddlewareTypePolicy(t *testing.T) {
	tests := []struct {
		name    string
		mw      *dynamic.Middleware
		allowed bool
	}{
		{
			name:    "ipAllowList",
			mw:      &dynamic.Middleware{IPAllowList: &dynamic.IPAllowList{}},
			allowed: true,
		},
		{
			name:    "ipWhiteList",
			mw:      &dynamic.Middleware{IPWhiteList: &dynamic.IPWhiteList{}},
			allowed: true,
		},
		{name: "headers", mw: &dynamic.Middleware{Headers: &dynamic.Headers{}}, allowed: true},
		{
			name:    "rateLimit",
			mw:      &dynamic.Middleware{RateLimit: &dynamic.RateLimit{}},
			allowed: true,
		},
		{
			name:    "circuitBreaker",
			mw:      &dynamic.Middleware{CircuitBreaker: &dynamic.CircuitBreaker{}},
			allowed: true,
		},
		{
			name:    "inFlightReq",
			mw:      &dynamic.Middleware{InFlightReq: &dynamic.InFlightReq{}},
			allowed: true,
		},
		{
			name:    "maxConnection",
			mw:      &dynamic.Middleware{InFlightReq: &dynamic.InFlightReq{}},
			allowed: true,
		},
		{
			name:    "buffering",
			mw:      &dynamic.Middleware{Buffering: &dynamic.Buffering{}},
			allowed: true,
		},
		{name: "compress", mw: &dynamic.Middleware{Compress: &dynamic.Compress{}}, allowed: true},
		{name: "retry", mw: &dynamic.Middleware{Retry: &dynamic.Retry{}}, allowed: true},
		{
			name:    "passTLSClientCert",
			mw:      &dynamic.Middleware{PassTLSClientCert: &dynamic.PassTLSClientCert{}},
			allowed: true,
		},
		{name: "plugin", mw: &dynamic.Middleware{Plugin: map[string]dynamic.PluginConf{"x": {}}}},
		{name: "basicAuth", mw: &dynamic.Middleware{BasicAuth: &dynamic.BasicAuth{}}},
		{name: "digestAuth", mw: &dynamic.Middleware{DigestAuth: &dynamic.DigestAuth{}}},
		{name: "forwardAuth", mw: &dynamic.Middleware{ForwardAuth: &dynamic.ForwardAuth{}}},
		{
			name: "chain",
			mw: &dynamic.Middleware{
				Chain: &dynamic.Chain{Middlewares: []string{"compress@file"}},
			},
		},
		{name: "errors", mw: &dynamic.Middleware{Errors: &dynamic.ErrorPage{Service: "app@file"}}},
		{name: "stripPrefix", mw: &dynamic.Middleware{StripPrefix: &dynamic.StripPrefix{}}},
		{
			name: "stripPrefixRegex",
			mw:   &dynamic.Middleware{StripPrefixRegex: &dynamic.StripPrefixRegex{}},
		},
		{name: "addPrefix", mw: &dynamic.Middleware{AddPrefix: &dynamic.AddPrefix{}}},
		{name: "replacePath", mw: &dynamic.Middleware{ReplacePath: &dynamic.ReplacePath{}}},
		{
			name: "replacePathRegex",
			mw:   &dynamic.Middleware{ReplacePathRegex: &dynamic.ReplacePathRegex{}},
		},
		{name: "redirectRegex", mw: &dynamic.Middleware{RedirectRegex: &dynamic.RedirectRegex{}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := nsCaptureLogs(t)
			cli := nsClient("127.0.0.1", 8080)

			res := nsSource("m@file")
			res.HTTP.Middlewares["m@file"] = tt.mw

			out := cli.prepareResponse(res)
			router := out.HTTP.Routers[PrepareName("app", cli.Endpoint())]
			require.NotNil(t, router)

			published := PrepareName("m", cli.Endpoint())
			if !tt.allowed {
				require.Empty(t, out.HTTP.Middlewares)
				require.Empty(t, router.Middlewares)
				require.Contains(t, logs.String(), fmt.Sprintf("type %q", tt.name))
				require.Contains(t, logs.String(), "m@file")

				return
			}

			require.Equal(t, []string{published}, router.Middlewares)
			require.Contains(t, out.HTTP.Middlewares, published)
		})
	}
}

func TestPassthroughOverrideAndChainResolution(t *testing.T) {
	cli := nsClient("127.0.0.1", 8080)
	allowed := make(map[string]struct{})
	for _, typ := range DefaultMiddlewareTypes() {
		allowed[typ] = struct{}{}
	}
	allowed["chain"] = struct{}{}
	allowed["forwardAuth"] = struct{}{}
	cli.passthrough = allowed

	logs := nsCaptureLogs(t)
	res := nsSource("secure@file")
	res.HTTP.Middlewares["secure@file"] = &dynamic.Middleware{
		Chain: &dynamic.Chain{Middlewares: []string{"compress@file", "auth@file", "inner@file"}},
	}
	res.HTTP.Middlewares["compress@file"] = &dynamic.Middleware{Compress: &dynamic.Compress{}}
	res.HTTP.Middlewares["auth@file"] = &dynamic.Middleware{
		ForwardAuth: &dynamic.ForwardAuth{Address: "http://leaf/auth"},
	}
	res.HTTP.Middlewares["inner@file"] = &dynamic.Middleware{
		Chain: &dynamic.Chain{Middlewares: []string{"headers@file"}},
	}
	res.HTTP.Middlewares["headers@file"] = &dynamic.Middleware{Headers: &dynamic.Headers{}}

	out := cli.prepareResponse(res)
	endpoint := cli.Endpoint()
	secure := PrepareName("secure", endpoint)

	require.Contains(t, out.HTTP.Middlewares, secure)
	require.Equal(t, []string{
		PrepareName("compress", endpoint),
		PrepareName("auth", endpoint),
		PrepareName("inner", endpoint),
	}, out.HTTP.Middlewares[secure].Chain.Middlewares)
	require.Equal(t, []string{PrepareName("headers", endpoint)},
		out.HTTP.Middlewares[PrepareName("inner", endpoint)].Chain.Middlewares)
	require.Contains(t, out.HTTP.Middlewares, PrepareName("auth", endpoint))
	require.Contains(t, out.HTTP.Middlewares, PrepareName("headers", endpoint))

	for bare := range out.HTTP.Middlewares {
		require.NotContains(t, []string{"secure", "compress", "auth", "inner", "headers"}, bare)
	}

	require.NotContains(t, logs.String(), "skipped")
}

func TestChainWithBlockedMemberDoesNotDangle(t *testing.T) {
	logs := nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)
	allowed := make(map[string]struct{})
	for _, typ := range DefaultMiddlewareTypes() {
		allowed[typ] = struct{}{}
	}
	allowed["chain"] = struct{}{}
	cli.passthrough = allowed

	res := nsSource("secure@file")
	res.HTTP.Middlewares["secure@file"] = &dynamic.Middleware{
		Chain: &dynamic.Chain{Middlewares: []string{"compress@file", "auth@file"}},
	}
	res.HTTP.Middlewares["compress@file"] = &dynamic.Middleware{Compress: &dynamic.Compress{}}
	res.HTTP.Middlewares["auth@file"] = &dynamic.Middleware{ForwardAuth: &dynamic.ForwardAuth{}}

	out := cli.prepareResponse(res)
	endpoint := cli.Endpoint()
	secure := PrepareName("secure", endpoint)

	require.Equal(
		t,
		[]string{PrepareName("compress", endpoint)},
		out.HTTP.Middlewares[secure].Chain.Middlewares,
	)
	require.NotContains(t, out.HTTP.Middlewares, PrepareName("auth", endpoint))
	require.Contains(t, logs.String(), "auth@file")
	require.Contains(t, logs.String(), "forwardAuth")

	// Without an explicit override the whole chain is skipped by default.
	blocked := nsClient("127.0.0.1", 8080).prepareResponse(res)
	require.Empty(t, blocked.HTTP.Middlewares)
	require.Contains(t, logs.String(), "secure@file")
}

func TestErrorsMiddlewareNeverDangles(t *testing.T) {
	logs := nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)

	res := nsSource("errors@file")
	res.HTTP.Middlewares["errors@file"] = &dynamic.Middleware{
		Errors: &dynamic.ErrorPage{Status: []string{"500"}, Service: "missing-service@file"},
	}

	out := cli.prepareResponse(res)
	require.Empty(t, out.HTTP.Middlewares)
	require.Contains(t, logs.String(), "errors@file")
	require.Contains(t, logs.String(), "errors")

	cli.passthrough = map[string]struct{}{"errors": {}}
	out = cli.prepareResponse(res)
	require.Empty(t, out.HTTP.Middlewares)
	require.Contains(t, logs.String(), "missing-service@file")

	res.HTTP.Middlewares["errors@file"].Errors.Service = "app@file"
	out = cli.prepareResponse(res)
	require.Equal(t, PrepareName("app", cli.Endpoint()),
		out.HTTP.Middlewares[PrepareName("errors", cli.Endpoint())].Errors.Service)
}

func TestConfig_validatePassthroughMiddlewares(t *testing.T) {
	cfg := &Config{
		ConnTimeout:  defaultTestConnTimeout,
		PollInterval: defaultTestPollInterval,
		Endpoints:    []Endpoint{{Host: "127.0.0.1", API: 8080, WEB: 80}},
	}

	require.NoError(t, cfg.Validate())
	require.Equal(t, DefaultMiddlewareTypes(), cfg.PassthroughMiddlewares)

	tests := []struct {
		name  string
		types []string
		want  string
	}{
		{name: "unknown type", types: []string{"bogus"}, want: "unknown middleware type"},
		{
			name:  "duplicate type",
			types: []string{"compress", "compress"},
			want:  "duplicate middleware type",
		},
		{name: "explicit blocked type", types: []string{"forwardAuth"}, want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := *cfg
			c.PassthroughMiddlewares = append([]string(nil), tt.types...)

			err := c.Validate()
			if tt.want == "" {
				require.NoError(t, err)
				require.Equal(t, tt.types, c.PassthroughMiddlewares)

				return
			}
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func TestMiddlewareChainCycleIsSkipped(t *testing.T) {
	logs := nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)
	allowed := make(map[string]struct{})
	for _, typ := range DefaultMiddlewareTypes() {
		allowed[typ] = struct{}{}
	}
	allowed["chain"] = struct{}{}
	cli.passthrough = allowed

	res := nsSource("a@file")
	res.HTTP.Middlewares["a@file"] = &dynamic.Middleware{
		Chain: &dynamic.Chain{Middlewares: []string{"b@file"}},
	}
	res.HTTP.Middlewares["b@file"] = &dynamic.Middleware{
		Chain: &dynamic.Chain{Middlewares: []string{"a@file"}},
	}

	out := cli.prepareResponse(res)
	require.Empty(t, out.HTTP.Middlewares)
	require.Contains(t, strings.ToLower(logs.String()), "cycle")
}
