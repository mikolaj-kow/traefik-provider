package internal

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"
)

// TestPrepareResponse_passthrough covers N1: router attributes that are valid
// on the destination (priority, entry points, middlewares) must survive the
// transformation. Middlewares are copied together with their definitions and
// referenced by bare name, otherwise Traefik would disable the router.
func TestPrepareResponse_passthrough(t *testing.T) {
	res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers: map[string]*dynamic.Router{
			"app@docker": {
				Service:     "app@docker",
				Rule:        "Host(`app.example.com`)",
				Priority:    137,
				EntryPoints: []string{"web", "transit"},
				Middlewares: []string{
					"compress@file",
					"foreign@docker", // defined by another provider: skip
					"internal@internal",
					"compress@docker", // duplicate bare name: skip
				},
			},
		},
		Services: map[string]*dynamic.Service{
			"app@docker": {LoadBalancer: &dynamic.ServersLoadBalancer{}},
		},
		Middlewares: map[string]*dynamic.Middleware{
			"compress@file":   {Compress: &dynamic.Compress{}},
			"compress@docker": {Compress: &dynamic.Compress{}},
			"internal@internal": {
				BasicAuth: &dynamic.BasicAuth{Users: []string{"secret"}},
			},
		},
	}}

	cli := &Client{endpoint: Endpoint{Host: "127.0.0.1", API: 8080, WEB: 80}}
	out := cli.prepareResponse(res)
	require.NotNil(t, out.HTTP)

	name := PrepareName("app", cli.Endpoint())
	mw := PrepareName("compress", cli.Endpoint())
	router := out.HTTP.Routers[name]
	require.NotNil(t, router)
	require.Equal(t, 137, router.Priority)
	require.Equal(t, []string{"web", "transit"}, router.EntryPoints)
	require.Equal(t, []string{mw}, router.Middlewares)

	require.NotNil(t, out.HTTP.Middlewares[mw])
	require.NotNil(t, out.HTTP.Middlewares[mw].Compress)
	require.NotContains(t, out.HTTP.Middlewares, "internal")
	require.NotContains(t, out.HTTP.Middlewares, "foreign")
}

// TestPrepareResponse_passthroughWithResolver checks that pass-through
// middlewares coexist with the plugin's own https redirect.
func TestPrepareResponse_passthroughWithResolver(t *testing.T) {
	resolver := "letsencrypt"
	res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers: map[string]*dynamic.Router{
			"app@docker": {
				Service:     "app@docker",
				Rule:        "Host(`app.example.com`)",
				Priority:    7,
				EntryPoints: []string{"web"},
				Middlewares: []string{"compress@file"},
			},
		},
		Services: map[string]*dynamic.Service{
			"app@docker": {LoadBalancer: &dynamic.ServersLoadBalancer{}},
		},
		Middlewares: map[string]*dynamic.Middleware{
			"compress@file": {Compress: &dynamic.Compress{}},
		},
	}}

	cli := &Client{
		endpoint: Endpoint{Host: "127.0.0.1", API: 8080, WEB: 80},
		resolver: &resolver,
	}
	out := cli.prepareResponse(res)
	require.NotNil(t, out.HTTP)

	name := PrepareName("app", cli.Endpoint())
	mw := PrepareName("compress", cli.Endpoint())
	redirect := PrepareName("http2https", cli.Endpoint())
	require.Equal(t, []string{mw, redirect}, out.HTTP.Routers[name].Middlewares)
	require.Equal(t, 7, out.HTTP.Routers[name].Priority)

	secure := out.HTTP.Routers[name+"-secure"]
	require.NotNil(t, secure)
	require.Equal(t, []string{mw}, secure.Middlewares)
	require.Equal(t, 7, secure.Priority)
	require.Equal(t, resolver, secure.TLS.CertResolver)
	require.NotNil(t, out.HTTP.Middlewares[redirect])
}
