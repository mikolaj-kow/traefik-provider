package internal

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"
)

func servers(n int) []dynamic.Server {
	list := make([]dynamic.Server, 0, n)
	for i := range n {
		list = append(list, dynamic.Server{URL: "http://10.0.0." + string(rune('1'+i)) + ":80"})
	}

	return list
}

// A3: every source server is rewritten to the same URL (the leaf's webPort),
// so the published load balancer used to carry N identical servers, and
// Traefik built N upstreams for one backend.
func TestBuildService_publishesOneServer(t *testing.T) {
	cli := nsClient("127.0.0.1", 8080)

	out := cli.buildService(&dynamic.Service{
		LoadBalancer: &dynamic.ServersLoadBalancer{Servers: servers(3)},
	})

	require.Len(t, out.LoadBalancer.Servers, 1, "one backend, one server")
	require.Equal(t, "http://127.0.0.1:80/", out.LoadBalancer.Servers[0].URL)

	t.Run("negative controls", func(t *testing.T) {
		// A single source server is unchanged.
		one := cli.buildService(&dynamic.Service{
			LoadBalancer: &dynamic.ServersLoadBalancer{Servers: servers(1)},
		})
		require.Equal(t, []dynamic.Server{{URL: "http://127.0.0.1:80/"}}, one.LoadBalancer.Servers)

		// A load balancer without servers stays empty, as before.
		none := cli.buildService(&dynamic.Service{LoadBalancer: &dynamic.ServersLoadBalancer{}})
		require.Empty(t, none.LoadBalancer.Servers)
		require.NotNil(t, none.LoadBalancer.Servers)

		// The web port, not the API port, is the published backend.
		other := nsClient("127.0.0.1", 8080)
		other.endpoint.WEB = 18080
		require.Equal(
			t,
			"http://127.0.0.1:18080/",
			other.buildService(&dynamic.Service{
				LoadBalancer: &dynamic.ServersLoadBalancer{Servers: servers(5)},
			}).LoadBalancer.Servers[0].URL,
		)
	})
}

// A3 through the fetch path: the JSON Traefik receives from the provider
// lists the backend once.
func TestFetchRaw_publishesOneServerPerService(t *testing.T) {
	const rawdata = `{
	  "routers": {
	    "app@file": {"entryPoints":["web"],"service":"app@file",
	      "rule":"Host(` + "`app.example.com`" + `)","status":"enabled"}
	  },
	  "services": {
	    "app@file": {"loadBalancer":{"servers":[
	      {"url":"http://10.0.0.1:80"},{"url":"http://10.0.0.2:80"},{"url":"http://10.0.0.3:80"}
	    ]}}
	  }
	}`

	published, cli := nsFetchRaw(t, rawdata)
	name := PrepareName("app", cli.Endpoint())
	service := published.HTTP.Services[name]

	require.NotNil(t, service)
	require.Len(t, service.LoadBalancer.Servers, 1)
	require.Equal(t, "http://127.0.0.1:18080/", service.LoadBalancer.Servers[0].URL)

	data, err := json.Marshal(service.LoadBalancer.Servers)
	require.NoError(t, err)
	require.JSONEq(t, `[{"url":"http://127.0.0.1:18080/"}]`, string(data))
}
