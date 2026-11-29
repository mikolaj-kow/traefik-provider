package internal

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"
)

// TestPrepareResponse_withoutLoadBalancer guards against the crash on genconf
// services that are weighted/mirroring/failover and therefore have no
// loadBalancer field at all. Previously this dereference panicked the whole
// Traefik process.
func TestPrepareResponse_withoutLoadBalancer(t *testing.T) {
	res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers: map[string]*dynamic.Router{
			"foo@docker": {Service: "foo@docker", Rule: "Host(`foo`)"},
		},
		Services: map[string]*dynamic.Service{
			"foo@docker": {Weighted: &dynamic.WeightedRoundRobin{}},
		},
	}}

	cli := &Client{endpoint: Endpoint{Host: "127.0.0.1", API: 8080, WEB: 80}}

	require.NotPanics(t, func() {
		out := cli.prepareResponse(res)
		require.Nil(t, out.HTTP)
	})
}

func TestPrepareResponse_nilResponse(t *testing.T) {
	cli := &Client{endpoint: Endpoint{Host: "127.0.0.1", API: 8080, WEB: 80}}

	require.NotPanics(t, func() {
		require.Nil(t, cli.prepareResponse(nil).HTTP)
		require.Nil(t, cli.prepareResponse(&dynamic.Configuration{}).HTTP)
	})
}
