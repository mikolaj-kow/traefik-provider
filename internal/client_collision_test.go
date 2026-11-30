package internal

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"
)

// collisionSource builds a snapshot whose routers use middlewares that share
// a bare name across providers: endpoint-scoped names drop the provider
// suffix, so shared@file and shared@docker both publish as shared-<endpoint>.
// Router a@file is copied first (sorted keys) and references the larger
// source key, which is the case the first-copied rule used to get wrong.
func collisionSource() *dynamic.Configuration {
	return &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers: map[string]*dynamic.Router{
			"a@file": {
				Service:     "a@file",
				Rule:        "Host(`a.example.com`)",
				Middlewares: []string{"shared@file"},
			},
			"b@file": {
				Service:     "b@file",
				Rule:        "Host(`b.example.com`)",
				Middlewares: []string{"shared@docker"},
			},
		},
		Services: map[string]*dynamic.Service{
			"a@file": {LoadBalancer: &dynamic.ServersLoadBalancer{}},
			"b@file": {LoadBalancer: &dynamic.ServersLoadBalancer{}},
		},
		Middlewares: map[string]*dynamic.Middleware{
			"shared@file": {
				IPAllowList: &dynamic.IPAllowList{SourceRange: []string{"10.0.0.0/8"}},
			},
			"shared@docker": {
				IPAllowList: &dynamic.IPAllowList{SourceRange: []string{"192.168.0.0/16"}},
			},
		},
	}}
}

const mwCollisionWarn = `middleware name collision: source keys "shared@docker" and "shared@file" map to ` +
	`"shared-127_0_0_1__8080"; keeping "shared@docker" (smallest source key), ` +
	`router "a@file" published without "shared@file"`

// A6b: within one endpoint the first reference to be copied used to win the
// endpoint-scoped name without a word, so a router could run the other
// provider's definition. The smallest source key wins, as for router names.
func TestMiddleware_nameCollisionUsesSmallestSourceKey(t *testing.T) {
	logs := nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)
	endpoint := cli.Endpoint()
	published := PrepareName("shared", endpoint)

	// Repeated: the outcome must not depend on map iteration order.
	for range 50 {
		out := cli.prepareResponse(collisionSource())

		require.Contains(t, out.HTTP.Middlewares, published)
		require.Equal(
			t,
			[]string{"192.168.0.0/16"},
			out.HTTP.Middlewares[published].IPAllowList.SourceRange,
			"the smallest source key owns the published name",
		)
		// a@file references the loser: it must not be handed the winner's
		// definition, nor publish its own under the same name.
		require.Empty(t, out.HTTP.Routers[PrepareName("a", endpoint)].Middlewares,
			"the router that referenced the loser is published without it")
		require.Equal(
			t,
			[]string{published},
			out.HTTP.Routers[PrepareName("b", endpoint)].Middlewares,
		)
		require.Len(t, out.HTTP.Middlewares, 1)
	}

	require.Equal(t, 1, strings.Count(logs.String(), mwCollisionWarn), "warned once per appearance")
	require.NotContains(t, logs.String(), "10.0.0.0/8")
}

func TestMiddleware_nameCollisionNegativeControls(t *testing.T) {
	endpoint := (&Client{endpoint: Endpoint{Host: "127.0.0.1", API: 8080}}).Endpoint()
	published := PrepareName("shared", endpoint)

	// An unused definition takes nothing away from the one in use: no
	// collision can exist in what is published.
	t.Run("unused definition does not shadow", func(t *testing.T) {
		logs := nsCaptureLogs(t)
		cli := nsClient("127.0.0.1", 8080)

		res := collisionSource()
		delete(res.HTTP.Routers, "b@file")

		out := cli.prepareResponse(res)

		require.Equal(
			t,
			[]string{"10.0.0.0/8"},
			out.HTTP.Middlewares[published].IPAllowList.SourceRange,
		)
		require.Equal(
			t,
			[]string{published},
			out.HTTP.Routers[PrepareName("a", endpoint)].Middlewares,
		)
		require.NotContains(t, logs.String(), "collision")
	})

	// A definition that cannot be published (blocked type) is not a
	// competitor: it keeps its own reason and shadows nothing.
	t.Run("blocked definition is not a competitor", func(t *testing.T) {
		logs := nsCaptureLogs(t)
		cli := nsClient("127.0.0.1", 8080)

		res := collisionSource()
		res.HTTP.Middlewares["shared@docker"] = &dynamic.Middleware{
			ForwardAuth: &dynamic.ForwardAuth{Address: "http://leaf/auth"},
		}

		out := cli.prepareResponse(res)

		require.Equal(
			t,
			[]string{"10.0.0.0/8"},
			out.HTTP.Middlewares[published].IPAllowList.SourceRange,
		)
		require.Equal(
			t,
			[]string{published},
			out.HTTP.Routers[PrepareName("a", endpoint)].Middlewares,
		)
		require.Empty(t, out.HTTP.Routers[PrepareName("b", endpoint)].Middlewares)
		require.Contains(t, logs.String(), `middleware "shared@docker" type "forwardAuth" skipped`)
		require.NotContains(t, logs.String(), "collision")
	})

	// Chain members own a name just like direct references.
	t.Run("chain member collides", func(t *testing.T) {
		logs := nsCaptureLogs(t)
		cli := nsClient("127.0.0.1", 8080)
		cli.passthrough = nsAllow("chain")

		res := collisionSource()
		res.HTTP.Routers["a@file"].Middlewares = []string{"chain@file"}
		res.HTTP.Middlewares["chain@file"] = &dynamic.Middleware{
			Chain: &dynamic.Chain{Middlewares: []string{"shared@file"}},
		}

		out := cli.prepareResponse(res)

		require.Contains(t, out.HTTP.Middlewares, published)
		require.Equal(
			t,
			[]string{"192.168.0.0/16"},
			out.HTTP.Middlewares[published].IPAllowList.SourceRange,
		)
		// The chain lost its only member, so there is nothing left to copy.
		require.NotContains(t, out.HTTP.Middlewares, PrepareName("chain", endpoint))
		require.Empty(t, out.HTTP.Routers[PrepareName("a", endpoint)].Middlewares)
		require.Contains(t, logs.String(), `router "a@file" published without "shared@file"`)
	})

	// A router that is not published (unsupported service) lends its
	// references no weight.
	t.Run("skipped router lends no references", func(t *testing.T) {
		logs := nsCaptureLogs(t)
		cli := nsClient("127.0.0.1", 8080)

		res := collisionSource()
		res.HTTP.Services["b@file"] = &dynamic.Service{Weighted: &dynamic.WeightedRoundRobin{}}

		out := cli.prepareResponse(res)

		require.Equal(
			t,
			[]string{"10.0.0.0/8"},
			out.HTTP.Middlewares[published].IPAllowList.SourceRange,
		)
		require.Equal(
			t,
			[]string{published},
			out.HTTP.Routers[PrepareName("a", endpoint)].Middlewares,
		)
		require.NotContains(t, logs.String(), "collision")
	})
}

// N1: a chain that loses its own bare name must not lend its members a vote
// in the name competition. chain@file references allow@docker but loses the
// bare "chain" name to chain@docker ("@docker" sorts before "@file"); its
// member used to enter the candidate pool anyway and took the published
// "allow" name away from the allow@file that router b references directly,
// so b was published without its allowlist (WARN "keeping allow@docker").
func TestMiddleware_losingChainLendsNoMembers(t *testing.T) {
	logs := nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)
	cli.passthrough = nsAllow("chain", "compress")
	endpoint := cli.Endpoint()

	res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers: map[string]*dynamic.Router{
			"a@file": {
				Service:     "a@file",
				Rule:        "Host(`a.example.com`)",
				Middlewares: []string{"chain@file", "chain@docker"},
			},
			"b@file": {
				Service:     "b@file",
				Rule:        "Host(`b.example.com`)",
				Middlewares: []string{"allow@file"},
			},
		},
		Services: map[string]*dynamic.Service{
			"a@file": {LoadBalancer: &dynamic.ServersLoadBalancer{}},
			"b@file": {LoadBalancer: &dynamic.ServersLoadBalancer{}},
		},
		Middlewares: map[string]*dynamic.Middleware{
			// The losing chain: it carries allow@docker, but it loses the
			// bare "chain" name to chain@docker, so its member must not take
			// the published "allow" name from the allow@file that router b
			// references directly.
			"chain@file": {Chain: &dynamic.Chain{Middlewares: []string{"allow@docker"}}},
			"chain@docker": {
				Chain: &dynamic.Chain{Middlewares: []string{"compress@docker"}},
			},
			"allow@file": {IPAllowList: &dynamic.IPAllowList{
				SourceRange: []string{"10.0.0.0/8"},
			}},
			"allow@docker": {IPAllowList: &dynamic.IPAllowList{
				SourceRange: []string{"192.168.0.0/16"},
			}},
			"compress@docker": {Compress: &dynamic.Compress{}},
		},
	}}

	// Repeated: the outcome must not depend on map iteration order.
	for range 50 {
		out := cli.prepareResponse(res)

		// chain@docker owns the published "chain" name, copied with
		// remapped members.
		require.Equal(
			t,
			[]string{PrepareName("chain", endpoint)},
			out.HTTP.Routers[PrepareName("a", endpoint)].Middlewares,
			"router a is published with the winning chain@docker",
		)
		require.Equal(
			t,
			[]string{PrepareName("compress", endpoint)},
			out.HTTP.Middlewares[PrepareName("chain", endpoint)].Chain.Middlewares,
			"the chain winner is chain@docker, copied with remapped members",
		)

		// Router b keeps the allow@file it references directly: the losing
		// chain's member never entered the competition.
		require.Equal(
			t,
			[]string{PrepareName("allow", endpoint)},
			out.HTTP.Routers[PrepareName("b", endpoint)].Middlewares,
			"router b is published with its directly referenced allow@file",
		)
		require.Equal(
			t,
			[]string{"10.0.0.0/8"},
			out.HTTP.Middlewares[PrepareName("allow", endpoint)].IPAllowList.SourceRange,
		)
		require.Len(
			t,
			out.HTTP.Middlewares,
			3,
			"chain, its winning member and allow: allow@docker is never published",
		)
	}

	require.Contains(
		t,
		logs.String(),
		`middleware name collision: source keys "chain@docker" and "chain@file"`,
	)
	require.NotContains(t, logs.String(), `keeping "allow@docker"`)
	require.NotContains(t, logs.String(), "192.168.0.0/16")

	t.Run("self cycle still stopped", func(t *testing.T) {
		logs := nsCaptureLogs(t)
		cli := nsClient("127.0.0.1", 8080)
		cli.passthrough = nsAllow("chain")

		res := nsSource("chain@file")
		res.HTTP.Middlewares["chain@file"] = &dynamic.Middleware{
			Chain: &dynamic.Chain{Middlewares: []string{"chain@file"}},
		}

		out := cli.prepareResponse(res)

		require.Empty(t, out.HTTP.Middlewares)
		require.Contains(t, strings.ToLower(logs.String()), "cycle")
	})
}

// A6a: a reference to a middleware the leaf does not define was skipped as
// silently as the @internal references that are skipped on purpose.
func TestMiddleware_missingDefinitionWarns(t *testing.T) {
	logs := nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)
	const warn = `middleware "ghost@file" skipped for router "app@file": not defined on the leaf`

	res := nsSource("ghost@file", "dashboard_redirect@internal")
	// No definition for ghost@file; the @internal reference is defined but
	// stays on the leaf.

	out := cli.prepareResponse(res)
	router := out.HTTP.Routers["app-127_0_0_1__8080"]
	require.NotNil(t, router, "the router is still published")
	require.Empty(t, router.Middlewares)

	require.Equal(t, 1, strings.Count(logs.String(), warn))
	require.NotContains(t, logs.String(), "@internal", "internal references keep their silent skip")

	cli.prepareResponse(res)
	require.Equal(t, 1, strings.Count(logs.String(), warn), "warned once per appearance")

	// The condition disappears and returns: the warning re-arms.
	cli.prepareResponse(nsSource("compress@file"))
	require.Equal(t, 1, strings.Count(logs.String(), warn))
	cli.prepareResponse(res)
	require.Equal(t, 2, strings.Count(logs.String(), warn))
}

// Negative control for A6a: a defined middleware produces no such warning,
// and the router keeps it.
func TestMiddleware_definedReferenceStaysQuiet(t *testing.T) {
	logs := nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)

	res := nsSource("compress@file")
	res.HTTP.Middlewares["compress@file"] = &dynamic.Middleware{Compress: &dynamic.Compress{}}

	out := cli.prepareResponse(res)

	require.Equal(
		t,
		[]string{PrepareName("compress", cli.Endpoint())},
		out.HTTP.Routers["app-127_0_0_1__8080"].Middlewares,
	)
	require.NotContains(t, logs.String(), "not defined on the leaf")
	require.NotContains(t, logs.String(), "WARN")
}
