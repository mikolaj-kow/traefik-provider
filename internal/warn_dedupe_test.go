package internal

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"
)

// wdFixture builds a leaf snapshot: one publishable router plus, optionally,
// an API-style router whose declared service does not exist -- the shape that
// warns once per appearance (serviceType "missing").
func wdFixture(withMissingServiceRouter bool) *dynamic.Configuration {
	res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers: map[string]*dynamic.Router{
			"app@file": {Service: "app@file", Rule: "Host(`app.example.com`)"},
		},
		Services: map[string]*dynamic.Service{
			"app@file": {LoadBalancer: &dynamic.ServersLoadBalancer{}},
		},
		Middlewares: make(map[string]*dynamic.Middleware),
	}}
	if withMissingServiceRouter {
		res.HTTP.Routers["api-rawdata@file"] = &dynamic.Router{
			Service: "api-rawdata@file",
			Rule:    "PathPrefix(`/api`)",
		}
	}

	return res
}

const wdAPIRouterSkip = `router "api-rawdata@file" skipped: service "api-rawdata@file" type "missing"`

func TestWarnDedupe_routerSkipLogsOncePerAppearance(t *testing.T) {
	capture := nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)

	// The first poll warns; an identical second poll stays silent.
	cli.prepareResponseWithStats(wdFixture(true), nil)
	cli.prepareResponseWithStats(wdFixture(true), nil)
	first := capture.String()
	require.Equal(
		t,
		1,
		strings.Count(first, wdAPIRouterSkip),
		"pierwszy poll ostrzega raz, identyczny drugi milczy:\n%s",
		first,
	)

	// The router disappears (prune forgets the key) and comes back: the
	// warning must re-arm instead of staying silenced forever.
	cli.prepareResponseWithStats(wdFixture(false), nil)
	cli.prepareResponseWithStats(wdFixture(true), nil)
	require.Equal(
		t,
		2,
		strings.Count(capture.String(), `router "api-rawdata@file" skipped`),
		"po zniknieciu i powrocie routera ostrzezenie musi sie odnowic:\n%s",
		capture.String(),
	)
}

func TestWarnDedupe_countsStayPerPoll(t *testing.T) {
	nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)

	stats := PollStats{}
	cli.prepareResponseWithStats(wdFixture(true), &stats)
	cli.prepareResponseWithStats(wdFixture(true), &stats)

	require.Equal(
		t,
		2,
		stats.Skipped["missing service"],
		"dedupe nie zmienia licznikow pominiec w linii statusu",
	)
	require.Equal(t, 1, stats.Published, "app@file publikowany w kazdym pollu")
}

func TestWarnDedupe_middlewareSkipLogsOncePerAppearance(t *testing.T) {
	capture := nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)

	res := nsSource("forward-auth@file")
	res.HTTP.Middlewares["forward-auth@file"] = &dynamic.Middleware{
		ForwardAuth: &dynamic.ForwardAuth{},
	}

	cli.prepareResponseWithStats(res, nil)
	out := cli.prepareResponseWithStats(res, nil)

	require.Equal(
		t,
		1,
		strings.Count(capture.String(), `type "forwardAuth" skipped for router`),
		"pomijany middleware ostrzega raz, nie co poll:\n%s",
		capture.String(),
	)
	require.Empty(
		t,
		out.HTTP.Routers["app-127_0_0_1__8080"].Middlewares,
		"router zostaje bez pominietych middleware'ow",
	)
}

func TestWarnDedupe_collisionLogsOncePerAppearance(t *testing.T) {
	capture := nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)

	res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers: map[string]*dynamic.Router{
			"app@file":   {Service: "app@file", Rule: "Host(`a.example.com`)"},
			"app@docker": {Service: "app@docker", Rule: "Host(`b.example.com`)"},
		},
		Services: map[string]*dynamic.Service{
			"app@file":   {LoadBalancer: &dynamic.ServersLoadBalancer{}},
			"app@docker": {LoadBalancer: &dynamic.ServersLoadBalancer{}},
		},
		Middlewares: make(map[string]*dynamic.Middleware),
	}}

	cli.prepareResponseWithStats(res, nil)
	cli.prepareResponseWithStats(res, nil)

	require.Equal(
		t,
		1,
		strings.Count(capture.String(), "router name collision"),
		"kolizja ostrzega raz:\n%s",
		capture.String(),
	)
	require.Contains(
		t,
		capture.String(),
		`"app@docker" and "app@file"`,
		"wygrywa najmniejszy klucz zrodlowy",
	)
}

// TestWarnDedupe_internalServiceRouterStaysSilent covers the S6a router shape
// found on every fabric leaf: PathPrefix(/api) -> api@internal. It can never
// be republished (no loadBalancer), the skip is steady-state, so it must stay
// silent instead of warning on every poll.
func TestWarnDedupe_internalServiceRouterStaysSilent(t *testing.T) {
	capture := nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)

	res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers: map[string]*dynamic.Router{
			"app@file":         {Service: "app@file", Rule: "Host(`app.example.com`)"},
			"api-rawdata@file": {Service: "api@internal", Rule: "PathPrefix(`/api`)"},
		},
		Services: map[string]*dynamic.Service{
			"app@file": {LoadBalancer: &dynamic.ServersLoadBalancer{}},
		},
		Middlewares: make(map[string]*dynamic.Middleware),
	}}

	stats := PollStats{}
	for range 5 {
		out := cli.prepareResponseWithStats(res, &stats)
		require.Nil(
			t,
			out.HTTP.Routers["api-rawdata-127_0_0_1__8080"],
			"router api@internal nie moze byc publikowany",
		)
		require.NotNil(t, out.HTTP.Routers["app-127_0_0_1__8080"], "publishable router zostaje")
	}

	require.Equal(t, 5, stats.Skipped["internal service"], "cichy skip liczy sie w linii statusu")
	require.Equal(t, 1, stats.Published)
	require.NotContains(
		t,
		capture.String(),
		"api-rawdata",
		"zadnego WARN dla routerow api@internal",
	)
}
