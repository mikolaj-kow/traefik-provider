package internal

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"
)

func policyHosts(mode string, hosts ...string) *Policy {
	requireHost := true

	return &Policy{
		Mode:         mode,
		AllowedHosts: hosts,
		RequireHost:  &requireHost,
	}
}

func TestCheckRule(t *testing.T) {
	pol := policyHosts(policyEnforce, "*.example.com", "leaf.local")

	bt := "`"
	rule := func(matcher, literal string) string {
		return matcher + "(" + bt + literal + bt + ")"
	}

	tests := []struct {
		name    string
		rule    string
		wantErr string
	}{
		{name: "wildcard subdomain", rule: rule("Host", "app.example.com")},
		{name: "exact host", rule: rule("Host", "leaf.local")},
		{
			name:    "bare suffix is not covered",
			rule:    rule("Host", "example.com"),
			wantErr: "is not allowed",
		},
		{name: "foreign host", rule: rule("Host", "sso.smartloft.eu"), wantErr: "is not allowed"},
		{name: "and", rule: rule("Host", "app.example.com") + " && " + rule("Path", "/x")},
		{
			name: "or with two hosts",
			rule: rule("Host", "app.example.com") + " || " + rule("Host", "leaf.local"),
		},
		{
			name:    "or branch without host",
			rule:    rule("Host", "app.example.com") + " || " + rule("Path", "/x"),
			wantErr: "|| branch 2 has no positive Host or HostRegexp",
		},
		{
			name:    "negated host alone",
			rule:    "!" + rule("Host", "app.example.com"),
			wantErr: "branch 1",
		},
		{
			name: "negation inside and",
			rule: rule("Host", "app.example.com") + " && !" + rule("Path", "/x"),
		},
		{
			name:    "double negation is not positive",
			rule:    "!!" + rule("Host", "app.example.com"),
			wantErr: "branch 1",
		},
		{name: "parentheses", rule: "(" + rule("Host", "app.example.com") + ")"},
		{
			name: "nested parens",
			rule: "((Host(" + bt + "app.example.com" + bt + ") && !Path(" + bt + "/x" + bt +
				")) || Host(" + bt + "leaf.local" + bt + "))",
		},
		{
			name:    "space before paren",
			rule:    "Host (" + bt + "app.example.com" + bt + ")",
			wantErr: "directly by '('",
		},
		{
			name:    "uppercase matcher",
			rule:    rule("HOST", "app.example.com"),
			wantErr: "unsupported matcher",
		},
		{name: "mixed case matcher", rule: rule("HostREgexp", "x"), wantErr: "unsupported matcher"},
		{name: "double quotes", rule: `Host("app.example.com")`, wantErr: "unexpected character"},
		{name: "unterminated string", rule: "Host(`app", wantErr: "unterminated"},
		{name: "no arguments", rule: "Host()", wantErr: "needs arguments"},
		{name: "non backtick argument", rule: "Host(app)", wantErr: "backtick strings"},
		{
			name:    "trailing garbage",
			rule:    rule("Host", "app.example.com") + " Host",
			wantErr: "unexpected token",
		},
		{name: "unknown matcher", rule: rule("Threshold", "1"), wantErr: "unsupported matcher"},
		{name: "empty rule", rule: "", wantErr: "empty rule"},
		{
			name:    "outside grammar",
			rule:    rule("Host", "app.example.com") + " §",
			wantErr: "unexpected character",
		},
		{
			name: "client ip matcher",
			rule: rule("Host", "app.example.com") + " && " + rule("ClientIP", "10.0.0.0/8"),
		},
		{
			name: "header with two args",
			rule: rule(
				"Host",
				"app.example.com",
			) + " && Header(" + bt + "X-A" + bt + ", " + bt + "1" + bt + ")",
		},
		{
			name: "host with two args",
			rule: "Host(" + bt + "app.example.com" + bt + ", " + bt + "leaf.local" + bt + ")",
		},
		{
			name: "wide whitespace",
			rule: rule("Host", "app.example.com") + "\t && \n" + rule("PathPrefix", "/x"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkRule(tt.rule, pol)
			if tt.wantErr == "" {
				require.NoError(t, err)

				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestCheckRule_HostRegexp(t *testing.T) {
	requireHost := true
	pol := &Policy{
		Mode:              policyEnforce,
		AllowedHosts:      []string{"*.example.com"},
		AllowedHostRegexp: []string{"^app[0-9]\\.example\\.com$"},
		RequireHost:       &requireHost,
	}

	require.NoError(t, checkRule("HostRegexp(`^app[0-9]\\.example\\.com$`)", pol))
	require.ErrorContains(t, checkRule("HostRegexp(`.*`)", pol), "HostRegexp")
	require.ErrorContains(t, checkRule("HostRegexp(`^a`)", pol), "not allowed")
}

func TestCheckRule_RequireHostOff(t *testing.T) {
	requireHost := false
	pol := &Policy{
		Mode:         policyEnforce,
		AllowedHosts: []string{"*.example.com"},
		RequireHost:  &requireHost,
	}

	require.NoError(t, checkRule("PathPrefix(`/x`)", pol))
	require.Error(t, checkRule("PathPrefix(`/x`)", policyHosts(policyEnforce, "*.example.com")))
}

func TestCheckRule_OffMode(t *testing.T) {
	require.NoError(
		t,
		checkRule("Host(`sso.smartloft.eu`) && PathPrefix(`/x`)", policyHosts(policyOff)),
	)
	require.NoError(t, checkRule("PathPrefix(`/x`)", nil))
}

func TestPolicy_validate(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*Policy)
		want   string
	}{
		{name: "bad mode", modify: func(p *Policy) { p.Mode = "bogus" }, want: "wrong policy mode"},
		{
			name:   "negative priority",
			modify: func(p *Policy) { p.MaxPriority = -1 },
			want:   "wrong policy maxPriority",
		},
		{
			name:   "negative routers",
			modify: func(p *Policy) { p.MaxRouters = -1 },
			want:   "wrong policy maxRouters",
		},
		{
			name:   "bad host entry",
			modify: func(p *Policy) { p.AllowedHosts = []string{"a b"} },
			want:   "invalid allowedHosts entry",
		},
		{
			name:   "host with slash",
			modify: func(p *Policy) { p.AllowedHosts = []string{"a/b"} },
			want:   "invalid allowedHosts entry",
		},
		{
			name:   "host with leading hyphen",
			modify: func(p *Policy) { p.AllowedHosts = []string{"-x"} },
			want:   "invalid allowedHosts entry",
		},
		{
			name:   "bad regexp",
			modify: func(p *Policy) { p.AllowedHostRegexp = []string{"("} },
			want:   "invalid allowedHostRegexp",
		},
		{name: "valid", modify: func(p *Policy) {
			p.Mode = policyEnforce
			p.AllowedHosts = []string{"*.example.com"}
			p.AllowedHostRegexp = []string{"^a\\.example\\.com$"}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pol := policyHosts(policyEnforce, "leaf.local")
			tt.modify(pol)

			err := ValidatePolicy(pol)
			if tt.want == "" {
				require.NoError(t, err)

				return
			}
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func TestPolicy_rejectRouter(t *testing.T) {
	pol := policyHosts(policyEnforce, "*.example.com")
	pol.MaxPriority = 100
	pol.AllowedEntryPoints = []string{"web"}

	tests := []struct {
		name   string
		rule   string
		prio   int
		ep     []string
		reason string
	}{
		{name: "passes", rule: "Host(`app.example.com`)", prio: 50, ep: []string{"web"}},
		{
			name:   "priority too high",
			rule:   "Host(`app.example.com`)",
			prio:   999,
			reason: "exceeds maxPriority",
		},
		{
			name:   "entry point not allowed",
			rule:   "Host(`app.example.com`)",
			ep:     []string{"transit"},
			reason: "entryPoints",
		},
		{
			// A2: no entryPoints means every entry point, which can never
			// satisfy an allow list.
			name:   "no entry points with an allow list",
			rule:   "Host(`app.example.com`)",
			reason: noEntryPointsReason,
		},
		{
			name:   "host not allowed",
			rule:   "Host(`sso.smartloft.eu`)",
			ep:     []string{"web"},
			reason: "is not allowed",
		},
		{
			name:   "rule not understood",
			rule:   "PathPrefix(`/x`)",
			ep:     []string{"web"},
			reason: "no positive Host",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			item := &dynamic.Router{Rule: tt.rule, Priority: tt.prio, EntryPoints: tt.ep}
			reason := pol.rejectRouter(item)
			if tt.reason == "" {
				require.Empty(t, reason)

				return
			}
			require.Contains(t, reason, tt.reason)
		})
	}
}

// A2: a router without entryPoints is served by every entry point of the
// instance hosting it, so an entry point allow list must reject it.
func TestPolicy_routerWithoutEntryPoints(t *testing.T) {
	item := &dynamic.Router{Rule: "Host(`app.example.com`)"}

	t.Run("rejected under an allow list", func(t *testing.T) {
		for _, mode := range []string{policyWarn, policyEnforce} {
			pol := policyHosts(mode, "*.example.com")
			pol.AllowedEntryPoints = []string{"web"}

			require.Equal(t, noEntryPointsReason, pol.rejectRouter(item), mode)
			require.Equal(
				t,
				noEntryPointsReason,
				pol.rejectRouter(&dynamic.Router{Rule: item.Rule, EntryPoints: []string{}}),
				"an empty list behaves like no list: %s",
				mode,
			)
		}
	})

	t.Run("negative controls keep the old answer", func(t *testing.T) {
		// No allow list: entry points stay unrestricted.
		require.Empty(t, policyHosts(policyEnforce, "*.example.com").rejectRouter(item))
		// An empty allow list is no restriction at all.
		open := policyHosts(policyEnforce, "*.example.com")
		open.AllowedEntryPoints = []string{}
		require.Empty(t, open.rejectRouter(item))
		// Policy off: nothing is filtered, allow list or not.
		off := policyHosts(policyOff, "*.example.com")
		off.AllowedEntryPoints = []string{"web"}
		require.Empty(t, off.rejectRouter(item))
		// A nil policy keeps the previous behaviour.
		var missing *Policy
		require.Empty(t, missing.rejectRouter(item))
	})

	t.Run("warn mode keeps the router and says why", func(t *testing.T) {
		logs := nsCaptureLogs(t)

		cli := nsClient("127.0.0.1", 8080)
		cli.policy = policyHosts(policyWarn, "*.example.com")
		cli.policy.AllowedEntryPoints = []string{"web"}

		res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
			Routers: map[string]*dynamic.Router{
				"open@file": {Service: "open@file", Rule: item.Rule},
			},
			Services: map[string]*dynamic.Service{
				"open@file": {LoadBalancer: &dynamic.ServersLoadBalancer{}},
			},
		}}

		out := cli.prepareResponse(res)
		require.NotNil(t, out.HTTP.Routers["open-127_0_0_1__8080"])
		require.Contains(
			t,
			logs.String(),
			`router "open@file" violates policy (warn mode, kept): `+noEntryPointsReason,
		)
	})

	t.Run("enforce drops it and keeps a router with entry points", func(t *testing.T) {
		logs := nsCaptureLogs(t)

		cli := nsClient("127.0.0.1", 8080)
		cli.policy = policyHosts(policyEnforce, "*.example.com")
		cli.policy.AllowedEntryPoints = []string{"web"}

		res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
			Routers: map[string]*dynamic.Router{
				"open@file": {Service: "open@file", Rule: item.Rule},
				"web@file":  {Service: "web@file", Rule: item.Rule, EntryPoints: []string{"web"}},
			},
			Services: map[string]*dynamic.Service{
				"open@file": {LoadBalancer: &dynamic.ServersLoadBalancer{}},
				"web@file":  {LoadBalancer: &dynamic.ServersLoadBalancer{}},
			},
		}}

		stats := PollStats{}
		out := cli.prepareResponseWithStats(res, &stats)
		require.Nil(t, out.HTTP.Routers["open-127_0_0_1__8080"])
		require.NotNil(t, out.HTTP.Routers["web-127_0_0_1__8080"], "control router survives")
		require.Equal(t, 1, stats.Skipped["policy"])
		require.Equal(t, 1, stats.Published)
		require.Contains(
			t,
			logs.String(),
			`router "open@file" rejected by policy: `+noEntryPointsReason,
		)
	})
}

// N7: Traefik gives a router without an explicit priority the length of its
// rule. Keep the effective-priority semantics pinned independently of the
// maxPriority policy checks below. A zero-length rule has zero effective
// priority here, but checkRule rejects it separately when policy is enabled.
func TestEffectivePriority(t *testing.T) {
	tests := []struct {
		name   string
		router *dynamic.Router
		want   int
	}{
		{name: "empty rule has zero priority", router: &dynamic.Router{}, want: 0},
		{
			name:   "rule length is default",
			router: &dynamic.Router{Rule: "Host(`a.example.com`)"},
			want:   len("Host(`a.example.com`)"),
		},
		{
			name:   "explicit priority overrides rule length",
			router: &dynamic.Router{Rule: strings.Repeat("x", 100), Priority: 7},
			want:   7,
		},
		{
			name:   "explicit zero uses rule length",
			router: &dynamic.Router{Rule: "abc", Priority: 0},
			want:   len("abc"),
		},
		{
			name:   "negative explicit priority is preserved",
			router: &dynamic.Router{Rule: "abc", Priority: -5},
			want:   -5,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, effectivePriority(tt.router))
		})
	}
}

// A4: Traefik gives a router without an explicit priority the length of its
// rule, so maxPriority has to be compared against that value.
func TestPolicy_maxPriorityUsesEffectivePriority(t *testing.T) {
	pol := policyHosts(policyEnforce, "*.example.com")
	pol.AllowedEntryPoints = []string{"web"}
	pol.MaxPriority = 60

	// 71 bytes: above maxPriority once the rule length is the priority.
	long := "Host(`" + strings.Repeat("sub.", 13) + "example.com`)"
	require.Greater(t, len(long), pol.MaxPriority)

	byLength := &dynamic.Router{Rule: long, EntryPoints: []string{"web"}}
	reason := pol.rejectRouter(byLength)
	require.Contains(t, reason, fmt.Sprintf("priority %d", len(long)))
	require.Contains(t, reason, "exceeds maxPriority 60")
	require.Contains(t, reason, "rule length")

	t.Run("negative controls", func(t *testing.T) {
		// The same rule with an explicit priority within the limit passes.
		require.Empty(t, pol.rejectRouter(&dynamic.Router{
			Rule: long, Priority: 10, EntryPoints: []string{"web"},
		}))
		// A short rule under the limit passes on its length alone.
		short := &dynamic.Router{Rule: "Host(`a.example.com`)", EntryPoints: []string{"web"}}
		require.Less(t, len(short.Rule), pol.MaxPriority)
		require.Empty(t, pol.rejectRouter(short))
		// An explicit priority above the limit is reported as before, with
		// no mention of the rule length.
		reason = pol.rejectRouter(&dynamic.Router{
			Rule: short.Rule, Priority: 61, EntryPoints: []string{"web"},
		})
		require.Equal(t, "priority 61 exceeds maxPriority 60", reason)
		// maxPriority 0 disables the check, whatever the rule length.
		off := policyHosts(policyEnforce, "*.example.com")
		require.Empty(t, off.rejectRouter(byLength))
		// A rule exactly at the limit is not above it.
		edge := policyHosts(policyEnforce, "*.example.com")
		edge.MaxPriority = len(long)
		require.Empty(t, edge.rejectRouter(byLength))
	})
}

// A5: entry point names come from the leaf and the reason is logged through
// %s, so they must be quoted or a newline forges a log line.
func TestPolicy_entryPointNamesAreQuoted(t *testing.T) {
	pol := policyHosts(policyEnforce, "*.example.com")
	pol.AllowedEntryPoints = []string{"web"}
	const forged = "transit\")\nWARN: forged by the leaf"

	reason := pol.rejectRouter(&dynamic.Router{
		Rule:        "Host(`app.example.com`)",
		EntryPoints: []string{forged},
	})
	require.Equal(
		t,
		fmt.Sprintf("entryPoints [%q] are not allowed", forged),
		reason,
	)
	require.NotContains(t, reason, "\nWARN", "the newline must be escaped, not printed")

	logs := nsCaptureLogs(t)
	cli := nsClient("127.0.0.1", 8080)
	cli.policy = pol

	warnSeen := map[string]struct{}{}
	require.True(t, cli.rejectByPolicy("app@file", &dynamic.Router{
		Rule:        "Host(`app.example.com`)",
		EntryPoints: []string{forged},
	}, warnSeen))
	require.Contains(t, logs.String(), `entryPoints ["transit\")\nWARN: forged by the leaf"]`)
	require.NotContains(t, logs.String(), "\nWARN: forged", "log injection through a leaf name")

	// Negative control: an ordinary name reads as before, only quoted.
	require.Equal(
		t,
		`entryPoints ["transit"] are not allowed`,
		pol.rejectRouter(&dynamic.Router{
			Rule: "Host(`app.example.com`)", EntryPoints: []string{"transit"},
		}),
	)
}

func TestPolicy_maxRoutersDefault(t *testing.T) {
	requireHost := true
	pol := &Policy{Mode: policyEnforce, RequireHost: &requireHost}

	require.Equal(t, DefaultMaxRouters, pol.maxRouters())
	require.NoError(t, pol.snapshotRejected("leaf", &dynamic.Configuration{}, nil))
}

func TestPolicy_snapshotRejection(t *testing.T) {
	var payload strings.Builder
	payload.WriteString(`{"routers":{`)
	for i := range 6 {
		if i > 0 {
			payload.WriteString(",")
		}
		fmt.Fprintf(
			&payload,
			`"r%d@file":{"entryPoints":["web"],"service":"r%d@file","rule":"Host(`+"`"+`r%d.example.com`+"`"+`)"}`,
			i,
			i,
			i,
		)
	}
	payload.WriteString(
		`},"services":{"r0@file":{"loadBalancer":{"servers":[{"url":"http://127.0.0.1:1/"}]}}}}`,
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(payload.String()))
	}))
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})

	logs := nsCaptureLogs(t)

	cfg := &Config{
		ConnTimeout:  defaultTestConnTimeout,
		PollInterval: defaultTestPollInterval,
		Policy:       policyHosts(policyEnforce, "*.example.com"),
	}
	cfg.Policy.MaxRouters = 5
	cfg.Endpoints = []Endpoint{
		{Host: "127.0.0.1", API: srv.Listener.Addr().(*net.TCPAddr).Port, WEB: 1},
	}

	clients, err := cfg.PrepareClients(t.Context())
	require.NoError(t, err)

	out := make(chan *dynamic.Configuration, 1)
	err = clients[0].FetchRaw(t.Context(), out)
	require.ErrorIs(t, err, ErrPolicyRejected)
	require.Len(t, out, 1)
	require.Nil(t, <-out)
	require.Contains(t, logs.String(), "exceed maxRouters 5")
}

// manyRoutersSnapshot builds a leaf snapshot with n publishable routers.
func manyRoutersSnapshot(n int) *dynamic.Configuration {
	res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
		Routers:  make(map[string]*dynamic.Router, n),
		Services: make(map[string]*dynamic.Service, n),
	}}
	for i := range n {
		key := fmt.Sprintf("r%03d@file", i)
		res.HTTP.Routers[key] = &dynamic.Router{
			EntryPoints: []string{"web"},
			Service:     key,
			Rule:        fmt.Sprintf("Host(`r%03d.example.com`)", i),
		}
		res.HTTP.Services[key] = &dynamic.Service{LoadBalancer: &dynamic.ServersLoadBalancer{
			Servers: []dynamic.Server{{URL: "http://127.0.0.1:1/"}},
		}}
	}

	return res
}

// A3: maxRouters bounds what one leaf can push into the hub, so it holds in
// every policy mode, including off and a missing policy block. Before the fix
// the limit was skipped whenever the mode was off, which is the default.
func TestPolicy_snapshotLimitHoldsInEveryMode(t *testing.T) {
	atLimit := manyRoutersSnapshot(DefaultMaxRouters)
	overLimit := manyRoutersSnapshot(DefaultMaxRouters + 1)

	modes := []struct {
		name   string
		policy *Policy
	}{
		{name: "no policy block", policy: nil},
		{name: "mode off", policy: &Policy{Mode: policyOff}},
		{name: "mode warn", policy: &Policy{Mode: policyWarn}},
		{name: "mode enforce", policy: &Policy{Mode: policyEnforce}},
	}
	for _, tt := range modes {
		t.Run(tt.name, func(t *testing.T) {
			logs := nsCaptureLogs(t)

			require.NoError(
				t,
				tt.policy.snapshotRejected("leaf", atLimit, nil),
				"%d routers pass",
				DefaultMaxRouters,
			)
			require.Zero(t, logs.String())

			err := tt.policy.snapshotRejected("leaf", overLimit, nil)
			require.ErrorIs(t, err, ErrPolicyRejected)
			require.Contains(
				t,
				logs.String(),
				fmt.Sprintf("endpoint leaf snapshot rejected: %d routers exceed maxRouters %d",
					DefaultMaxRouters+1, DefaultMaxRouters),
			)
		})
	}

	t.Run("configured limit applies with the mode off", func(t *testing.T) {
		off := &Policy{Mode: policyOff, MaxRouters: 5}

		require.NoError(t, off.snapshotRejected("leaf", manyRoutersSnapshot(5), nil))
		require.ErrorIs(
			t,
			off.snapshotRejected("leaf", manyRoutersSnapshot(6), nil),
			ErrPolicyRejected,
		)
	})
}

// mixedRoutersSnapshot builds a leaf snapshot with n own routers and m
// @internal routers, as every real leaf carries (api@internal, the dashboard,
// the ping entry point).
func mixedRoutersSnapshot(n, internal int) *dynamic.Configuration {
	res := manyRoutersSnapshot(n)
	for i := range internal {
		key := fmt.Sprintf("extra%02d@internal", i)
		res.HTTP.Routers[key] = &dynamic.Router{
			EntryPoints: []string{"traefik"},
			Service:     "api@internal",
			Rule:        fmt.Sprintf("PathPrefix(`/extra%02d`)", i),
		}
	}

	return res
}

// N2: the counter behind maxRouters covers only the routers the plugin would
// process. @internal routers are skipped unconditionally, so they must not
// push an honest leaf over the limit (a leaf with 496 own and just 5
// @internal routers used to lose its whole snapshot at the default limit);
// routers the policy filters still count, because they cost processing.
func TestPolicy_maxRoutersCountsNonInternalRouters(t *testing.T) {
	pol := &Policy{} // mode off, default limit

	// 496 own + 5 @internal = 501 map entries: the old total rejected this.
	require.NoError(
		t,
		pol.snapshotRejected("leaf", mixedRoutersSnapshot(496, 5), nil),
		"@internal routers must not count against the limit",
	)
	// Whatever the mix, @internal routers alone can never reject a snapshot.
	require.NoError(
		t,
		pol.snapshotRejected("leaf", mixedRoutersSnapshot(0, DefaultMaxRouters+25), nil),
	)
	// Negative control: own routers above the limit are still rejected.
	require.ErrorIs(
		t,
		pol.snapshotRejected("leaf", mixedRoutersSnapshot(DefaultMaxRouters+1, 40), nil),
		ErrPolicyRejected,
	)

	// Configured limit, both directions.
	off := &Policy{Mode: policyOff, MaxRouters: 6}
	require.NoError(t, off.snapshotRejected("leaf", mixedRoutersSnapshot(6, 40), nil))
	require.ErrorIs(
		t,
		off.snapshotRejected("leaf", mixedRoutersSnapshot(7, 40), nil),
		ErrPolicyRejected,
	)
}

// A3 at the fetch level, the exact reported case: with no policy block (mode
// off) a snapshot of 501 routers is rejected, the endpoint counts as failed
// and nothing is published; 500 routers go through.
func TestFetchRaw_maxRoutersWithPolicyOff(t *testing.T) {
	var body atomic.Pointer[[]byte]

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(*body.Load())
	}))
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	addr := srv.Listener.Addr().(*net.TCPAddr)

	logs := nsCaptureLogs(t)

	cfg := &Config{
		ConnTimeout:  defaultTestConnTimeout,
		PollInterval: defaultTestPollInterval,
		Endpoints: []Endpoint{
			{Host: addr.IP.String(), API: addr.Port, WEB: addr.Port},
		},
	}
	clients, err := cfg.PrepareClients(t.Context())
	require.NoError(t, err)
	require.Nil(t, clients[0].policy, "no policy block: mode off, the default")

	serve := func(n int) []byte {
		data, marshalErr := json.Marshal(manyRoutersSnapshot(n).HTTP)
		require.NoError(t, marshalErr)
		body.Store(&data)

		return data
	}

	over := serve(DefaultMaxRouters + 1)
	out := make(chan *dynamic.Configuration, 1)
	err = clients[0].FetchRaw(t.Context(), out)
	require.ErrorIs(t, err, ErrPolicyRejected)
	require.Len(t, out, 1)
	require.Nil(t, <-out, "a rejected snapshot publishes nothing")

	stats := clients[0].Stats()
	require.True(t, stats.Failed, "the endpoint counts as failed")
	require.False(t, stats.Fresh)
	require.False(t, stats.Stale)
	require.Zero(t, stats.Published)
	require.Contains(
		t,
		logs.String(),
		fmt.Sprintf("snapshot rejected: %d routers exceed maxRouters %d",
			DefaultMaxRouters+1, DefaultMaxRouters),
	)
	// The rejection is about the router count, not the body size.
	require.NotContains(t, logs.String(), "response body too large")
	require.Less(t, len(over), DefaultMaxResponseBytes)

	serve(DefaultMaxRouters)
	out = make(chan *dynamic.Configuration, 1)
	require.NoError(t, clients[0].FetchRaw(t.Context(), out))
	published := <-out
	require.NotNil(t, published)
	require.Len(t, published.HTTP.Routers, DefaultMaxRouters)

	stats = clients[0].Stats()
	require.True(t, stats.Fresh)
	require.False(t, stats.Failed)
	require.Equal(t, DefaultMaxRouters, stats.Published)
}

// N3: a snapshot that stays over the limit is rejected on every poll, and the
// WARN used to repeat with it. It is emitted through the endpoint's warn
// dedupe: once when the endpoint enters the rejected state, again only after
// a snapshot within the limit came back (which prunes the dedupe key).
func TestFetchRaw_snapshotRejectionWarnsOnce(t *testing.T) {
	var body atomic.Pointer[[]byte]

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(*body.Load())
	}))
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})

	logs := nsCaptureLogs(t)

	leaf := srv.Listener.Addr().(*net.TCPAddr)
	cfg := &Config{
		ConnTimeout:  defaultTestConnTimeout,
		PollInterval: defaultTestPollInterval,
		Endpoints: []Endpoint{
			{Host: leaf.IP.String(), API: leaf.Port, WEB: 1},
		},
	}
	clients, err := cfg.PrepareClients(t.Context())
	require.NoError(t, err)

	serve := func(n int) {
		data, marshalErr := json.Marshal(manyRoutersSnapshot(n).HTTP)
		require.NoError(t, marshalErr)
		body.Store(&data)
	}

	const warn = "snapshot rejected: 501 routers exceed maxRouters 500"
	reject := func() {
		serve(DefaultMaxRouters + 1)
		out := make(chan *dynamic.Configuration, 1)
		require.ErrorIs(t, clients[0].FetchRaw(t.Context(), out), ErrPolicyRejected)
		require.Len(t, out, 1)
		require.Nil(t, <-out, "a rejected snapshot publishes nothing")
	}

	reject()
	reject()
	reject()
	require.Equal(
		t,
		1,
		strings.Count(logs.String(), warn),
		"steady-state rejection warns once, not once per poll",
	)

	// A snapshot within the limit prunes the dedupe key: the next rejection
	// is a new episode and warns again, exactly once.
	serve(DefaultMaxRouters)
	out := make(chan *dynamic.Configuration, 1)
	require.NoError(t, clients[0].FetchRaw(t.Context(), out))
	require.Len(t, out, 1)
	require.NotNil(t, <-out)

	reject()
	require.Equal(t, 2, strings.Count(logs.String(), warn), "re-armed after recovery")
}

func TestPrepareClients_perEndpointPolicy(t *testing.T) {
	global := policyHosts(policyEnforce, "*.example.com")
	override := policyHosts(policyWarn, "leaf.local")

	cfg := &Config{
		ConnTimeout:  defaultTestConnTimeout,
		PollInterval: defaultTestPollInterval,
		Policy:       global,
		Endpoints: []Endpoint{
			{Host: "127.0.0.1", API: 1, WEB: 1},
			{Host: "127.0.0.2", API: 1, WEB: 1, Policy: override},
		},
	}

	clients, err := cfg.PrepareClients(t.Context())
	require.NoError(t, err)
	require.Len(t, clients, 2)
	require.NotNil(t, clients[0].policy)
	require.Equal(t, *global, *clients[0].policy)
	require.NotNil(t, clients[1].policy)
	require.Equal(t, *override, *clients[1].policy)
}

func TestPrepareResponse_policyModes(t *testing.T) {
	const badRule = "Host(`sso.smartloft.eu`)"

	tests := []struct {
		name      string
		mode      string
		published bool
	}{
		{name: "off publishes everything", mode: policyOff, published: true},
		{name: "warn publishes with a warning", mode: policyWarn, published: true},
		{name: "enforce skips", mode: policyEnforce},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := nsCaptureLogs(t)

			cli := nsClient("127.0.0.1", 8080)
			cli.policy = policyHosts(tt.mode, "*.example.com")

			res := &dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
				Routers: map[string]*dynamic.Router{
					"app@file": {Service: "app@file", Rule: badRule},
				},
				Services: map[string]*dynamic.Service{
					"app@file": {LoadBalancer: &dynamic.ServersLoadBalancer{}},
				},
			}}

			out := cli.prepareResponse(res)
			var router *dynamic.Router
			if out.HTTP != nil {
				router = out.HTTP.Routers[PrepareName("app", cli.Endpoint())]
			}
			if tt.published {
				require.NotNil(t, router)
				require.Equal(t, badRule, router.Rule)
			} else {
				require.Nil(t, router)
			}

			if tt.mode == policyOff {
				require.Zero(t, logs.String())

				return
			}
			if tt.mode == policyWarn {
				require.Contains(t, logs.String(), "violates policy (warn mode, kept)")
				require.NotContains(t, logs.String(), "rejected by policy")

				return
			}
			require.Contains(t, logs.String(), "rejected by policy")
		})
	}
}
