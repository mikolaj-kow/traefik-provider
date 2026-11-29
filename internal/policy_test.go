package internal

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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
		{name: "host not allowed", rule: "Host(`sso.smartloft.eu`)", reason: "is not allowed"},
		{name: "rule not understood", rule: "PathPrefix(`/x`)", reason: "no positive Host"},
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

func TestPolicy_maxRoutersDefault(t *testing.T) {
	requireHost := true
	pol := &Policy{Mode: policyEnforce, RequireHost: &requireHost}

	require.Equal(t, DefaultMaxRouters, pol.maxRouters())
	require.NoError(t, pol.snapshotRejected("leaf", &dynamic.Configuration{}))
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
