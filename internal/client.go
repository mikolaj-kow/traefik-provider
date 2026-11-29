package internal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/traefik/genconf/dynamic"
)

type Client struct {
	*http.Client

	endpoint         Endpoint
	resolver         *string
	maxResponseBytes int
	passthrough      map[string]struct{}
	policy           *Policy
	auth             *requestAuth
}

const (
	defaultRawPath  = "/api/rawdata"
	userAgent       = "traefik-provider (github.com/mikolaj-kow/traefik-provider)"
	maxErrorSnippet = 256
)

var (
	ErrEmptyResponse    = errors.New("received empty response")
	ErrResponseTooLarge = errors.New("response body too large")
	ErrRedirectRefused  = errors.New("redirect refused")
	ErrPolicyRejected   = errors.New("snapshot rejected by policy")
)

func PrepareName(name, endpoint string) string {
	return fmt.Sprintf("%s-%s", name, strings.NewReplacer(".", "_", ":", "__").Replace(endpoint))
}

// middlewareType reports the policy name of a middleware definition. genconf
// v0.5.2 models each type as a distinct field of dynamic.Middleware.
func middlewareType(mw *dynamic.Middleware) string {
	if mw == nil {
		return ""
	}

	checks := []struct {
		name    string
		present bool
	}{
		{"ipAllowList", mw.IPAllowList != nil},
		{"ipWhiteList", mw.IPWhiteList != nil},
		{"headers", mw.Headers != nil},
		{"rateLimit", mw.RateLimit != nil},
		{"circuitBreaker", mw.CircuitBreaker != nil},
		{"inFlightReq", mw.InFlightReq != nil},
		{"buffering", mw.Buffering != nil},
		{"compress", mw.Compress != nil},
		{"retry", mw.Retry != nil},
		{"passTLSClientCert", mw.PassTLSClientCert != nil},
		{"chain", mw.Chain != nil},
		{"errors", mw.Errors != nil},
		{"stripPrefix", mw.StripPrefix != nil},
		{"stripPrefixRegex", mw.StripPrefixRegex != nil},
		{"addPrefix", mw.AddPrefix != nil},
		{"replacePath", mw.ReplacePath != nil},
		{"replacePathRegex", mw.ReplacePathRegex != nil},
		{"redirectRegex", mw.RedirectRegex != nil},
		{"redirectScheme", mw.RedirectScheme != nil},
		{"basicAuth", mw.BasicAuth != nil},
		{"digestAuth", mw.DigestAuth != nil},
		{"forwardAuth", mw.ForwardAuth != nil},
		{"plugin", mw.Plugin != nil},
		{"contentType", mw.ContentType != nil},
	}

	for _, check := range checks {
		if check.present {
			return check.name
		}
	}

	return ""
}

func policyAllows(allowed map[string]struct{}, typ string) bool {
	if _, ok := allowed[typ]; ok {
		return true
	}

	// genconf uses one struct for both inFlightReq and maxConnection.
	if typ == "inFlightReq" {
		_, ok := allowed["maxConnection"]

		return ok
	}

	return false
}

// copyMiddleware copies one source middleware under an endpoint-scoped name.
// Chain members are resolved recursively with the same policy, so allowing a
// chain never leaves references to middleware definitions that were not copied.
func copyMiddleware(
	res *dynamic.Configuration,
	out *dynamic.Configuration,
	ref, endpoint, router string,
	allowed map[string]struct{},
	visiting map[string]bool,
) (string, bool) {
	if ref == "" || strings.HasSuffix(ref, "@internal") {
		return "", false
	}

	bare := strings.Split(ref, "@")[0]
	if bare == "" || bare == "http2https" {
		return "", false
	}

	def := res.HTTP.Middlewares[ref]
	if def == nil {
		return "", false
	}

	typ := middlewareType(def)
	if !policyAllows(allowed, typ) {
		log.Printf(
			"WARN: middleware %q type %q skipped for router %q: not in passthroughMiddlewares",
			ref,
			typ,
			router,
		)

		return "", false
	}

	name := PrepareName(bare, endpoint)
	if out.HTTP.Middlewares[name] != nil {
		return name, true
	}
	if visiting[ref] {
		log.Printf("WARN: middleware chain cycle at %q for router %q", ref, router)

		return "", false
	}
	visiting[ref] = true
	defer delete(visiting, ref)

	copied := def
	switch typ {
	case "chain":
		chain := *def.Chain
		chain.Middlewares = nil
		for _, member := range def.Chain.Middlewares {
			if memberName, ok := copyMiddleware(
				res,
				out,
				member,
				endpoint,
				router,
				allowed,
				visiting,
			); ok {
				chain.Middlewares = append(chain.Middlewares, memberName)
			}
		}
		if len(chain.Middlewares) == 0 {
			return "", false
		}

		clone := *def
		clone.Chain = &chain
		copied = &clone
	case "errors":
		var ok bool
		if copied, ok = copyErrors(res, def, ref, endpoint, router); !ok {
			return "", false
		}
	}

	out.HTTP.Middlewares[name] = copied

	return name, true
}

// copyErrors rewrites the service reference of an error page so it resolves
// under this plugin instead of dangling on the destination.
func copyErrors(
	res *dynamic.Configuration,
	def *dynamic.Middleware,
	ref, endpoint, router string,
) (*dynamic.Middleware, bool) {
	page := *def.Errors
	if _, ok := res.HTTP.Services[page.Service]; !ok {
		log.Printf(
			"WARN: middleware %q errors service %q missing for router %q",
			ref,
			page.Service,
			router,
		)

		return nil, false
	}
	page.Service = PrepareName(strings.Split(page.Service, "@")[0], endpoint)

	clone := *def
	clone.Errors = &page

	return &clone, true
}

func (c *Client) middlewareTypes() map[string]struct{} {
	if len(c.passthrough) > 0 {
		return c.passthrough
	}

	allowed := make(map[string]struct{})
	for _, typ := range DefaultMiddlewareTypes() {
		allowed[typ] = struct{}{}
	}

	return allowed
}

// passMiddlewares copies allowed middleware definitions into the published
// configuration under endpoint-scoped names and rewrites every reference.
func passMiddlewares(
	res *dynamic.Configuration,
	out *dynamic.Configuration,
	refs []string,
	endpoint, router string,
	allowed map[string]struct{},
) []string {
	var names []string
	seen := make(map[string]bool)
	visiting := make(map[string]bool)

	for _, ref := range refs {
		name, ok := copyMiddleware(res, out, ref, endpoint, router, allowed, visiting)
		if !ok || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}

	return names
}

func (c *Client) Endpoint() string {
	if c == nil {
		return "empty"
	}

	return net.JoinHostPort(c.endpoint.Host, strconv.Itoa(c.endpoint.API))
}

func (c *Client) httpCall(ctx context.Context) (*dynamic.Configuration, error) {
	uri := c.endpoint.buildURI(c.endpoint.API, defaultRawPath)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, fmt.Errorf("could not prepare request for %s: %w", uri, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if c.auth != nil {
		req.Header.Set(c.auth.name, c.auth.value)
	}

	var res *http.Response
	if res, err = c.Do(req); err != nil {
		return nil, fmt.Errorf("could not make request for %s: %w", uri, err)
	}
	defer res.Body.Close() //nolint:errcheck // The body is diagnostic; a close error cannot change the response.

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d from %s", res.StatusCode, uri)
	}

	limit := c.maxResponseBytes
	if limit == 0 {
		limit = DefaultMaxResponseBytes
	}

	data, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("could not read response for %s: %w", uri, err)
	}
	if len(data) > limit {
		return nil, fmt.Errorf(
			"could not decode response for %s (%d bytes): %w",
			uri,
			len(data),
			ErrResponseTooLarge,
		)
	}

	var result dynamic.Configuration
	if err = json.NewDecoder(bytes.NewReader(data)).Decode(&result.HTTP); err != nil {
		snippet := data
		if len(snippet) > maxErrorSnippet {
			snippet = snippet[:maxErrorSnippet]
		}

		return nil, fmt.Errorf(
			"could not decode response for %s (%d bytes): %q: %w",
			uri,
			len(data),
			snippet,
			err,
		)
	}

	return &result, nil
}

func (c *Client) buildService(service *dynamic.Service) *dynamic.Service {
	servers := make([]dynamic.Server, 0, len(service.LoadBalancer.Servers))
	for range service.LoadBalancer.Servers {
		servers = append(servers, dynamic.Server{
			URL: c.endpoint.buildURI(c.endpoint.WEB, defaultPath),
		})
	}

	return &dynamic.Service{LoadBalancer: &dynamic.ServersLoadBalancer{Servers: servers}}
}

// rejectByPolicy logs and reports whether the router must be skipped. In warn
// mode the reason is only logged and the router is still published.
func (c *Client) rejectByPolicy(key string, item *dynamic.Router) bool {
	reason := c.policy.rejectRouter(item)
	if reason == "" {
		return false
	}

	if c.policy.mode() == policyEnforce {
		log.Printf("WARN: router %q rejected by policy: %s", key, reason)

		return true
	}

	log.Printf("WARN: router %q violates policy (warn mode, kept): %s", key, reason)

	return false
}

func routerKeys(res *dynamic.Configuration) []string {
	keys := make([]string, 0, len(res.HTTP.Routers))
	for key := range res.HTTP.Routers {
		keys = append(keys, key)
	}

	return keys
}

func (c *Client) prepareResponse(res *dynamic.Configuration) *dynamic.Configuration {
	endpoint := c.Endpoint()

	var output dynamic.Configuration
	if res == nil || res.HTTP == nil {
		return &output
	}

	allowed := c.middlewareTypes()
	redirectName := PrepareName("http2https", endpoint)
	keys := routerKeys(res)
	sort.Strings(keys)

	winners := make(map[string]string, len(keys))
	for _, key := range keys {
		item := res.HTTP.Routers[key]
		if item == nil || strings.HasSuffix(key, "@internal") {
			continue
		}

		name := PrepareName(strings.Split(key, "@")[0], endpoint)
		if winner, ok := winners[name]; ok {
			log.Printf(
				"WARN: router name collision: source keys %q and %q map to %q; keeping %q (smallest source key)",
				winner,
				key,
				name,
				winner,
			)

			continue
		}
		winners[name] = key

		if c.rejectByPolicy(key, item) {
			continue
		}

		service, ok := res.HTTP.Services[key]
		// genconf services may be weighted/mirroring/failover with no
		// loadBalancer at all. Dereferencing it unconditionally panicked the
		// whole Traefik process on such a router.
		if !ok || service == nil || service.LoadBalancer == nil {
			continue
		}

		if output.HTTP == nil {
			output.HTTP = &dynamic.HTTPConfiguration{
				Routers:     make(map[string]*dynamic.Router),
				Services:    make(map[string]*dynamic.Service),
				Middlewares: make(map[string]*dynamic.Middleware),
			}
		}

		// N1: keep the router attributes that are meaningful on the destination
		// too. EntryPoints and Priority are plain values; Middlewares need their
		// definitions copied as well (see passMiddlewares) or they would dangle.
		// ruleSyntax is not representable: vendored genconf v0.5.2 (latest
		// released) has no such field on dynamic.Router.
		router := &dynamic.Router{
			Service:     name,
			Rule:        item.Rule,
			Priority:    item.Priority,
			EntryPoints: append([]string(nil), item.EntryPoints...),
		}
		passed := passMiddlewares(res, &output, item.Middlewares, endpoint, key, allowed)
		if len(passed) > 0 {
			router.Middlewares = append(router.Middlewares, passed...)
		}
		output.HTTP.Routers[name] = router

		output.HTTP.Services[name] = c.buildService(service)

		if c.resolver != nil {
			router.Middlewares = append(router.Middlewares, redirectName)

			secure := &dynamic.Router{
				Service:  name,
				Rule:     item.Rule,
				Priority: item.Priority,
				TLS:      &dynamic.RouterTLSConfig{CertResolver: *c.resolver},
			}
			if len(passed) > 0 {
				secure.Middlewares = append(secure.Middlewares, passed...)
			}
			output.HTTP.Routers[name+"-secure"] = secure

			output.HTTP.Middlewares[redirectName] = &dynamic.Middleware{
				RedirectScheme: &dynamic.RedirectScheme{Scheme: "https", Permanent: true},
			}
		}
	}

	return &output
}

func (c *Client) FetchRaw(ctx context.Context, out chan<- *dynamic.Configuration) (err error) {
	var res *dynamic.Configuration
	if res, err = c.httpCall(ctx); err != nil {
		err = fmt.Errorf("(client:%q): %w", c.Endpoint(), err)
	} else if res != nil && res.HTTP != nil && len(res.HTTP.Routers) > 0 && len(res.HTTP.Services) > 0 {
		if sizeErr := c.policy.snapshotRejected(c.Endpoint(), res); sizeErr != nil {
			err = fmt.Errorf("(client:%q): %w", c.Endpoint(), sizeErr)
		} else {
			c.emit(ctx, out, c.prepareResponse(res))

			return nil
		}
	}

	c.emit(ctx, out, nil)
	if err == nil {
		err = fmt.Errorf("(client:%q): %w", c.Endpoint(), ErrEmptyResponse)
	}

	return err
}

// emit delivers cfg to out, abandoning the send once ctx is done.
//
// out is a small buffered channel drained by a single aggregator. If that
// aggregator has already stopped collecting -- for example because the poll
// deadline expired -- an unconditional send would block forever, leaking the
// goroutine and hanging the WaitGroup the poll loop waits on, which would stop
// the provider from ever polling again.
func (c *Client) emit(
	ctx context.Context,
	out chan<- *dynamic.Configuration,
	cfg *dynamic.Configuration,
) {
	// Fast path: while the aggregator still has buffer space, deliver
	// unconditionally. This keeps behaviour identical to a plain send even when
	// ctx is already cancelled or nil, which callers rely on.
	select {
	case out <- cfg:
		return
	default:
	}

	if ctx == nil {
		out <- cfg

		return
	}

	// Buffer is full: wait for the aggregator, but abandon the send if the poll
	// has already been given up on, so this goroutine cannot leak.
	select {
	case out <- cfg:
	case <-ctx.Done():
	}
}
