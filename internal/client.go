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
	"sync"
	"time"

	"github.com/traefik/genconf/dynamic"
)

type Client struct {
	*http.Client

	endpoint          Endpoint
	resolver          *string
	maxResponseBytes  int
	passthrough       map[string]struct{}
	policy            *Policy
	auth              *requestAuth
	secureEntryPoints []string
	staleTimeout      time.Duration

	mu       sync.Mutex
	stats    PollStats
	lastGood *dynamic.Configuration
	goodAt   time.Time

	// warns deduplicates steady-state WARN lines (see warnDedupe) so a
	// condition that persists across polls is logged once, not per poll.
	warns warnDedupe
}

// warnDedupe keeps steady-state WARN lines from repeating on every poll. A
// condition is logged the first time it appears for the endpoint and again
// only after it disappeared from a later snapshot: a leaf that stops
// publishing a skipped router must re-arm the warning. Per-poll counts and
// reasons stay in the DEBUG status line regardless of this dedupe.
type warnDedupe struct {
	mu     sync.Mutex
	active map[string]struct{}
}

// once logs the condition unless the same key was already warned and has not
// been pruned since. warnSeen collects every key observed while building the
// current snapshot, so prune can forget the ones that disappeared.
func (w *warnDedupe) once(warnSeen map[string]struct{}, key, format string, args ...any) {
	w.mu.Lock()
	if w.active == nil {
		w.active = make(map[string]struct{})
	}
	_, dup := w.active[key]
	w.active[key] = struct{}{}
	if warnSeen != nil {
		warnSeen[key] = struct{}{}
	}
	w.mu.Unlock()

	if !dup {
		log.Printf("WARN: "+format, args...)
	}
}

// prune forgets keys that did not occur in the latest snapshot.
func (w *warnDedupe) prune(warnSeen map[string]struct{}) {
	w.mu.Lock()
	for key := range w.active {
		if _, ok := warnSeen[key]; !ok {
			delete(w.active, key)
		}
	}
	w.mu.Unlock()
}

// PollStats describes one endpoint's contribution to a poll. It deliberately
// holds only counts and fixed reason labels: router names and response data
// (which may carry secrets) never reach the status line.
type PollStats struct {
	Fresh     bool
	Stale     bool
	Failed    bool
	Published int
	Skipped   map[string]int
}

func (s *PollStats) skip(reason string) {
	if s.Skipped == nil {
		s.Skipped = make(map[string]int)
	}
	s.Skipped[reason]++
}

func (c *Client) beginPoll() {
	c.mu.Lock()
	c.stats = PollStats{Skipped: make(map[string]int)}
	c.mu.Unlock()
}

func (c *Client) finishPoll(stats PollStats) {
	c.mu.Lock()
	c.stats = stats
	c.mu.Unlock()
}

// Stats returns a copy of the last poll's counters.
func (c *Client) Stats() PollStats {
	c.mu.Lock()
	defer c.mu.Unlock()

	stats := c.stats
	if len(stats.Skipped) > 0 {
		copied := make(map[string]int, len(stats.Skipped))
		for reason, count := range stats.Skipped {
			copied[reason] = count
		}
		stats.Skipped = copied
	}

	return stats
}

// remember keeps the last policy-approved snapshot for staleTimeout. A
// snapshot rejected by the policy or obtained with a bad TLS pin never gets
// here, so it cannot be resurrected later.
func (c *Client) remember(cfg *dynamic.Configuration) {
	if c.staleTimeout <= 0 {
		return
	}

	c.mu.Lock()
	c.lastGood = cfg
	c.goodAt = time.Now()
	c.mu.Unlock()
}

// staleSnapshot serves the last good snapshot only while it is younger than
// staleTimeout. Once expired it is dropped, so routers disappear instead of
// being kept alive forever.
func (c *Client) staleSnapshot() (*dynamic.Configuration, bool) {
	if c.staleTimeout <= 0 {
		return nil, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.lastGood == nil {
		return nil, false
	}
	if time.Since(c.goodAt) >= c.staleTimeout {
		log.Printf(
			"WARN: endpoint %s stale snapshot expired after %s",
			c.Endpoint(),
			c.staleTimeout,
		)
		c.lastGood = nil

		return nil, true
	}

	return c.lastGood, false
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

// middlewareField names one type field of dynamic.Middleware and reports
// whether a definition sets it.
type middlewareField struct {
	name    string
	present bool
}

// middlewareFields lists every type field of genconf's dynamic.Middleware.
// genconf v0.5.2 models each type as a distinct field.
func middlewareFields(mw *dynamic.Middleware) []middlewareField {
	if mw == nil {
		return nil
	}

	return []middlewareField{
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
}

// middlewareType reports the policy name of a middleware definition: the
// first type field it sets.
func middlewareType(mw *dynamic.Middleware) string {
	for _, field := range middlewareFields(mw) {
		if field.present {
			return field.name
		}
	}

	return ""
}

// middlewareFieldCount reports how many type fields the definition sets.
func middlewareFieldCount(mw *dynamic.Middleware) int {
	count := 0
	for _, field := range middlewareFields(mw) {
		if field.present {
			count++
		}
	}

	return count
}

// middlewareTypesSet names every type field the definition sets, in the order
// of middlewareFields.
func middlewareTypesSet(mw *dynamic.Middleware) []string {
	var names []string
	for _, field := range middlewareFields(mw) {
		if field.present {
			names = append(names, field.name)
		}
	}

	return names
}

// middlewareCopyable reports whether copyMiddleware may copy a definition as
// it is: the definition must exist, set exactly one type field, and that type
// must be allowed. A definition is copied whole, so one checked type must be
// the only one it carries.
func middlewareCopyable(def *dynamic.Middleware, allowed map[string]struct{}) bool {
	if def == nil || middlewareFieldCount(def) != 1 {
		return false
	}

	return policyAllows(allowed, middlewareType(def))
}

// publishableRef reports whether a middleware reference may name a published
// definition: @internal references stay on the leaf, and http2https is the
// name this plugin reserves for its own redirect middleware.
func publishableRef(ref string) bool {
	if ref == "" || strings.HasSuffix(ref, "@internal") {
		return false
	}
	bare := strings.Split(ref, "@")[0]

	return bare != "" && bare != "http2https"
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

// middlewareRejected applies the checks that rule one reference out, logs the
// reason once per router and reference, and reports whether the reference
// must be skipped. The cases run in this order: a missing definition cannot
// carry types, a definition with several types is never judged by the one
// type the allow list would accept, and a name is only contested between
// definitions that could be published at all.
func middlewareRejected(
	res *dynamic.Configuration,
	ref, bare, endpoint, router string,
	allowed map[string]struct{},
	winners map[string]string,
	warns *warnDedupe,
	warnSeen map[string]struct{},
) bool {
	def := res.HTTP.Middlewares[ref]

	switch {
	case def == nil:
		warns.once(
			warnSeen,
			"mw-missing:"+router+":"+ref,
			"middleware %q skipped for router %q: not defined on the leaf",
			ref,
			router,
		)
	case middlewareFieldCount(def) > 1:
		warns.once(
			warnSeen,
			"mw-multi:"+router+":"+ref,
			"middleware %q skipped for router %q: %d middleware types set (%s), exactly one is required",
			ref,
			router,
			middlewareFieldCount(def),
			strings.Join(middlewareTypesSet(def), ", "),
		)
	case !policyAllows(allowed, middlewareType(def)):
		warns.once(
			warnSeen,
			"mw-skip:"+router+":"+ref,
			"middleware %q type %q skipped for router %q: not in passthroughMiddlewares",
			ref,
			middlewareType(def),
			router,
		)
	case winners[bare] != "" && winners[bare] != ref:
		warns.once(
			warnSeen,
			"mw-collision:"+router+":"+ref,
			"middleware name collision: source keys %q and %q map to %q; keeping %q "+
				"(smallest source key), router %q published without %q",
			winners[bare],
			ref,
			PrepareName(bare, endpoint),
			winners[bare],
			router,
			ref,
		)
	default:
		return false
	}

	return true
}

// copyMiddleware copies one source middleware under an endpoint-scoped name.
// Chain members are resolved recursively with the same policy, so allowing a
// chain never leaves references to middleware definitions that were not copied.
//
// The definition is copied as it is, so the type that got it through the
// allow list must be the only one it carries (A1): {"retry":{},"forwardAuth":
// {...}} would otherwise pass as "retry" and publish the forwardAuth with it.
// winners maps a bare name to the source key allowed to publish it on this
// endpoint (see middlewareWinners); every other source key with that name is
// skipped instead of being replaced by, or replacing, the winner.
func copyMiddleware(
	res *dynamic.Configuration,
	out *dynamic.Configuration,
	ref, endpoint, router string,
	allowed map[string]struct{},
	winners map[string]string,
	warns *warnDedupe,
	warnSeen map[string]struct{},
	visiting map[string]bool,
) (string, bool) {
	if !publishableRef(ref) {
		return "", false
	}
	bare := strings.Split(ref, "@")[0]
	if middlewareRejected(res, ref, bare, endpoint, router, allowed, winners, warns, warnSeen) {
		return "", false
	}

	def := res.HTTP.Middlewares[ref]
	typ := middlewareType(def)
	name := PrepareName(bare, endpoint)
	if out.HTTP.Middlewares[name] != nil {
		return name, true
	}
	if visiting[ref] {
		warns.once(
			warnSeen,
			"chain-cycle:"+router+":"+ref,
			"middleware chain cycle at %q for router %q",
			ref,
			router,
		)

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
				winners,
				warns,
				warnSeen,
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
		if copied, ok = copyErrors(res, def, ref, endpoint, router, warns, warnSeen); !ok {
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
	warns *warnDedupe,
	warnSeen map[string]struct{},
) (*dynamic.Middleware, bool) {
	page := *def.Errors
	if _, ok := res.HTTP.Services[page.Service]; !ok {
		warns.once(
			warnSeen,
			"errors-missing:"+router+":"+ref,
			"middleware %q errors service %q missing for router %q",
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
	winners map[string]string,
	warns *warnDedupe,
	warnSeen map[string]struct{},
) []string {
	var names []string
	seen := make(map[string]bool)
	visiting := make(map[string]bool)

	for _, ref := range refs {
		name, ok := copyMiddleware(
			res,
			out,
			ref,
			endpoint,
			router,
			allowed,
			winners,
			warns,
			warnSeen,
			visiting,
		)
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

// buildService points the published service at the leaf's web port. Every
// source server maps to that one URL, so the published load balancer carries
// one server, not N identical copies: Traefik would otherwise build N
// upstreams for the same backend and weigh the traffic across them.
func (c *Client) buildService(service *dynamic.Service) *dynamic.Service {
	servers := make([]dynamic.Server, 0, 1)
	if len(service.LoadBalancer.Servers) > 0 {
		servers = append(servers, dynamic.Server{
			URL: c.endpoint.buildURI(c.endpoint.WEB, defaultPath),
		})
	}

	return &dynamic.Service{LoadBalancer: &dynamic.ServersLoadBalancer{Servers: servers}}
}

// rejectByPolicy logs and reports whether the router must be skipped. In warn
// mode the reason is only logged and the router is still published.
func (c *Client) rejectByPolicy(
	key string,
	item *dynamic.Router,
	warnSeen map[string]struct{},
) bool {
	reason := c.policy.rejectRouter(item)
	if reason == "" {
		return false
	}

	if c.policy.mode() == policyEnforce {
		c.warns.once(
			warnSeen,
			"policy:"+key+":enforce:"+reason,
			"router %q rejected by policy: %s",
			key,
			reason,
		)

		return true
	}

	c.warns.once(
		warnSeen,
		"policy:"+key+":warn:"+reason,
		"router %q violates policy (warn mode, kept): %s",
		key,
		reason,
	)

	return false
}

func routerKeys(res *dynamic.Configuration) []string {
	keys := make([]string, 0, len(res.HTTP.Routers))
	for key := range res.HTTP.Routers {
		keys = append(keys, key)
	}

	return keys
}

// serviceType names a service that cannot be copied to this provider. Only a
// plain loadBalancer can be rewritten to point at the leaf's web port:
// weighted/failover/mirroring reference other services that are not copied.
func serviceType(service *dynamic.Service) string {
	if service == nil {
		return "missing"
	}
	switch {
	case service.Weighted != nil:
		return "weighted"
	case service.Failover != nil:
		return "failover"
	case service.Mirroring != nil:
		return "mirroring"
	case service.LoadBalancer == nil:
		return "unsupported"
	default:
		return ""
	}
}

// filterSecureEntryPoints keeps the intersection of the source router's entry
// points and the configured TLS entry points. An empty source means "all", as
// in Traefik itself; an empty allow list means "no restriction" (old
// behaviour), handled by the caller.
func filterSecureEntryPoints(source, allowed []string) []string {
	if len(allowed) == 0 {
		return nil
	}
	if len(source) == 0 {
		return append([]string(nil), allowed...)
	}

	out := make([]string, 0, len(source))
	for _, point := range source {
		for _, want := range allowed {
			if point == want {
				out = append(out, point)

				break
			}
		}
	}

	return out
}

// routerCopy is a router that passed every publication check and is copied
// under name.
type routerCopy struct {
	key  string
	item *dynamic.Router
	name string
}

// middlewareWinners resolves, for every bare middleware name used by the
// routers about to be copied, the one source key allowed to publish it on
// this endpoint. Endpoint-scoped names drop the provider suffix, so foo@file
// and foo@docker would both publish as foo-<endpoint>; before this resolution
// whichever reference was copied first won, silently, and a router could run
// the other provider's definition. Only definitions that could be published
// at all compete (middlewareCopyable) and only those reachable from the
// selected routers, directly or through copyable chains; an unused definition
// takes nothing away. Among the competitors the smallest source key wins,
// the same rule as for router names.
//
// Chains are settled first (N1): the chain competition runs over every
// copyable chain a selected router can reach, and only then do the members
// of the WINNING chains enter the competition for the remaining names. A
// chain that loses its own name must not lend its members a vote:
// chain@file=[allow@docker] losing "chain" to chain@docker would otherwise
// put allow@docker into the pool and take the published "allow" name away
// from the allow@file a router references directly.
func middlewareWinners(
	res *dynamic.Configuration,
	selected []routerCopy,
	allowed map[string]struct{},
) map[string]string {
	// Phase 1: every copyable chain reachable from the selected routers,
	// directly or through other copyable chains, competes for its bare name.
	chains := reachableChains(res, selected, allowed)
	chainRefs := make([]string, 0, len(chains))
	for ref := range chains {
		chainRefs = append(chainRefs, ref)
	}
	chainWinners := smallestKeyWinners(chainRefs)

	// Phase 2: the refs that may compete for a published name: the direct
	// references of the selected routers, then members of chains that won
	// their own bare name -- and of winning chains among those members, and
	// so on. The cycle guard walks the same graph as reachableChains.
	reachable := make(map[string]struct{})
	var visit func(ref string)

	visit = func(ref string) {
		if _, done := reachable[ref]; done {
			return
		}
		reachable[ref] = struct{}{}

		def := res.HTTP.Middlewares[ref]
		if !middlewareCopyable(def, allowed) || def.Chain == nil {
			return
		}
		if chainWinners[strings.Split(ref, "@")[0]] != ref {
			return // a losing chain lends its members no vote (N1)
		}
		for _, member := range def.Chain.Middlewares {
			visit(member)
		}
	}
	for _, sel := range selected {
		for _, ref := range sel.item.Middlewares {
			visit(ref)
		}
	}

	candidates := make([]string, 0, len(reachable))
	for ref := range reachable {
		if publishableRef(ref) && middlewareCopyable(res.HTTP.Middlewares[ref], allowed) {
			candidates = append(candidates, ref)
		}
	}

	return smallestKeyWinners(candidates)
}

// reachableChains collects every copyable chain the selected routers can
// reach, directly or through other copyable chains, guarding against cycles.
func reachableChains(
	res *dynamic.Configuration,
	selected []routerCopy,
	allowed map[string]struct{},
) map[string]struct{} {
	chains := make(map[string]struct{})
	var findChains func(ref string)

	findChains = func(ref string) {
		if _, done := chains[ref]; done {
			return
		}

		def := res.HTTP.Middlewares[ref]
		if !middlewareCopyable(def, allowed) || def.Chain == nil {
			return
		}
		chains[ref] = struct{}{}
		for _, member := range def.Chain.Middlewares {
			findChains(member)
		}
	}
	for _, sel := range selected {
		for _, ref := range sel.item.Middlewares {
			findChains(ref)
		}
	}

	return chains
}

// smallestKeyWinners maps every bare name to the smallest source key among
// refs, the same rule as for router names. The slice is sorted in place.
func smallestKeyWinners(refs []string) map[string]string {
	sort.Strings(refs)

	winners := make(map[string]string, len(refs))
	for _, ref := range refs {
		bare := strings.Split(ref, "@")[0]
		if _, taken := winners[bare]; !taken {
			winners[bare] = ref
		}
	}

	return winners
}

func (c *Client) prepareResponse(res *dynamic.Configuration) *dynamic.Configuration {
	return c.prepareResponseWithStats(res, nil)
}

func (c *Client) prepareResponseWithStats(
	res *dynamic.Configuration,
	stats *PollStats,
) *dynamic.Configuration {
	var output dynamic.Configuration
	if res == nil || res.HTTP == nil {
		return &output
	}

	endpoint := c.Endpoint()
	allowed := c.middlewareTypes()
	redirectName := PrepareName("http2https", endpoint)
	warnSeen := make(map[string]struct{})
	keys := routerKeys(res)
	sort.Strings(keys)

	// First pass: decide which routers are published and under which name.
	// Router names are settled here, before anything is copied.
	winners := make(map[string]string, len(keys))
	selected := make([]routerCopy, 0, len(keys))
	for _, key := range keys {
		item := res.HTTP.Routers[key]
		if item == nil || strings.HasSuffix(key, "@internal") {
			continue
		}

		name := PrepareName(strings.Split(key, "@")[0], endpoint)
		if winner, ok := winners[name]; ok {
			c.warns.once(
				warnSeen,
				"collision:"+name+":"+winner+":"+key,
				"router name collision: source keys %q and %q map to %q; keeping %q (smallest source key)",
				winner,
				key,
				name,
				winner,
			)
			if stats != nil {
				stats.skip("name collision")
			}

			continue
		}
		winners[name] = key

		if c.skipRouter(res, key, item, warnSeen, stats) {
			continue
		}
		selected = append(selected, routerCopy{key: key, item: item, name: name})
	}

	// Second pass: copy. Middleware names are resolved for the whole set
	// first, so a collision between two source middlewares never depends on
	// which router is copied first.
	mwWinners := middlewareWinners(res, selected, allowed)
	for _, sel := range selected {
		c.copyRouter(
			res,
			&output,
			sel.key,
			sel.item,
			sel.name,
			endpoint,
			redirectName,
			allowed,
			mwWinners,
			warnSeen,
		)
	}

	// End of this poll's snapshot: forget warnings for conditions that are
	// gone, so a condition that returns warns again.
	c.warns.prune(warnSeen)

	if stats != nil && output.HTTP != nil {
		stats.Published = len(output.HTTP.Routers)
	}

	return &output
}

// skipRouter applies the publication checks that reject a whole router and
// reports whether it must be skipped. The warnings and skip counters of these
// checks belong to the first pass, so nothing is counted or logged twice.
func (c *Client) skipRouter(
	res *dynamic.Configuration,
	key string,
	item *dynamic.Router,
	warnSeen map[string]struct{},
	stats *PollStats,
) bool {
	if c.rejectByPolicy(key, item, warnSeen) {
		if stats != nil {
			stats.skip("policy")
		}

		return true
	}

	// A router whose declared service is leaf-local (@internal: the poll
	// path api@internal, plus noop@internal and ping@internal) has no
	// loadBalancer to copy and can never be republished here. The skip is
	// correct and steady-state on every leaf, so it stays silent: only the
	// DEBUG status line counts it. Warning about it would repeat on every
	// leaf on every poll.
	if strings.HasSuffix(item.Service, "@internal") {
		if stats != nil {
			stats.skip("internal service")
		}

		return true
	}

	service := res.HTTP.Services[key]
	// genconf services may be weighted/mirroring/failover with no loadBalancer
	// at all. Dereferencing it unconditionally panicked the whole Traefik
	// process on such a router.
	if typ := serviceType(service); typ != "" {
		c.warns.once(
			warnSeen,
			"router-skip:"+key+":"+typ,
			"router %q skipped: service %q type %q cannot be copied to this provider",
			key,
			key,
			typ,
		)
		if stats != nil {
			stats.skip(typ + " service")
		}

		return true
	}

	return false
}

// copyRouter copies one selected router, with its service, middleware chain
// and optional -secure twin, into output. Every publication check has
// already run (skipRouter).
func (c *Client) copyRouter(
	res, output *dynamic.Configuration,
	key string,
	item *dynamic.Router,
	name, endpoint, redirectName string,
	allowed map[string]struct{},
	mwWinners map[string]string,
	warnSeen map[string]struct{},
) {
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
	//
	// The plain router keeps ALL source entry points, including a secure one.
	// With secureEntryPoints that means the same rule/priority exists twice on
	// that entry point (plain + -secure); this is deliberate: restricting the
	// plain router would change existing installations and S2 already lets an
	// operator restrict entry points explicitly.
	router := &dynamic.Router{
		Service:     name,
		Rule:        item.Rule,
		Priority:    item.Priority,
		EntryPoints: append([]string(nil), item.EntryPoints...),
	}
	passed := passMiddlewares(
		res,
		output,
		item.Middlewares,
		endpoint,
		key,
		allowed,
		mwWinners,
		&c.warns,
		warnSeen,
	)
	if len(passed) > 0 {
		router.Middlewares = append(router.Middlewares, passed...)
	}
	output.HTTP.Routers[name] = router
	output.HTTP.Services[name] = c.buildService(res.HTTP.Services[key])

	c.addSecureTwin(output, item, router, name, redirectName, passed)
}

// addSecureTwin appends the http2https redirect to the plain router and
// publishes its TLS-terminating twin, if any. The twin runs in one of two
// TLS modes (S6b): with a configured resolver it carries tls.certResolver;
// with secureEntryPoints but no (or an empty) resolver it leaves tls unset
// so it inherits the TLS of its entry point (entryPoint-level http.tls plus
// the default certificate store, no ACME). Without secureEntryPoints a
// missing resolver means no twin at all, as before.
func (c *Client) addSecureTwin(
	output *dynamic.Configuration,
	item, router *dynamic.Router,
	name, redirectName string,
	passed []string,
) {
	securePoints := filterSecureEntryPoints(item.EntryPoints, c.secureEntryPoints)
	secureAllowed := len(c.secureEntryPoints) == 0 || len(securePoints) > 0
	// An empty tlsResolver is treated exactly like an absent one, so
	// tlsResolver: "" can no longer produce a -secure twin with a broken
	// empty certResolver name.
	hasResolver := c.resolver != nil && *c.resolver != ""
	if !secureAllowed || (!hasResolver && len(c.secureEntryPoints) == 0) {
		return
	}

	router.Middlewares = append(router.Middlewares, redirectName)
	secure := &dynamic.Router{
		Service:  name,
		Rule:     item.Rule,
		Priority: item.Priority,
	}
	if hasResolver {
		secure.TLS = &dynamic.RouterTLSConfig{CertResolver: *c.resolver}
	}
	if len(c.secureEntryPoints) > 0 {
		secure.EntryPoints = securePoints
	}
	if len(passed) > 0 {
		secure.Middlewares = append(secure.Middlewares, passed...)
	}
	output.HTTP.Routers[name+"-secure"] = secure
	output.HTTP.Middlewares[redirectName] = &dynamic.Middleware{
		RedirectScheme: &dynamic.RedirectScheme{Scheme: "https", Permanent: true},
	}
}

func (c *Client) FetchRaw(ctx context.Context, out chan<- *dynamic.Configuration) error {
	c.beginPoll()

	res, err := c.httpCall(ctx)
	if err != nil {
		err = fmt.Errorf("(client:%q): %w", c.Endpoint(), err)
	} else if res == nil || res.HTTP == nil || len(res.HTTP.Routers) == 0 || len(res.HTTP.Services) == 0 {
		// An empty rawdata is a valid answer, not an outage: it must not be
		// papered over with a stale snapshot.
		c.finishPoll(PollStats{Fresh: true})
		c.emit(ctx, out, nil)

		return fmt.Errorf("(client:%q): %w", c.Endpoint(), ErrEmptyResponse)
	} else if sizeErr := c.policy.snapshotRejected(c.Endpoint(), res, &c.warns); sizeErr != nil {
		// N3: the WARN went out through the endpoint's dedupe and is pruned
		// by the next accepted snapshot, which re-arms it.
		err = fmt.Errorf("(client:%q): %w", c.Endpoint(), sizeErr)
	} else {
		stats := PollStats{Fresh: true}
		cfg := c.prepareResponseWithStats(res, &stats)
		c.finishPoll(stats)
		c.remember(cfg)
		c.emit(ctx, out, cfg)

		return nil
	}

	// Only real failures (transport, status, size, decode, policy) may use the
	// last good snapshot. It was already policy-approved when it was stored,
	// and it is discarded for good once staleTimeout has elapsed.
	if cfg, _ := c.staleSnapshot(); cfg != nil {
		stale := PollStats{Stale: true}
		if cfg.HTTP != nil {
			stale.Published = len(cfg.HTTP.Routers)
		}
		c.finishPoll(stale)
		c.emit(ctx, out, cfg)

		return nil
	}

	c.finishPoll(PollStats{Failed: true})
	c.emit(ctx, out, nil)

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
