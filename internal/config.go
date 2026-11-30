package internal

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Endpoint struct {
	Host   string  `json:"host"    yaml:"host"    toml:"host"    mapstructure:"host"`
	API    int     `json:"apiPort" yaml:"apiPort" toml:"apiPort" mapstructure:"apiPort"`
	WEB    int     `json:"webPort" yaml:"webPort" toml:"webPort" mapstructure:"webPort"`
	TLS    *TLS    `json:"tls"     yaml:"tls"     toml:"tls"     mapstructure:"tls"`
	Auth   *Auth   `json:"auth"    yaml:"auth"    toml:"auth"    mapstructure:"auth"`
	Policy *Policy `json:"policy"  yaml:"policy"  toml:"policy"  mapstructure:"policy"`
}

//nolint:lll // The config tag pattern needs four keys on every field.
type Config struct {
	ConnTimeout            time.Duration `json:"connTimeout"            yaml:"connTimeout"            toml:"connTimeout"            mapstructure:"connTimeout"`
	PollInterval           time.Duration `json:"pollInterval"           yaml:"pollInterval"           toml:"pollInterval"           mapstructure:"pollInterval"`
	MaxResponseBytes       int           `json:"maxResponseBytes"       yaml:"maxResponseBytes"       toml:"maxResponseBytes"       mapstructure:"maxResponseBytes"`
	MaxRedirects           *int          `json:"maxRedirects"           yaml:"maxRedirects"           toml:"maxRedirects"           mapstructure:"maxRedirects"`
	PassthroughMiddlewares []string      `json:"passthroughMiddlewares" yaml:"passthroughMiddlewares" toml:"passthroughMiddlewares" mapstructure:"passthroughMiddlewares"`
	Policy                 *Policy       `json:"policy"                 yaml:"policy"                 toml:"policy"                 mapstructure:"policy"`
	TLS                    *TLS          `json:"tls"                    yaml:"tls"                    toml:"tls"                    mapstructure:"tls"`
	Auth                   *Auth         `json:"auth"                   yaml:"auth"                   toml:"auth"                   mapstructure:"auth"`
	Endpoints              []Endpoint    `json:"endpoints"              yaml:"endpoints"              toml:"endpoints"              mapstructure:"endpoints"`
	TLSResolver            *string       `json:"tlsResolver"            yaml:"tlsResolver"            toml:"tlsResolver"            mapstructure:"tlsResolver"`
	SecureEntryPoints      []string      `json:"secureEntryPoints"      yaml:"secureEntryPoints"      toml:"secureEntryPoints"      mapstructure:"secureEntryPoints"`
	StaleTimeout           time.Duration `json:"staleTimeout"           yaml:"staleTimeout"           toml:"staleTimeout"           mapstructure:"staleTimeout"`
}

const (
	defaultPath = "/"

	DefaultMaxResponseBytes = 32 << 20
	DefaultMaxRedirects     = 2
	MinResponseBytes        = 1 << 16
	MaxAllowedResponseBytes = 1 << 30
	MaxAllowedRedirects     = 10
	MaxEndpoints            = 64
	MinConnTimeout          = 100 * time.Millisecond
	MinPollInterval         = time.Second
	MaxStaleTimeout         = 24 * time.Hour

	// hostPattern accepts letters, digits, dots and hyphens, with no leading
	// or trailing hyphen and an optional trailing dot.
	hostPattern = `^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.?$`
)

// DefaultMiddlewareTypes is the safe allow list used when the operator does
// not set passthroughMiddlewares explicitly.
func DefaultMiddlewareTypes() []string {
	return []string{
		"ipAllowList", "ipWhiteList", "headers", "rateLimit", "circuitBreaker",
		"inFlightReq", "maxConnection", "buffering", "compress", "retry", "passTLSClientCert",
	}
}

// knownMiddlewareTypes covers every middleware field representable in genconf.
// Types outside the default allow list are blocked unless explicitly enabled.
func knownMiddlewareTypes() map[string]struct{} {
	all := append(DefaultMiddlewareTypes(),
		"plugin", "basicAuth", "digestAuth", "forwardAuth", "chain", "errors",
		"stripPrefix", "stripPrefixRegex", "addPrefix", "replacePath",
		"replacePathRegex", "redirectRegex", "redirectScheme", "contentType",
	)

	seen := make(map[string]struct{}, len(all))
	for _, typ := range all {
		seen[typ] = struct{}{}
	}

	return seen
}

// ValidateMiddlewareTypes rejects typos and duplicates in an explicit policy:
// silently ignoring an unknown type would give the operator a false sense of
// what is allowed through.
func ValidateMiddlewareTypes(types []string) error {
	known := knownMiddlewareTypes()
	seen := make(map[string]struct{}, len(types))

	for _, typ := range types {
		if _, ok := known[typ]; !ok {
			return fmt.Errorf("unknown middleware type %q in passthroughMiddlewares", typ)
		}
		if _, ok := seen[typ]; ok {
			return fmt.Errorf("duplicate middleware type %q in passthroughMiddlewares", typ)
		}
		seen[typ] = struct{}{}
	}

	return nil
}

func (c *Config) applyDefaults() {
	if c.MaxResponseBytes == 0 {
		c.MaxResponseBytes = DefaultMaxResponseBytes
	}

	if c.MaxRedirects == nil {
		redirects := DefaultMaxRedirects
		c.MaxRedirects = &redirects
	}

	if len(c.PassthroughMiddlewares) == 0 {
		c.PassthroughMiddlewares = DefaultMiddlewareTypes()
	}
}

func (c *Config) responseBytes() int {
	if c.MaxResponseBytes == 0 {
		return DefaultMaxResponseBytes
	}

	return c.MaxResponseBytes
}

func (c *Config) redirects() int {
	if c.MaxRedirects == nil {
		return DefaultMaxRedirects
	}

	return *c.MaxRedirects
}

// policyFor resolves the effective policy of an endpoint: the endpoint block
// replaces the global one, it is not merged with it.
func (c *Config) policyFor(endpoint Endpoint) *Policy {
	if endpoint.Policy != nil {
		return endpoint.Policy
	}

	return c.Policy
}

func (c *Config) tlsFor(endpoint Endpoint) *TLS {
	if endpoint.TLS != nil {
		return endpoint.TLS
	}

	return c.TLS
}

func (c *Config) authFor(endpoint Endpoint) *Auth {
	if endpoint.Auth != nil {
		return endpoint.Auth
	}

	return c.Auth
}

func (c *Config) middlewareTypes() map[string]struct{} {
	types := c.PassthroughMiddlewares
	if len(types) == 0 {
		types = DefaultMiddlewareTypes()
	}

	allowed := make(map[string]struct{}, len(types))
	for _, typ := range types {
		allowed[typ] = struct{}{}
	}

	return allowed
}

// ValidateOptions checks the response limit and the redirect budget. An
// explicit zero is a valid budget; only negative or excessive values fail.
func ValidateOptions(maxBytes, maxRedirects int) error {
	if maxBytes < MinResponseBytes || maxBytes > MaxAllowedResponseBytes {
		return fmt.Errorf("wrong max response bytes: %d", maxBytes)
	}

	if maxRedirects < 0 || maxRedirects > MaxAllowedRedirects {
		return fmt.Errorf("wrong max redirects: %d", maxRedirects)
	}

	return nil
}

// ValidateEndpoint checks a host literal and returns a canonical endpoint
// identity, so duplicates compare equal across case and IPv6 spellings.
func ValidateEndpoint(host string, port int) (string, error) {
	if host == "" {
		return "", errors.New("empty host")
	}

	candidate := host
	if strings.HasPrefix(candidate, "[") && strings.HasSuffix(candidate, "]") {
		candidate = strings.TrimSuffix(strings.TrimPrefix(candidate, "["), "]")
	}

	if ip := net.ParseIP(candidate); ip != nil {
		return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
	}

	valid, err := regexp.MatchString(hostPattern, host)
	if err != nil {
		return "", err
	}
	if !valid {
		return "", fmt.Errorf("invalid host %q", host)
	}

	return net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port)), nil
}

// ValidateSecureEntryPoints checks the optional list of TLS entry points. An
// empty list keeps the previous behaviour: a -secure router on every entry
// point the source router uses (and, for source routers without entry points,
// on all of them), only when a resolver is configured.
//
// A non-empty list works in two TLS modes (S6b):
//
//   - with a non-empty tlsResolver, the -secure twin carries
//     tls.certResolver (ACME or any other cert resolver), as before;
//   - with no (or an empty) tlsResolver, the -secure twin carries no tls
//     block at all, so it inherits the TLS of the entry point itself
//     (entryPoint-level http.tls plus the default certificate store). This
//     lets a -secure router terminate on a private CA or wildcard
//     certificate without ACME.
//
// The names must still be valid entry point names: an invalid one would
// silently produce a -secure router on no entry point at all.
func ValidateSecureEntryPoints(points []string) error {
	const pattern = `^[A-Za-z0-9_-]+$`

	valid := regexp.MustCompile(pattern)
	for _, point := range points {
		if !valid.MatchString(point) {
			return fmt.Errorf("invalid secureEntryPoints entry %q", point)
		}
	}

	return nil
}

func (c *Config) Validate() error {
	if c == nil {
		return errors.New("empty config")
	}

	c.applyDefaults()

	if c.ConnTimeout < MinConnTimeout {
		return fmt.Errorf("wrong connection timeout: %s", c.ConnTimeout)
	}

	if c.PollInterval < MinPollInterval {
		return fmt.Errorf("wrong poll interval: %s", c.PollInterval)
	}

	if err := ValidateOptions(c.MaxResponseBytes, c.redirects()); err != nil {
		return err
	}

	if err := ValidateMiddlewareTypes(c.PassthroughMiddlewares); err != nil {
		return err
	}

	if err := ValidatePolicy(c.Policy); err != nil {
		return err
	}

	if err := ValidateTLS(c.TLS); err != nil {
		return err
	}

	if err := ValidateAuth(c.Auth); err != nil {
		return err
	}

	if err := ValidateSecureEntryPoints(c.SecureEntryPoints); err != nil {
		return err
	}
	if c.StaleTimeout < 0 || c.StaleTimeout > MaxStaleTimeout {
		return fmt.Errorf("wrong stale timeout: %s", c.StaleTimeout)
	}

	if len(c.Endpoints) == 0 {
		return errors.New("empty endpoints")
	}

	if len(c.Endpoints) > MaxEndpoints {
		return fmt.Errorf("too many endpoints: %d", len(c.Endpoints))
	}

	seen := make(map[string]struct{}, len(c.Endpoints))
	for i, endpoint := range c.Endpoints {
		if err := validateEndpoint(i, endpoint, seen); err != nil {
			return err
		}
	}

	return nil
}

func validateEndpoint(i int, endpoint Endpoint, seen map[string]struct{}) error {
	if endpoint.Host == "" {
		return fmt.Errorf("empty #%d endpoint host", i)
	}

	if endpoint.API <= 0 {
		return fmt.Errorf("empty #%d endpoint apiPort: %d", i, endpoint.API)
	}
	if endpoint.API > 65535 {
		return fmt.Errorf("invalid #%d endpoint apiPort: %d", i, endpoint.API)
	}

	if endpoint.WEB <= 0 {
		return fmt.Errorf("empty #%d endpoint webPort: %d", i, endpoint.WEB)
	}
	if endpoint.WEB > 65535 {
		return fmt.Errorf("invalid #%d endpoint webPort: %d", i, endpoint.WEB)
	}

	if err := ValidatePolicy(endpoint.Policy); err != nil {
		return fmt.Errorf("invalid #%d endpoint policy: %w", i, err)
	}

	if err := ValidateTLS(endpoint.TLS); err != nil {
		return fmt.Errorf("invalid #%d endpoint tls: %w", i, err)
	}

	if err := ValidateAuth(endpoint.Auth); err != nil {
		return fmt.Errorf("invalid #%d endpoint auth: %w", i, err)
	}

	key, err := ValidateEndpoint(endpoint.Host, endpoint.API)
	if err != nil {
		return fmt.Errorf("invalid #%d endpoint host: %q: %w", i, endpoint.Host, err)
	}

	if _, ok := seen[key]; ok {
		return fmt.Errorf("duplicate #%d endpoint: %s:%d", i, endpoint.Host, endpoint.API)
	}
	seen[key] = struct{}{}

	return nil
}

func (e Endpoint) buildURI(port int, path string) string {
	uri := url.URL{
		// JoinHostPort brackets IPv6 literals; fmt.Sprintf("%s:%d") produced
		// an unparseable "::1:8080" and every IPv6 endpoint failed at startup.
		Host:   net.JoinHostPort(e.Host, strconv.Itoa(port)),
		Scheme: "http",
		Path:   path,
	}

	// TLS protects only the poll connection to the leaf's API port. The
	// published backend always targets the leaf's plain-HTTP webPort: TLS on
	// webPort is not configurable (and never was), so upgrading its scheme
	// would point every published service at a plain-HTTP port with https://
	// and answer the whole @plugin traffic with 502s. When apiPort == webPort
	// the shared listener is treated as the API side.
	if e.TLS != nil && port == e.API {
		uri.Scheme = "https"
	}

	return uri.String()
}

func newTransport(tlsCfg *TLS) (*http.Transport, error) {
	// Clone the default transport instead of building a bare one: the latter
	// silently drops HTTP/2, proxy settings, connection pooling and timeouts
	// that Traefik relies on.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSHandshakeTimeout = 10 * time.Second
	transport.MaxResponseHeaderBytes = 1 << 20
	transport.MaxIdleConns = 4
	transport.MaxIdleConnsPerHost = 2
	transport.IdleConnTimeout = 60 * time.Second

	cfg, err := buildTLSConfig(tlsCfg)
	if err != nil {
		return nil, err
	}
	transport.TLSClientConfig = cfg

	return transport, nil
}

func redirectPolicy(maxRedirects int) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		return checkRedirect(maxRedirects, req, via)
	}
}

func checkRedirect(maxRedirects int, req *http.Request, via []*http.Request) error {
	origin := req.URL
	if len(via) > 0 && via[0].URL != nil {
		origin = via[0].URL
	}

	if !strings.EqualFold(req.URL.Scheme, origin.Scheme) ||
		!strings.EqualFold(req.URL.Host, origin.Host) {
		return fmt.Errorf("%w: cross-origin redirect to %s", ErrRedirectRefused, req.URL.String())
	}

	if len(via) > maxRedirects {
		return fmt.Errorf(
			"%w: too many redirects (%d > %d)",
			ErrRedirectRefused,
			len(via),
			maxRedirects,
		)
	}

	return nil
}

func probeEndpoint(
	ctx context.Context,
	cli *http.Client,
	endpoint Endpoint,
	auth *requestAuth,
) error {
	for _, port := range []int{endpoint.API, endpoint.WEB} {
		// buildURI upgrades the scheme only for the API port, so the WEB
		// probe always goes out over plain HTTP even when tls is configured;
		// probing WEB over https would only add a startup failure mode.
		uri := endpoint.buildURI(port, defaultPath)

		// One shared budget bounds the whole startup. Once it is gone,
		// do not mislabel the remaining endpoints as unreachable.
		if ctx.Err() != nil {
			log.Printf("startup probe budget exhausted, skipping %s", uri)

			break
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
		if err != nil {
			return fmt.Errorf("could not prepare request(%s): %w", uri, err)
		}
		// The credential belongs to the API port only. The WEB port is not
		// the rawdata API and is probed over plain HTTP, so a token sent
		// there would travel in clear text to whatever listens on webPort.
		// When both ports are equal the listener is the API's own, so that
		// probe carries the credential as well.
		if auth != nil && port == endpoint.API {
			req.Header.Set(auth.name, auth.value)
		}

		var res *http.Response
		if res, err = cli.Do(req); err != nil {
			log.Printf(
				"endpoint unreachable at startup, will retry on next poll (%s): %s",
				uri,
				err,
			)

			continue
		}

		status := res.StatusCode
		if err = res.Body.Close(); err != nil {
			log.Printf("could not close response body (%s): %s", uri, err)
		}
		// 4xx on the WEB port is normal (it is not the rawdata API), but a
		// 5xx means the peer is broken -- it must be logged as such.
		if status >= http.StatusInternalServerError {
			log.Printf(
				"endpoint unhealthy at startup (HTTP %d), will retry on next poll (%s)",
				status,
				uri,
			)
		}
	}

	return nil
}

func (c *Config) PrepareClients(top context.Context) ([]*Client, error) {
	ctx, cancel := context.WithTimeout(top, c.ConnTimeout)
	defer cancel()

	allowed := c.middlewareTypes()
	out := make([]*Client, 0, len(c.Endpoints))
	for _, endpoint := range c.Endpoints {
		tlsCfg := c.tlsFor(endpoint)
		authCfg := c.authFor(endpoint)
		// buildURI upgrades only the API-port scheme: carry a global TLS
		// configuration onto the per-endpoint copy so the poll uses https
		// while published backends stay on the plain-HTTP webPort.
		if endpoint.TLS == nil && tlsCfg != nil {
			endpoint.TLS = tlsCfg
		}
		if err := ValidateTLS(tlsCfg); err != nil {
			return nil, fmt.Errorf("invalid tls for %s:%d: %w", endpoint.Host, endpoint.API, err)
		}
		auth, err := resolveAuth(authCfg)
		if err != nil {
			return nil, fmt.Errorf(
				"could not resolve auth for %s:%d: %w",
				endpoint.Host,
				endpoint.API,
				err,
			)
		}
		if tlsCfg.insecure() {
			log.Printf(
				"WARN: tls.insecureSkipVerify enabled for %s:%d; the response is not authenticated",
				endpoint.Host,
				endpoint.API,
			)
		}
		// Still a startup warning and not an error: the combination is
		// insecure, not invalid, and existing configurations must keep
		// starting. It only stops being silent.
		if tlsCfg.ignoresCA() {
			log.Printf(
				"WARN: tls.ca/caFile is ignored for %s:%d: insecureSkipVerify (or ignoreInsecure) "+
					"skips certificate verification, so the configured CA takes no part in it; "+
					"remove one of the two",
				endpoint.Host,
				endpoint.API,
			)
		}

		transport, err := newTransport(tlsCfg)
		if err != nil {
			return nil, fmt.Errorf(
				"could not configure tls for %s:%d: %w",
				endpoint.Host,
				endpoint.API,
				err,
			)
		}

		cli := &http.Client{
			Transport:     transport,
			CheckRedirect: redirectPolicy(c.redirects()),
		}

		// A leaf's web port legitimately answers an http request with an
		// https redirect, so probes read the 3xx instead of following it.
		probe := &http.Client{
			Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		// The reachability probe is diagnostic only. An endpoint that is down
		// when the provider is constructed must NOT abort construction: hosts
		// get rebooted, and a later poll picks them up again. Aborting here
		// leaves Traefik with no provider at all -- and because Traefik does not
		// retry a provider that failed to start, every endpoint stays unrouted
		// until Traefik itself is restarted.
		if err := probeEndpoint(ctx, probe, endpoint, auth); err != nil {
			return nil, err
		}

		policy, err := copyPolicy(c.policyFor(endpoint))
		if err != nil {
			return nil, fmt.Errorf("invalid policy for %s:%d: %w", endpoint.Host, endpoint.API, err)
		}

		out = append(out, &Client{
			Client:            cli,
			endpoint:          endpoint,
			resolver:          c.TLSResolver,
			maxResponseBytes:  c.responseBytes(),
			passthrough:       allowed,
			policy:            policy,
			auth:              auth,
			secureEntryPoints: append([]string(nil), c.SecureEntryPoints...),
			staleTimeout:      c.StaleTimeout,
		})
	}

	return out, nil
}
