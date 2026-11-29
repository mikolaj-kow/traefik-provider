package internal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/traefik/genconf/dynamic"
)

type Client struct {
	*http.Client

	endpoint         Endpoint
	resolver         *string
	maxResponseBytes int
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
)

func PrepareName(name, endpoint string) string {
	return fmt.Sprintf("%s-%s", name, strings.NewReplacer(".", "_", ":", "__").Replace(endpoint))
}

// passMiddlewares copies middleware definitions from the source rawdata into
// the published configuration and rewrites references to their bare names, so
// they resolve under this plugin's provider instead of dangling on the
// destination. Internal and undefined (foreign-provider) middlewares are
// skipped: referencing one would disable the whole router on the destination.
func passMiddlewares(
	res *dynamic.Configuration,
	out *dynamic.Configuration,
	refs []string,
) []string {
	var names []string
	seen := make(map[string]bool)

	for _, ref := range refs {
		if ref == "" || strings.HasSuffix(ref, "@internal") {
			continue
		}

		bare := strings.Split(ref, "@")[0]
		// Our own redirect middleware must stay ours.
		if bare == "" || bare == "http2https" || seen[bare] {
			continue
		}

		if res.HTTP == nil || res.HTTP.Middlewares[ref] == nil {
			continue
		}

		if out.HTTP.Middlewares[bare] == nil {
			out.HTTP.Middlewares[bare] = res.HTTP.Middlewares[ref]
		}
		seen[bare] = true
		names = append(names, bare)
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

func (c *Client) prepareResponse(res *dynamic.Configuration) *dynamic.Configuration {
	endpoint := c.Endpoint()

	var output dynamic.Configuration
	if res == nil || res.HTTP == nil {
		return &output
	}

	for key, item := range res.HTTP.Routers {
		if item == nil || strings.HasSuffix(key, "@internal") {
			continue
		}

		name := PrepareName(strings.Split(key, "@")[0], endpoint)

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
		passed := passMiddlewares(res, &output, item.Middlewares)
		if len(passed) > 0 {
			router.Middlewares = append(router.Middlewares, passed...)
		}
		output.HTTP.Routers[name] = router

		var servers []dynamic.Server
		for range service.LoadBalancer.Servers {
			servers = append(servers, dynamic.Server{
				URL: c.endpoint.buildURI(c.endpoint.WEB, defaultPath),
			})
		}

		output.HTTP.Services[name] = &dynamic.Service{
			LoadBalancer: &dynamic.ServersLoadBalancer{Servers: servers},
		}

		if c.resolver != nil {
			router.Middlewares = append(router.Middlewares, "http2https")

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

			output.HTTP.Middlewares["http2https"] = &dynamic.Middleware{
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
		c.emit(ctx, out, c.prepareResponse(res))

		return nil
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
