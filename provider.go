package traefik_provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/traefik/genconf/dynamic"

	"github.com/mikolaj-kow/traefik-provider/internal"
)

var (
	// errProviderStopped is the benign cause installed by Stop(). Any earlier
	// error or panic wins, so Stop() cannot mask a real failure.
	errProviderStopped = errors.New("provider stopped") //nolint:gochecknoglobals
	// e2ePanicProbeFired is a test-only seam: it makes the E2E fault injection
	// one-shot. It is only read when TP_S4_PANIC_PROBE is exactly "1".
	e2ePanicProbeFired bool //nolint:gochecknoglobals
)

// e2ePanicProbe is a test-only seam kept for reproducible E2E proof that a
// panic in one poll cannot silence the provider. It is inert unless the harness
// sets TP_S4_PANIC_PROBE=1 exactly, and carries no operator data.
func e2ePanicProbe() {
	if e2ePanicProbeFired || os.Getenv("TP_S4_PANIC_PROBE") != "1" {
		return
	}

	e2ePanicProbeFired = true
	panic("E2E fault injection: panic in poll cycle")
}

type PluginProvider interface {
	Init() error
	Provide(cfgChan chan<- json.Marshaler) error
	Stop() error
}

type Provider struct {
	config  *internal.Config
	routine Routine
	clients []*internal.Client

	mu          sync.Mutex
	lastGood    *dynamic.Configuration
	provideOnce sync.Once
}

func New(ctx context.Context, cfg *Config, name string) (*Provider, error) {
	var cli []*internal.Client
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("could not validate config %q: %w", name, err)
	} else if cli, err = cfg.PrepareClients(ctx); err != nil {
		return nil, fmt.Errorf("could not prepare clients for %q: %w", name, err)
	}

	return &Provider{config: cfg.Config, clients: cli, routine: newRunner(ctx)}, nil
}

func (p *Provider) Init() error {
	if err := p.config.Validate(); err != nil {
		return err
	}

	return nil
}

// pollResult is one completed poll: the merged snapshot plus the counters used
// for the single-line status report and for the fail-safe decisions.
type pollResult struct {
	config   *dynamic.Configuration
	complete bool
	reached  int
	stale    int
	failed   int
}

// fetchConfig collects one snapshot from every endpoint and merges them.
//
// It deliberately does not publish: the caller decides whether the snapshot is
// safe to apply. `complete` reports that every endpoint delivered its message,
// and `reached` counts endpoints that actually answered (an empty rawdata is a
// valid answer), so "all hosts failed" can be told apart from "all hosts are
// legitimately empty". `stale` counts snapshots served from the last good
// cache, `failed` counts endpoints with no fresh and no cached answer.
//
// The per-endpoint deadline is `budget` (ConnTimeout), NOT PollInterval. A slow
// endpoint can therefore time out and emit an empty contribution without
// starving the aggregator of the healthy endpoints' responses.
func fetchConfig(
	top context.Context,
	clients []*internal.Client,
	budget time.Duration,
) (pollResult, error) {
	result := pollResult{}
	// The channel is deliberately NOT closed: on the anomalous re-panic path
	// below the fetch goroutines may still be sending, and closing it here
	// would turn their sends into a spurious "send on closed channel" panic.
	// The aggregator counts messages instead of ranging over the channel.
	merge := make(chan *dynamic.Configuration, len(clients))

	// The aggregator lives on `top`, not on the fetch deadline: if the deadline
	// and the aggregator shared a context, expiring the deadline could make the
	// aggregator stop collecting before every endpoint had emitted (once the
	// cause of the old partial-configuration bug).
	run := newRunner(top)
	// A panic before run.Wait() would leave the aggregator waiting for a
	// message that never arrives. Cancel the runner, then re-panic so the poll
	// cycle's recover can log it and continue with the next tick.
	defer func() {
		if rec := recover(); rec != nil {
			run.Cancel(fmt.Errorf("panic in fetch: %v", rec))

			panic(rec)
		}
	}()

	fetchCtx, cancel := context.WithTimeout(top, budget)
	defer cancel()

	var mu sync.Mutex
	for _, client := range clients {
		// Capture the loop variable explicitly. Under Go 1.22+ `client` is
		// already per-iteration, but Traefik executes plugins through Yaegi,
		// which still shares the loop variable across iterations. Without this
		// every goroutine fetches from whichever endpoint the loop finished on,
		// so the provider silently discovers only the last endpoint's routers.
		cli := client

		run.Go(func(ctx context.Context) error {
			// Yaegi needs the parameter named: an unnamed parameter gets no
			// frame slot and the first argument overwrites cli.FetchRaw.
			if err := cli.FetchRaw(fetchCtx, merge); err != nil &&
				!errors.Is(err, internal.ErrEmptyResponse) {
				log.Printf("could not fetch(client:%q): %s", cli.Endpoint(), err)
			}

			stats := cli.Stats()
			mu.Lock()
			if stats.Fresh {
				result.reached++
			}
			if stats.Stale {
				result.stale++
			}
			if stats.Failed {
				result.failed++
			}
			mu.Unlock()

			return nil
		})
	}

	run.Go(func(ctx context.Context) error {
		result.config, result.complete = collectConfig(ctx, merge, len(clients))

		return nil
	})

	if err := run.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		return result, err
	}

	return result, nil
}

func collectConfig(
	ctx context.Context,
	merge <-chan *dynamic.Configuration,
	count int,
) (*dynamic.Configuration, bool) {
	cfg := &dynamic.Configuration{}

	for received := 0; received < count; {
		select {
		case <-ctx.Done():
			return cfg, false
		case msg := <-merge:
			received++
			mergeConfig(cfg, msg)
		}
	}

	return cfg, true
}

func mergeConfig(cfg, msg *dynamic.Configuration) {
	if msg == nil || msg.HTTP == nil {
		return
	}

	if cfg.HTTP == nil {
		cfg.HTTP = &dynamic.HTTPConfiguration{
			Routers:     make(map[string]*dynamic.Router),
			Services:    make(map[string]*dynamic.Service),
			Middlewares: make(map[string]*dynamic.Middleware),
		}
	}

	for key, item := range msg.HTTP.Routers {
		cfg.HTTP.Routers[key] = item
	}
	for key, item := range msg.HTTP.Services {
		cfg.HTTP.Services[key] = item
	}
	for key, item := range msg.HTTP.Middlewares {
		cfg.HTTP.Middlewares[key] = item
	}
}

func (p *Provider) Provide(out chan<- json.Marshaler) error {
	p.provideOnce.Do(func() {
		p.routine.Go(func(top context.Context) error {
			tick := time.NewTimer(time.Microsecond)
			defer tick.Stop()

			for {
				select {
				case <-top.Done():
					return nil
				case <-tick.C:
					p.pollCycle(top, out)
					tick.Reset(p.config.PollInterval)
				}
			}
		})
	})

	return nil
}

// pollCycle runs exactly one poll. The recover is here, around the cycle and
// not around the whole loop: a panic must not cancel the routine and silence
// the provider until Traefik is restarted. The timer is always reset by the
// caller, so the next tick publishes normally.
func (p *Provider) pollCycle(top context.Context, out chan<- json.Marshaler) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf(
				"ERROR: panic in poll cycle (%d endpoints): %v; retrying on next tick",
				len(p.clients),
				rec,
			)
		}
	}()

	e2ePanicProbe()

	result, err := fetchConfig(top, p.clients, p.config.ConnTimeout)
	if err != nil {
		log.Print(err)
	}
	if result.config == nil {
		return
	}

	payload := dynamic.JSONPayload{Configuration: result.config}
	p.applyFailSafe(result, &payload)
	p.logStatus(result, payload.Configuration)

	// Yaegi's reflect.Select rejects an interpreted struct on an interface
	// channel; hold the payload as json.Marshaler before the select.
	var marshaler json.Marshaler = payload
	if p.config.StaleTimeout > 0 && emptyPublication(payload.Configuration) {
		marshaler = withdrawal{}
	}
	select {
	case out <- marshaler:
	case <-top.Done():
	}
}

// applyFailSafe decides whether the collected snapshot may be published.
// staleTimeout replaces the unlimited fallback for endpoints whose grace
// period elapsed: their routers are dropped instead of being resurrected.
func (p *Provider) applyFailSafe(result pollResult, payload *dynamic.JSONPayload) {
	p.mu.Lock()
	defer p.mu.Unlock()

	switch {
	case result.failed > 0 && p.config.StaleTimeout > 0:
		// Must win over the generic incomplete-poll fallback. A panicking
		// fetch makes complete=false; letting the fallback run here would
		// resurrect routers whose staleTimeout already elapsed.
		log.Printf(
			"stale timeout elapsed for %d endpoint(s); publishing without them",
			result.failed,
		)
		p.lastGood = result.config
	case !result.complete && !emptyPublication(p.lastGood):
		log.Print("poll did not reach every endpoint; keeping last known configuration")
		payload.Configuration = p.lastGood
	case result.complete && result.stale > 0 && result.reached == 0:
		p.lastGood = result.config
	case result.complete && result.reached == 0 && !emptyPublication(p.lastGood):
		log.Print("every endpoint failed; keeping last known configuration")
		payload.Configuration = p.lastGood
	case result.complete:
		// A fresh but empty snapshot must replace lastGood: without that,
		// a later incomplete poll would resurrect routers that are already
		// withdrawn. A poll where nobody answered (reached==0) must not turn
		// a good lastGood into an empty one instead.
		if result.reached > 0 {
			p.lastGood = result.config
		}
	default:
		log.Print("first poll incomplete; publishing whatever was collected")
	}
}

// emptyPublication reports a snapshot with nothing to publish.
func emptyPublication(cfg *dynamic.Configuration) bool {
	if cfg == nil || cfg.HTTP == nil {
		return true
	}

	return len(cfg.HTTP.Routers) == 0 && len(cfg.HTTP.Services) == 0 &&
		len(cfg.HTTP.Middlewares) == 0
}

// withdrawal is a JSON payload with explicit empty HTTP maps. genconf's
// `omitempty` tags drop empty maps, and Traefik skips a configuration whose
// maps are all nil, so a plain empty JSONPayload would leave expired routers
// in place forever. Non-nil empty maps make Traefik withdraw them.
type withdrawal struct{}

func (withdrawal) MarshalJSON() ([]byte, error) {
	return []byte(`{"http":{"routers":{},"services":{},"middlewares":{}}}`), nil
}

// logStatus emits one line per poll. Only counts and fixed skip labels are
// logged; router names, response bodies and any auth/TLS values are not.
func (p *Provider) logStatus(result pollResult, cfg *dynamic.Configuration) {
	skipped := make(map[string]int)
	for _, cli := range p.clients {
		for reason, count := range cli.Stats().Skipped {
			skipped[reason] += count
		}
	}

	labels := make([]string, 0, len(skipped))
	for reason := range skipped {
		labels = append(labels, reason)
	}
	sort.Strings(labels)

	parts := make([]string, 0, len(labels))
	for _, reason := range labels {
		parts = append(parts, fmt.Sprintf("%s=%d", reason, skipped[reason]))
	}

	published := 0
	if cfg != nil && cfg.HTTP != nil {
		published = len(cfg.HTTP.Routers)
	}

	// Traefik maps a plugin's stdout to DEBUG and its stderr (stdlib log) to
	// ERROR, so a routine status line must not go through log.Printf.
	_, _ = fmt.Fprintf(
		os.Stdout,
		"poll: endpoints %d/%d reached (stale %d, failed %d), routers %d published, skipped [%s]\n",
		result.reached,
		len(p.clients),
		result.stale,
		result.failed,
		published,
		strings.Join(parts, ", "),
	)
}

func (p *Provider) Stop() error {
	p.routine.Cancel(errProviderStopped)

	err := p.routine.Wait()
	if errors.Is(err, errProviderStopped) {
		return nil
	}

	return err
}
