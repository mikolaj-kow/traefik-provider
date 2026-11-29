package traefik_provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/traefik/genconf/dynamic"

	"github.com/mikolaj-kow/traefik-provider/internal"
)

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

// fetchConfig collects one snapshot from every endpoint and merges them.
//
// It deliberately does not publish: the caller decides whether the snapshot is
// safe to apply. `complete` reports that every endpoint delivered its message,
// and `reached` counts endpoints that actually answered (an empty rawdata is a
// valid answer), so "all hosts failed" can be told apart from "all hosts are
// legitimately empty".
//
// The per-endpoint deadline is `budget` (ConnTimeout), NOT PollInterval. A slow
// endpoint can therefore time out and emit an empty contribution without
// starving the aggregator of the healthy endpoints' responses.
func fetchConfig(
	top context.Context,
	clients []*internal.Client,
	budget time.Duration,
) (*dynamic.Configuration, bool, int, error) {
	merge := make(chan *dynamic.Configuration, len(clients))
	defer close(merge)

	// The aggregator lives on `top`, not on the fetch deadline: if the deadline
	// and the aggregator shared a context, expiring the deadline could make the
	// aggregator stop collecting before every endpoint had emitted (once the
	// cause of the old partial-configuration bug).
	run := newRunner(top)
	fetchCtx, cancel := context.WithTimeout(top, budget)
	defer cancel()

	var (
		mu      sync.Mutex
		reached int
	)

	for _, client := range clients {
		// Capture the loop variable explicitly. Under Go 1.22+ `client` is
		// already per-iteration, but Traefik executes plugins through Yaegi,
		// which still shares the loop variable across iterations. Without this
		// every goroutine fetches from whichever endpoint the loop finished on,
		// so the provider silently discovers only the last endpoint's routers.
		cli := client

		run.Go(func(ctx context.Context) error {
			// Yaegi v1 needs the parameter named: an unnamed parameter gets
			// no frame slot and the first argument overwrites cli.FetchRaw.
			if err := cli.FetchRaw(fetchCtx, merge); err != nil {
				// Deliberately logged and swallowed. Returning the error would
				// cancel the context shared by every fetch in this poll, so a
				// single unreachable endpoint would make the aggregator break
				// out of its collect loop and publish a configuration missing
				// the healthy endpoints' routers.
				//
				// An empty rawdata is an answer too: it means the endpoint is
				// reachable but advertises nothing, which must still allow an
				// empty configuration to be published.
				if errors.Is(err, internal.ErrEmptyResponse) {
					mu.Lock()
					reached++
					mu.Unlock()
				} else {
					log.Printf("could not fetch(client:%q): %s", cli.Endpoint(), err)
				}
			} else {
				mu.Lock()
				reached++
				mu.Unlock()
			}

			return nil
		})
	}

	cfg := &dynamic.Configuration{}
	complete := false

	run.Go(func(ctx context.Context) error {
		var cnt int
	loop:
		for {
			if cnt == len(clients) {
				complete = true
				break loop
			}

			select {
			case <-ctx.Done():
				break loop
			case msg := <-merge:
				cnt++

				if msg == nil || msg.HTTP == nil {
					continue loop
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
		}

		return nil
	})

	if err := run.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		return cfg, complete, reached, err
	}

	return cfg, complete, reached, nil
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
					cfg, complete, reached, err := fetchConfig(top, p.clients, p.config.ConnTimeout)
					if err != nil {
						log.Print(err)
					}

					if cfg == nil {
						tick.Reset(p.config.PollInterval)

						continue
					}

					payload := dynamic.JSONPayload{Configuration: cfg}
					p.mu.Lock()
					switch {
					case !complete && p.lastGood != nil:
						log.Print(
							"poll did not reach every endpoint; keeping last known configuration",
						)
						payload.Configuration = p.lastGood
					case complete && reached == 0 && p.lastGood != nil:
						log.Print("every endpoint failed; keeping last known configuration")
						payload.Configuration = p.lastGood
					case complete:
						p.lastGood = cfg
					default:
						log.Print("first poll incomplete; publishing whatever was collected")
					}
					p.mu.Unlock()

					// Yaegi v1's reflect.Select rejects a named interpreted
					// struct on an interface channel; hold it as json.Marshaler.
					var marshaler json.Marshaler = payload
					select {
					case out <- marshaler:
					case <-top.Done():
						return nil
					}

					tick.Reset(p.config.PollInterval)
				}
			}
		})
	})

	return nil
}

func (p *Provider) Stop() error {
	p.routine.Cancel(nil)

	return p.routine.Wait()
}
