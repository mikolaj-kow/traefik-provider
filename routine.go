package traefik_provider

import (
	"context"
	"fmt"
	"sync"
)

type routine struct {
	*sync.Once
	*sync.WaitGroup
	context.Context

	cancel context.CancelCauseFunc
}

type Routine interface {
	Go(func(context.Context) error)
	Wait() error
	Cancel(error)
}

func newRunner(top context.Context) Routine {
	ctx, cancel := context.WithCancelCause(top)

	return &routine{
		Once:      new(sync.Once),
		WaitGroup: new(sync.WaitGroup),
		Context:   ctx,
		cancel:    cancel,
	}
}

func (r *routine) Go(handle func(context.Context) error) {
	r.Add(1)
	go func() {
		// Done must run even when a handler panics, otherwise Wait() -- and
		// therefore the provider's Stop() -- hangs forever. A panic must also
		// cancel the poll instead of being silently lost inside a goroutine.
		defer r.WaitGroup.Done()
		defer func() {
			if rec := recover(); rec != nil {
				r.Do(func() { r.cancel(fmt.Errorf("panic in plugin routine: %v", rec)) })
			}
		}()

		if err := handle(r.Context); err != nil {
			r.Do(func() { r.cancel(err) })
		}
	}()
}

func (r *routine) Cancel(err error) { r.Do(func() { r.cancel(err) }) }

func (r *routine) Wait() error {
	r.WaitGroup.Wait()
	r.Cancel(context.Canceled)

	return context.Cause(r.Context)
}
