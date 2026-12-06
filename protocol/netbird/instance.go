//go:build with_netbird

package netbird

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// The embedded NetBird client changes process-global state: environment
// variables (NB_USE_NETSTACK_MODE, NB_NETSTACK_SKIP_PROXY), the logrus output
// and level, wireguard-go buffer tuning and the nbnet bound interface. Only one
// netbird endpoint may run per process. NewEndpoint rejects a second netbird
// endpoint in the same box; Initialize claims this slot, so two boxes in one
// process cannot both run one either.
//
// The slot is released when the endpoint's client has fully stopped, which can
// be after its box has closed: embed.Client.Start cannot be interrupted while
// it logs in to management. A new endpoint that finds the slot held by a
// closing one (a config reload) waits up to instanceReleaseTimeout for it.
var (
	instanceAccess sync.Mutex
	// instanceOwner is also read without the lock by the log hook.
	instanceOwner atomic.Pointer[Endpoint]
)

var instanceReleaseTimeout = 30 * time.Second

func (e *Endpoint) claimInstance(ctx context.Context) error {
	for {
		instanceAccess.Lock()
		owner := instanceOwner.Load()
		if owner == nil {
			instanceOwner.Store(e)
			instanceAccess.Unlock()
			return nil
		}
		if !owner.closing.Load() {
			instanceAccess.Unlock()
			return E.New("only one netbird endpoint is supported per process: [", owner.Tag(), "] is running")
		}
		released := owner.released
		instanceAccess.Unlock()
		e.logger.Info("waiting for the previous netbird endpoint [", owner.Tag(), "] to stop")
		timer := time.NewTimer(instanceReleaseTimeout)
		select {
		case <-released:
			timer.Stop()
		case <-timer.C:
			return E.New("previous netbird endpoint [", owner.Tag(), "] did not stop within ", instanceReleaseTimeout)
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
}

func (e *Endpoint) releaseInstance() {
	instanceAccess.Lock()
	instanceOwner.CompareAndSwap(e, nil)
	instanceAccess.Unlock()
	e.releaseOnce.Do(func() {
		close(e.released)
	})
}
