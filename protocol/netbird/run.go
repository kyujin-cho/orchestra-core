//go:build with_netbird

package netbird

import (
	"context"
	"errors"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"

	"github.com/netbirdio/netbird/client/embed"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// State is the endpoint's connection state.
type State string

const (
	// StateIdle: the client has not been started, or was stopped.
	StateIdle State = "Idle"
	// StateConnecting: the client is starting, or waiting to retry after a
	// failed start. State reports the last error.
	StateConnecting State = "Connecting"
	// StateConnected: the engine is up and dials go through.
	StateConnected State = "Connected"
	// StateNeedsLogin: management rejected the login (invalid or used-up
	// setup key, expired SSO session, no credential for an unregistered
	// peer), or the user logged out. Retrying cannot help, so the endpoint
	// stays here until a JWT or a setup key is submitted (TriggerReauth,
	// SubmitSetupKey) or it is restarted with a fresh credential.
	StateNeedsLogin State = "NeedsLogin"
)

var (
	retryInitialDelay = 5 * time.Second
	retryMaxDelay     = 60 * time.Second
	// The box warns about a component that takes C.StopTimeout (5 s) to
	// close; stopping a connected client takes well under a second.
	stopTimeout  = 3 * time.Second
	closeTimeout = 4 * time.Second
)

type stateHolder struct {
	access  sync.RWMutex
	state   State
	lastErr error
}

// State returns the endpoint's connection state and the error that led to it,
// if any.
func (e *Endpoint) State() (State, error) {
	e.state.access.RLock()
	defer e.state.access.RUnlock()
	return e.state.state, e.state.lastErr
}

func (e *Endpoint) setState(state State, lastErr error) {
	e.state.access.Lock()
	e.state.state = state
	e.state.lastErr = lastErr
	e.state.access.Unlock()
	e.status.notify()
}

// enterNeedsLogin moves to NeedsLogin and, unless the user logged out, asks
// the platform to show the login notification. The run loop stops at
// NeedsLogin, so this runs once per transition.
func (e *Endpoint) enterNeedsLogin(lastErr error, notify bool) {
	e.setState(StateNeedsLogin, lastErr)
	if notify {
		e.sendLoginNotification()
	}
}

// runLoop starts the client and retries failed starts with exponential backoff
// (retryInitialDelay doubling up to retryMaxDelay; a network change retries
// at once) until it is up, ctx is cancelled, or management rejects the login.
// Once up, the client's own connect loop handles reconnects; runLoop watches
// for a rejected login, which ends that loop for good.
func (e *Endpoint) runLoop(ctx context.Context, client *embed.Client, loopDone chan struct{}) {
	defer func() {
		e.connected.Store(false)
		if e.closing.Load() {
			e.releaseInstance()
		}
		close(loopDone)
	}()
	delay := retryInitialDelay
	for {
		e.setState(StateConnecting, e.lastError())
		err := client.Start(ctx)
		if err == nil {
			needsLogin := e.serve(ctx, client)
			e.stopClient(client)
			if !needsLogin {
				e.setState(StateIdle, nil)
				return
			}
			e.logger.Error("netbird login expired or was revoked; not retrying until a new login is submitted or the endpoint is restarted with a fresh credential")
			e.enterNeedsLogin(E.New("management requires a new login"), true)
			return
		}
		if ctx.Err() != nil {
			e.setState(StateIdle, nil)
			return
		}
		if isLoginError(err) || clientNeedsLogin(client) {
			e.logger.Error("netbird login rejected by management, not retrying: ", err)
			e.enterNeedsLogin(err, true)
			return
		}
		e.setState(StateConnecting, err)
		e.logger.Error("start netbird client: ", err, ", retrying in ", delay)
		if !e.sleep(ctx, delay) {
			e.setState(StateIdle, nil)
			return
		}
		delay = min(delay*2, retryMaxDelay)
	}
}

func (e *Endpoint) lastError() error {
	_, lastErr := e.State()
	return lastErr
}

// serve marks the endpoint connected and waits until ctx is cancelled (false)
// or management requires a new login (true).
func (e *Endpoint) serve(ctx context.Context, client *embed.Client) (needsLogin bool) {
	updates, unsubscribe := client.SubscribeStatus()
	defer unsubscribe()
	localState := client.CachedStatus().LocalPeerState
	e.connectGeneration.Add(1)
	e.connected.Store(true)
	defer e.connected.Store(false)
	e.setState(StateConnected, nil)
	e.cancelLoginNotification()
	e.logger.Info("netbird connected, address: ", localState.IP, ", name: ", localState.FQDN)
	e.logLocalInterfaces("connected")
	// The network map sync follows every status tick (sync.go); the DNS
	// server reads the published snapshot. A new client starts from
	// revision zero, so a restarted client always republishes its sets.
	e.routes.revision = 0
	for {
		if clientNeedsLogin(client) {
			return true
		}
		e.syncRoutes(client)
		e.status.notify()
		select {
		case <-ctx.Done():
			return false
		case <-e.resync:
		case _, loaded := <-updates:
			if !loaded {
				return false
			}
		}
	}
}

func (e *Endpoint) stopClient(client *embed.Client) {
	stopCtx, cancel := context.WithTimeout(context.Background(), stopTimeout)
	defer cancel()
	err := client.Stop(stopCtx)
	if err != nil && !errors.Is(err, embed.ErrClientNotStarted) {
		e.logger.Warn("stop netbird client: ", err)
	}
}

// sleep waits for delay, a network change, or ctx. It returns false when ctx
// is done.
func (e *Endpoint) sleep(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
	case <-e.wake:
		e.logger.Debug("network changed, retrying netbird start now")
	}
	return true
}

// close is the endpoint's scope cleanup. It stops the run loop and waits for
// the client to stop, but not past closeTimeout: a start that is logging in to
// management cannot be interrupted, and finishes stopping in the background.
func (e *Endpoint) close() error {
	e.closing.Store(true)
	e.lifecycleAccess.Lock()
	cancel, loopDone := e.cancel, e.loopDone
	e.lifecycleAccess.Unlock()
	if cancel != nil {
		cancel()
	}
	if loopDone != nil {
		timer := time.NewTimer(closeTimeout)
		defer timer.Stop()
		select {
		case <-loopDone:
		case <-timer.C:
			e.logger.Warn("netbird client is still starting, it stops in the background")
			return nil
		}
	}
	e.releaseInstance()
	e.resetRoutes()
	e.status.notify()
	return nil
}

// isLoginError reports whether a start failed because management rejected the
// credential: PermissionDenied (login expired or revoked) or InvalidArgument
// (invalid setup key, or no SSO information).
func isLoginError(err error) bool {
	grpcStatus, ok := status.FromError(err)
	if !ok {
		return false
	}
	switch grpcStatus.Code() {
	case codes.PermissionDenied, codes.InvalidArgument:
		return true
	}
	return false
}

func clientNeedsLogin(client *embed.Client) bool {
	needsLogin, _ := client.AuthState()
	return needsLogin
}
