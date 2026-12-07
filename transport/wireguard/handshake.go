package wireguard

import (
	"bufio"
	"strconv"
	"strings"
	"time"
)

// HandshakeState summarizes the device for diagnostics (orchestra#22): up is
// false before Start or after Close, suspended reports an idle on-demand
// device, and lastHandshake is the most recent handshake of any peer (zero
// when no peer has completed one).
type HandshakeState struct {
	Up            bool
	Suspended     bool
	Peers         int
	LastHandshake time.Time
}

func (e *Endpoint) HandshakeState() HandshakeState {
	wgDevice := e.device.Load()
	if wgDevice == nil {
		return HandshakeState{}
	}
	state := HandshakeState{Up: true, Suspended: e.suspended.Load()}
	content, err := wgDevice.IpcGet()
	if err != nil {
		return state
	}
	state.Peers, state.LastHandshake = parseHandshakes(content)
	return state
}

// parseHandshakes reads a UAPI get response and returns the number of peers
// and the latest last_handshake_time across them.
func parseHandshakes(content string) (peers int, latest time.Time) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	var seconds, nanoseconds int64
	flush := func() {
		if seconds == 0 && nanoseconds == 0 {
			return
		}
		handshake := time.Unix(seconds, nanoseconds)
		if handshake.After(latest) {
			latest = handshake
		}
		seconds, nanoseconds = 0, 0
	}
	for scanner.Scan() {
		key, value, found := strings.Cut(scanner.Text(), "=")
		if !found {
			continue
		}
		switch key {
		case "public_key":
			flush()
			peers++
		case "last_handshake_time_sec":
			seconds, _ = strconv.ParseInt(value, 10, 64)
		case "last_handshake_time_nsec":
			nanoseconds, _ = strconv.ParseInt(value, 10, 64)
		}
	}
	flush()
	return
}
