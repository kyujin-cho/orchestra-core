//go:build with_netbird

package libbox

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNetBirdLoginArguments(t *testing.T) {
	t.Parallel()
	for _, managementURL := range []string{"", "api.netbird.io:443", "ftp://example.com", "http://"} {
		_, err := NewNetBirdLogin(managementURL, false, false, "", "")
		require.Error(t, err, managementURL)
	}
	login, err := NewNetBirdLogin("https://api.netbird.io:443", false, false, "", "")
	require.NoError(t, err)
	defer login.Close()
	require.Empty(t, login.Kind(), "no kind before Start")
	_, err = login.Wait()
	require.ErrorContains(t, err, "not started")
}

func TestNetBirdLoginClosedBeforeStart(t *testing.T) {
	t.Parallel()
	login, err := NewNetBirdLogin("http://127.0.0.1:1", false, false, "", "")
	require.NoError(t, err)
	login.Close()
	login.Close()
	_, err = login.Start()
	require.EqualError(t, err, NetBirdLoginErrorCancelled)
	_, err = login.Wait()
	require.EqualError(t, err, NetBirdLoginErrorCancelled)
}

// TestNetBirdLoginCloseDuringStart closes the login while Start waits on a
// management server that accepts connections and never answers: Start must
// return at once with the cancelled error, not after its 30 s timeout.
func TestNetBirdLoginCloseDuringStart(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var connections sync.WaitGroup
	var accessConnections sync.Mutex
	var accepted []net.Conn
	connections.Add(1)
	go func() {
		defer connections.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accessConnections.Lock()
			accepted = append(accepted, conn)
			accessConnections.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		connections.Wait()
		for _, conn := range accepted {
			_ = conn.Close()
		}
	})

	login, err := NewNetBirdLogin("http://"+listener.Addr().String(), false, false, "", "")
	require.NoError(t, err)
	result := make(chan error, 1)
	go func() {
		_, err := login.Start()
		result <- err
	}()
	time.Sleep(500 * time.Millisecond)
	select {
	case err := <-result:
		t.Fatal("Start returned before Close: ", err)
	default:
	}
	closedAt := time.Now()
	login.Close()
	select {
	case err := <-result:
		require.EqualError(t, err, NetBirdLoginErrorCancelled)
		require.Less(t, time.Since(closedAt), 5*time.Second)
	case <-time.After(10 * time.Second):
		t.Fatal("Start did not return after Close")
	}
	_, err = login.Start()
	require.EqualError(t, err, NetBirdLoginErrorCancelled)
}
