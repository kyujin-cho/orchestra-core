package libbox

import (
	"runtime"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadRuntimeMemoryStats(t *testing.T) {
	previousPercent := debug.SetGCPercent(37)
	previousLimit := debug.SetMemoryLimit(64 << 20)
	t.Cleanup(func() {
		debug.SetGCPercent(previousPercent)
		debug.SetMemoryLimit(previousLimit)
	})
	runtime.GC()
	stats := ReadRuntimeMemoryStats()
	require.Equal(t, int32(37), stats.GCPercent)
	require.Equal(t, int64(64<<20), stats.MemoryLimit)
	require.Positive(t, stats.HeapInUse)
	require.Positive(t, stats.HeapLive)
	require.Positive(t, stats.Stacks)
	require.GreaterOrEqual(t, stats.GoTotal, stats.HeapInUse)
	require.Positive(t, stats.GCCycles)
	require.Positive(t, stats.Goroutines)
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		require.Positive(t, stats.PhysFootprint)
	}
}
