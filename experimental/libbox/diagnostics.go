package libbox

import (
	"runtime/metrics"
	"sort"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/memory"
)

// RuntimeMemoryStats is one sample for the app's memory diagnostics
// (orchestra#22). All sizes are bytes.
type RuntimeMemoryStats struct {
	// PhysFootprint is the process phys_footprint (task_info TASK_VM_INFO) on
	// Apple platforms, what jetsam compares against the Network Extension
	// limit. Zero where unsupported.
	PhysFootprint int64
	// AvailableMemory is os_proc_available_memory() on iOS: the bytes left
	// before the process limit. Zero where unsupported.
	AvailableMemory int64
	// HeapInUse is the Go heap in spans in use (objects + unused slots in
	// in-use spans), like runtime.MemStats.HeapInuse.
	HeapInUse int64
	// HeapLive is the heap marked live by the last GC.
	HeapLive int64
	// HeapGoal is the heap size at which the next GC starts.
	HeapGoal int64
	// HeapReleased is heap memory returned to the OS.
	HeapReleased int64
	// Stacks is goroutine stack memory.
	Stacks int64
	// GoTotal is all memory mapped by the Go runtime (runtime.MemStats.Sys).
	GoTotal  int64
	GCCycles int64
	// MemoryLimit is the GOMEMLIMIT in effect (debug.SetMemoryLimit).
	MemoryLimit int64
	// GCPercent is the GOGC in effect (debug.SetGCPercent); -1 when off.
	GCPercent  int32
	Goroutines int32
	// OOMMemoryLimit is the oom-killer limit libbox was set up with (0: none).
	OOMMemoryLimit int64
}

var runtimeMemoryMetricNames = []string{
	"/memory/classes/heap/objects:bytes",
	"/memory/classes/heap/unused:bytes",
	"/gc/heap/live:bytes",
	"/gc/heap/goal:bytes",
	"/memory/classes/heap/released:bytes",
	"/memory/classes/heap/stacks:bytes",
	"/memory/classes/total:bytes",
	"/gc/cycles/total:gc-cycles",
	"/gc/gomemlimit:bytes",
	"/gc/gogc:percent",
	"/sched/goroutines:goroutines",
}

// ReadRuntimeMemoryStats samples the process footprint and the Go runtime.
// It reads runtime/metrics, which does not stop the world, so it is cheap
// enough to call every few seconds.
func ReadRuntimeMemoryStats() *RuntimeMemoryStats {
	samples := make([]metrics.Sample, len(runtimeMemoryMetricNames))
	for i, name := range runtimeMemoryMetricNames {
		samples[i].Name = name
	}
	metrics.Read(samples)
	value := func(index int) int64 {
		if samples[index].Value.Kind() != metrics.KindUint64 {
			return 0
		}
		return int64(samples[index].Value.Uint64())
	}
	stats := &RuntimeMemoryStats{
		HeapInUse:      value(0) + value(1),
		HeapLive:       value(2),
		HeapGoal:       value(3),
		HeapReleased:   value(4),
		Stacks:         value(5),
		GoTotal:        value(6),
		GCCycles:       value(7),
		MemoryLimit:    value(8),
		GCPercent:      int32(value(9)),
		Goroutines:     int32(value(10)),
		OOMMemoryLimit: sOOMMemoryLimit,
	}
	if memory.TotalAvailable() {
		stats.PhysFootprint = int64(memory.Total())
	}
	if memory.AvailableAvailable() {
		stats.AvailableMemory = int64(memory.Available())
	}
	return stats
}

// EndpointDiagnostic is the coarse state of one endpoint for the app's
// diagnostics sampler.
type EndpointDiagnostic struct {
	Tag  string
	Type string
	// State is the endpoint's own state name ("Connected", "Running",
	// "Up", ...), or empty when the endpoint does not report one.
	State string
	// Connected reports whether the overlay's control plane is up.
	Connected bool
	Detail    string
}

type EndpointDiagnosticIterator interface {
	Next() *EndpointDiagnostic
	HasNext() bool
}

// EndpointDiagnostics returns the state of every endpoint of the running
// service, sorted by tag; empty when no service is running. It reads cached
// state only (see adapter.EndpointConnectionReporter).
func (s *CommandServer) EndpointDiagnostics() EndpointDiagnosticIterator {
	var result []*EndpointDiagnostic
	instance := s.StartedService.Instance()
	if instance != nil && instance.Box() != nil {
		for _, endpoint := range instance.Box().Endpoint().Endpoints() {
			diagnostic := &EndpointDiagnostic{
				Tag:  endpoint.Tag(),
				Type: endpoint.Type(),
			}
			if reporter, loaded := endpoint.(adapter.EndpointConnectionReporter); loaded {
				state := reporter.ConnectionState()
				diagnostic.State = state.State
				diagnostic.Connected = state.Connected
				diagnostic.Detail = state.Detail
			}
			result = append(result, diagnostic)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Tag < result[j].Tag
	})
	return newIterator(result)
}
