package flow

import (
	"net/netip"
	"sort"
	"sync"
	"time"

	"fox-dpi/internal/reassembly"
)

// NumShards must be a power of 2 for fast bitwise masking.
const NumShards = 64

type FlowShard struct {
	mu    sync.RWMutex
	flows map[FlowKey]*Flow
	last  *Flow // Most recently accessed entry, guarded by mu.
}

// FlowTable manages active flows across 64 concurrent shards.
type FlowTable struct {
	shards [NumShards]FlowShard
}

// NewFlowTable initializes pre-allocated shard maps.
func NewFlowTable() *FlowTable {
	table := &FlowTable{}
	for i := 0; i < NumShards; i++ {
		table.shards[i].flows = make(map[FlowKey]*Flow, 16)
	}
	return table
}

func (t *FlowTable) shardIndex(key FlowKey) int {
	return int(key.Hash() & (NumShards - 1))
}

// GetOrCreate finds the existing flow or initializes a new record with the packet's endpoints.
func (t *FlowTable) GetOrCreate(key FlowKey, srcIP netip.Addr, srcPort uint16, length int, tcpFlags uint8, ts time.Time) *Flow {
	return t.GetOrCreateWithEvict(key, srcIP, srcPort, length, tcpFlags, ts, nil)
}

// GetOrCreateWithEvict finds the existing flow or initializes a new record.
// If an existing flow is closing and a new SYN arrives (rapid port reuse), the old flow is flushed via onEvict and a fresh flow epoch begins.
func (t *FlowTable) GetOrCreateWithEvict(key FlowKey, srcIP netip.Addr, srcPort uint16, length int, tcpFlags uint8, ts time.Time, onEvict func(*Flow)) *Flow {
	f, shard := t.LockFlow(key, srcIP, srcPort, length, tcpFlags, ts, onEvict)
	shard.Unlock()
	return f
}

// Unlock releases the shard after all packet metadata updates finish.
func (s *FlowShard) Unlock() { s.mu.Unlock() }

func (t *FlowTable) LockFlow(key FlowKey, srcIP netip.Addr, srcPort uint16, length int, tcpFlags uint8, ts time.Time, onEvict func(*Flow)) (*Flow, *FlowShard) {
	idx := t.shardIndex(key)
	shard := &t.shards[idx]

	shard.mu.Lock()

	flow := shard.last
	if flow == nil || flow.Key != key {
		flow = shard.flows[key]
		shard.last = flow
	}
	if flow == nil {
		flow = NewFlow(key, srcIP, srcPort, length, tcpFlags, ts)
		shard.flows[key] = flow
		shard.last = flow
		return flow, shard
	}

	// RFC 793/9293 Rapid port reuse epoch detection:
	// If the existing connection was closing/closed and a new SYN arrives, start a new flow incarnation.
	if flow.Closing && (tcpFlags&flagSYN) != 0 && (tcpFlags&flagACK) == 0 {
		if onEvict != nil {
			onEvict(flow)
		}
		if flow.Reassembler != nil {
			reassembly.PutReassembler(flow.Reassembler)
			flow.Reassembler = nil
		}
		flow = NewFlow(key, srcIP, srcPort, length, tcpFlags, ts)
		shard.flows[key] = flow
		shard.last = flow
		return flow, shard
	}

	flow.Update(srcIP, srcPort, length, tcpFlags, ts)
	return flow, shard
}

// Get looks up a flow under read lock.
func (t *FlowTable) Get(key FlowKey) (*Flow, bool) {
	idx := t.shardIndex(key)
	shard := &t.shards[idx]

	shard.mu.RLock()
	defer shard.mu.RUnlock()

	flow, exists := shard.flows[key]
	return flow, exists
}

// SnapshotActiveFlows extracts up to max active flows across all shards.
func (t *FlowTable) SnapshotActiveFlows(max int) []*Flow {
	if max <= 0 {
		max = 256
	}
	out := make([]*Flow, 0, max)
	for i := 0; i < NumShards && len(out) < max; i++ {
		shard := &t.shards[i]
		shard.mu.RLock()
		for _, f := range shard.flows {
			snapshot := *f
			snapshot.Reassembler = nil
			out = append(out, &snapshot)
			if len(out) >= max {
				break
			}
		}
		shard.mu.RUnlock()
	}
	return out
}

// Count returns the aggregate number of active flows across all shards.
func (t *FlowTable) Count() int {
	total := 0
	for i := 0; i < NumShards; i++ {
		t.shards[i].mu.RLock()
		total += len(t.shards[i].flows)
		t.shards[i].mu.RUnlock()
	}
	return total
}

// EvictExpired sweeps through shards, removing flows exceeding their retention deadline.
func (t *FlowTable) EvictExpired(now time.Time, tcpIdle, udpIdle, closeGrace time.Duration) int {
	return t.EvictExpiredWithCallback(now, tcpIdle, udpIdle, closeGrace, nil)
}

// EvictExpiredWithCallback sweeps through shards, purges expired flows, recycles buffers, and invokes onEvict.
func (t *FlowTable) EvictExpiredWithCallback(now time.Time, tcpIdle, udpIdle, closeGrace time.Duration, onEvict func(*Flow)) int {
	evicted := 0
	for i := 0; i < NumShards; i++ {
		shard := &t.shards[i]

		shard.mu.Lock()
		for key, f := range shard.flows {
			if f.IsExpired(now, tcpIdle, udpIdle, closeGrace) {
				delete(shard.flows, key)
				if shard.last == f {
					shard.last = nil
				}
				if f.Reassembler != nil {
					reassembly.PutReassembler(f.Reassembler)
					f.Reassembler = nil
				}
				if onEvict != nil {
					onEvict(f)
				}
				evicted++
			}
		}
		shard.mu.Unlock()
	}
	return evicted
}

// DrainAll removes and emits all active flows across all shards upon engine shutdown.
func (t *FlowTable) DrainAll(onEvict func(*Flow)) int {
	drained := 0
	for i := 0; i < NumShards; i++ {
		shard := &t.shards[i]

		shard.mu.Lock()
		for key, f := range shard.flows {
			delete(shard.flows, key)
			if shard.last == f {
				shard.last = nil
			}
			if f.Reassembler != nil {
				reassembly.PutReassembler(f.Reassembler)
				f.Reassembler = nil
			}
			if onEvict != nil {
				onEvict(f)
			}
			drained++
		}
		shard.mu.Unlock()
	}
	return drained
}

// DrainOrdered removes flows before scoring them in capture order, independent of map iteration.
func (t *FlowTable) DrainOrdered(emit func(*Flow)) {
	list := make([]*Flow, 0, t.Count())
	t.DrainAll(func(f *Flow) { list = append(list, f) })
	emitOrdered(list, emit)
}

func emitOrdered(list []*Flow, emit func(*Flow)) {
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.LastSeen.Equal(b.LastSeen) {
			if a.Observation == nil || b.Observation == nil {
				return a.Observation == nil && b.Observation != nil
			}
			return a.Observation.ID < b.Observation.ID
		}
		return a.LastSeen.Before(b.LastSeen)
	})
	for _, f := range list {
		emit(f)
	}
}
