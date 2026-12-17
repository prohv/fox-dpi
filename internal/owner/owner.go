// Package owner correlates local socket snapshots with observed flows.
package owner

import (
	"context"
	"net/netip"
	"sync/atomic"
	"time"

	"fox-dpi/internal/flow"
)

type Match struct {
	Name   string
	PID    int
	Local  netip.AddrPort
	At     time.Time
	Status string
}
type table map[flow.FlowKey]Match

func (t table) add(a, b netip.AddrPort, proto uint8, pid int, name string, at time.Time) {
	if !a.IsValid() || !b.IsValid() || pid <= 0 || name == "" || a.Port() == 0 || b.Port() == 0 {
		return
	}
	key := flow.NewFlowKey(a.Addr().Unmap(), a.Port(), b.Addr().Unmap(), b.Port(), proto)
	m := Match{name, pid, netip.AddrPortFrom(a.Addr().Unmap(), a.Port()), at, "matched"}
	if old, ok := t[key]; ok && (old.Local != m.Local || old.PID != pid || old.Name != name) {
		m = Match{Status: "ambiguous", At: at}
	}
	if len(t) < 32768 {
		t[key] = m
	}
}

type Cache struct{ latest atomic.Pointer[table] }

func Start(ctx context.Context) *Cache {
	c := new(Cache)
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			rows := snapshot(ctx)
			if len(rows) >= 32768 {
				rows = nil
			}
			c.latest.Store(&rows)
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return c
}

// Only observations during a flow's lifetime are eligible. Never guess from a port alone.
func (c *Cache) Lookup(k flow.FlowKey, start, end time.Time) Match {
	if t := c.latest.Load(); t != nil {
		if m, ok := (*t)[k]; ok {
			if m.At.Before(start) || m.At.After(end) || end.Sub(m.At) > 3*time.Second {
				return Match{Status: "expired"}
			}
			return m
		}
	}
	return Match{Status: "unavailable"}
}
