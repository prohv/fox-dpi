package engine

import (
	"crypto/rand"
	"encoding/hex"
	"fox-dpi/internal/flow"
	"fox-dpi/internal/owner"
	"strconv"
	"strings"
	"time"
)

// EnableTimeline enables joinable events. Call before starting capture.
func (e *Engine) EnableTimeline(cache *owner.Cache) {
	var id [12]byte
	rand.Read(id[:])
	e.session = hex.EncodeToString(id[:])
	e.owners = cache
}

func (e *Engine) observe(f *flow.Flow) {
	if f.Observation == nil {
		e.nextID++
		f.Observation = &flow.Observation{ID: e.session + "-" + strconv.FormatUint(e.nextID, 10)}
	}
	o := f.Observation
	if e.owners == nil || o.Status == "ambiguous" {
		return
	}
	m := e.owners.Lookup(f.Key, f.FirstSeen, f.LastSeen)
	if m.Status == "unavailable" || m.Status == "expired" {
		if o.Status == "" {
			f.Observation = &flow.Observation{ID: o.ID, Status: m.Status}
		}
		return
	}
	first := m.Local.Addr() == f.InitiatorIP && m.Local.Port() == f.InitiatorPort
	if o.Status == "matched" {
		if o.PID == m.PID && o.Name == m.Name && first == o.LocalFirst {
			return
		}
		m = owner.Match{Status: "ambiguous", At: m.At}
	}
	f.Observation = &flow.Observation{ID: o.ID, Name: m.Name, PID: m.PID, Status: m.Status, At: m.At, LocalFirst: first}
}

func eventDetails(f *flow.Flow) map[string]string {
	capacity := 0
	if f.Observation != nil {
		capacity = 14
	}
	d := f.L7Metadata.EventDetails(capacity)
	if path, ok := d["path"]; ok {
		if base, _, found := strings.Cut(path, "?"); found {
			d["path"] = base + "?[redacted]"
		}
	}
	if o := f.Observation; o != nil {
		d["flow_id"] = o.ID
		if f.L7Metadata.Host != "" {
			d["observed_host"] = f.L7Metadata.Host
		}
		d["first_seen"] = f.FirstSeen.UTC().Format(time.RFC3339Nano)
		d["src_bytes"] = strconv.FormatUint(f.ClientBytes, 10)
		d["dst_bytes"] = strconv.FormatUint(f.ServerBytes, 10)
		if o.Status != "" {
			d["ownership"] = o.Status
		}
		if o.Status == "matched" {
			d["process"] = o.Name
			d["pid"] = strconv.Itoa(o.PID)
			d["observed_at"] = o.At.UTC().Format(time.RFC3339Nano)
			out, in := f.ClientBytes, f.ServerBytes
			if !o.LocalFirst {
				out, in = in, out
			}
			d["out_bytes"] = strconv.FormatUint(out, 10)
			d["in_bytes"] = strconv.FormatUint(in, 10)
		}
	}
	return d
}
