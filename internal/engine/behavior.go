package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"fox-dpi/internal/flow"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxProfiles = 1024

type sample struct {
	At          time.Time
	Bytes       uint64
	Destination string
}
type profile struct {
	Samples []sample
}
type baseline struct {
	Version  int
	Profiles map[string]*profile
}
type analysis struct {
	mu       sync.Mutex
	rules    *Rules
	cooldown map[string]time.Time
	state    *baseline
	path     string
}

func (e *Engine) EnableAnalysis(rules *Rules, learn bool, path string) error {
	a := &analysis{rules: rules, path: path, cooldown: make(map[string]time.Time)}
	if learn {
		a.state = &baseline{1, make(map[string]*profile)}
		if path != "" {
			f, err := os.Open(path)
			if err == nil {
				defer f.Close()
				raw, err := io.ReadAll(io.LimitReader(f, 16<<20+1))
				if err != nil || len(raw) > 16<<20 || json.Unmarshal(raw, a.state) != nil || a.state.Version != 1 || a.state.Profiles == nil || len(a.state.Profiles) > maxProfiles {
					return errors.New("invalid behavior state")
				}
				for _, v := range a.state.Profiles {
					if v == nil || len(v.Samples) > 32 {
						return errors.New("invalid behavior profile")
					}
				}
			} else if !os.IsNotExist(err) {
				return err
			}
		}
	}
	if e.session == "" {
		e.EnableTimeline(nil)
	}
	if e.worker != nil {
		e.worker.OrderEvents()
	}
	e.analysis = a
	return nil
}
func (a *analysis) save() error {
	if a == nil || a.path == "" || a.state == nil {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(a.path), ".foxdpi-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(a.state)
	if closeErr := tmp.Close(); err != nil {
		return err
	} else if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), a.path)
}

func identity(f *flow.Flow) string {
	key := f.InitiatorIP.String()
	if o := f.Observation; o != nil && o.Status == "matched" {
		if !o.LocalFirst {
			return ""
		}
		key += "|" + strings.ToLower(o.Name)
	}
	return key
}

// score uses only prior observations. Inbound local sockets and late events
// cannot contaminate the initiator's history.
func (b *baseline) score(f *flow.Flow, d map[string]string) (bool, bool) {
	key := identity(f)
	if key == "" {
		return false, false
	}
	dest := strings.TrimSuffix(strings.ToLower(f.L7Metadata.Host), ".")
	if dest == "" || dest == "direct-ip" || len(dest) > 253 {
		dest = f.ResponderIP().String()
	}
	p := b.Profiles[key]
	if p == nil {
		if len(b.Profiles) >= maxProfiles {
			var oldest string
			var t time.Time
			for k, v := range b.Profiles {
				if len(v.Samples) == 0 {
					oldest = k
					break
				}
				last := v.Samples[len(v.Samples)-1].At
				if oldest == "" || last.Before(t) || last.Equal(t) && k < oldest {
					oldest, t = k, last
				}
			}
			delete(b.Profiles, oldest)
		}
		p = &profile{}
		b.Profiles[key] = p
	}
	vals := p.Samples
	if len(vals) > 0 && f.LastSeen.Before(vals[len(vals)-1].At) {
		d["baseline"] = "late"
		return false, false
	}
	for len(vals) > 0 && f.LastSeen.Sub(vals[0].At) > 24*time.Hour {
		vals = vals[1:]
	}
	var sizes [32]uint64
	var hosts [32]string
	for i, s := range vals {
		sizes[i] = s.Bytes
		hosts[i] = s.Destination
	}
	slices.Sort(hosts[:len(vals)])
	unique := slices.Compact(hosts[:len(vals)])
	n := len(vals)
	d["prior_flows"] = strconv.Itoa(n)
	d["prior_destinations"] = strconv.Itoa(len(unique))
	if n > 1 {
		d["mean_interval_ms"] = strconv.FormatInt(vals[n-1].At.Sub(vals[0].At).Milliseconds()/int64(n-1), 10)
	}
	novel, unusual := false, false
	if n >= 8 {
		slices.Sort(sizes[:n])
		median := sizes[n/2]
		novel = !slices.Contains(unique, dest)
		d["new_destination"] = strconv.FormatBool(novel)
		d["median_src_bytes"] = strconv.FormatUint(median, 10)
		unusual = novel && f.ClientBytes >= 1<<20 && f.ClientBytes/8 > median
	} else {
		d["baseline"] = "learning"
	}
	if !unusual {
		if n == 32 {
			copy(vals, vals[1:])
			vals = vals[:31]
		}
		vals = append(vals, sample{f.LastSeen, f.ClientBytes, dest})
	}
	p.Samples = vals
	return novel, unusual
}

func (e *Engine) analyze(f *flow.Flow, d map[string]string) {
	a := e.analysis
	a.mu.Lock()
	defer a.mu.Unlock()
	novel := false
	if a.state != nil {
		var unusual bool
		novel, unusual = a.state.score(f, d)
		if unusual {
			e.emitFinding(f, "UNUSUAL_TRANSFER", "WARN", fmt.Sprintf("New destination and %d initiator bytes (median %s)", f.ClientBytes, d["median_src_bytes"]), d)
		}
	}
	if a.rules == nil {
		return
	}
	for _, r := range a.rules.Rules {
		if !r.matches(f, novel) {
			continue
		}
		if r.Cooldown > 0 {
			k := r.ID + "|" + identity(f)
			if last, ok := a.cooldown[k]; ok && f.LastSeen.Sub(last) < r.Cooldown {
				continue
			}
			if len(a.cooldown) >= 4096 {
				for key, last := range a.cooldown {
					if f.LastSeen.Sub(last) >= 24*time.Hour {
						delete(a.cooldown, key)
					}
				}
			}
			if len(a.cooldown) < 4096 {
				a.cooldown[k] = f.LastSeen
			}
		}
		e.emitFinding(f, r.ID, r.Severity, r.Description, d)
	}
}
