// Package history scans existing telemetry without opening a packet source.
package history

import (
	"bufio"
	"compress/gzip"
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"fox-dpi/internal/sink"
)

type Query struct {
	Since, Until                       time.Time
	Process, Destination, Rule, FlowID string
	Limit                              int
}
type Row struct {
	sink.FlowEvent
	Rule     string `json:"rule,omitempty"`
	Severity string `json:"severity,omitempty"`
}
type rows []Row

func (h rows) Len() int { return len(h) }
func (h rows) Less(i, j int) bool {
	a, b := h[i], h[j]
	if !a.Timestamp.Equal(b.Timestamp) {
		return a.Timestamp.Before(b.Timestamp)
	}
	if a.Details["flow_id"] != b.Details["flow_id"] {
		return a.Details["flow_id"] < b.Details["flow_id"]
	}
	if a.Rule != b.Rule {
		return a.Rule < b.Rule
	}
	if a.SrcIP != b.SrcIP {
		return a.SrcIP < b.SrcIP
	}
	return a.SrcPort < b.SrcPort
}
func (h rows) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *rows) Push(v any)   { *h = append(*h, v.(Row)) }
func (h *rows) Pop() any     { a := *h; v := a[len(a)-1]; *h = a[:len(a)-1]; return v }

func (q Query) match(r Row) bool {
	return !r.Timestamp.Before(q.Since) && (q.Until.IsZero() || !r.Timestamp.After(q.Until)) &&
		(q.Process == "" || strings.EqualFold(q.Process, r.Details["process"])) &&
		(q.Destination == "" || q.Destination == r.DstIP || strings.EqualFold(q.Destination, r.Host) || strings.EqualFold(q.Destination, r.Details["sni"])) &&
		(q.Rule == "" || r.Rule == q.Rule) && (q.FlowID == "" || q.FlowID == r.Details["flow_id"])
}

// Read returns partial results and an error if any file or record was unreadable.
func Read(ctx context.Context, dir string, q Query) ([]Row, error) {
	if q.Limit < 1 || q.Limit > 10000 {
		return nil, errors.New("limit must be 1..10000")
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	chosen := map[string]string{}
	for _, file := range files {
		name := file.Name()
		if !file.Type().IsRegular() || (!strings.HasPrefix(name, "flows.") && !strings.HasPrefix(name, "alerts.")) {
			continue
		}
		base := strings.TrimSuffix(name, ".gz")
		if !strings.HasSuffix(base, ".jsonl") {
			continue
		}
		// During compression the uncompressed source is the complete copy.
		if _, ok := chosen[base]; !ok || base == name {
			chosen[base] = name
		}
	}
	var h rows
	var bad int
	for _, file := range files {
		name := file.Name()
		if chosen[strings.TrimSuffix(name, ".gz")] != name {
			continue
		}
		err := scan(ctx, filepath.Join(dir, name), func(line []byte) {
			var r Row
			if json.Unmarshal(line, &r) != nil || r.Timestamp.IsZero() {
				bad++
				return
			}
			if r.Host == "" {
				r.Host = r.Details["observed_host"]
			}
			if !q.match(r) {
				return
			}
			delete(r.Details, "path")
			delete(r.Details, "user_agent")
			heap.Push(&h, r)
			if len(h) > q.Limit {
				heap.Pop(&h)
			}
		})
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			bad++
		}
	}
	sort.Sort(sort.Reverse(h))
	if bad > 0 {
		return h, fmt.Errorf("incomplete history (%d unreadable files or records)", bad)
	}
	return h, nil
}
func scan(ctx context.Context, path string, visit func([]byte)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer z.Close()
		r = z
	}
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), 128<<10)
	for s.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		visit(s.Bytes())
	}
	return s.Err()
}
