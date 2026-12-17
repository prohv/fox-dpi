package test

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"fox-dpi/internal/engine"
	"fox-dpi/internal/flow"
	"fox-dpi/internal/history"
	"fox-dpi/internal/sink"
	"github.com/google/gopacket/layers"
)

// Exercise one hour of capture timestamps, including simultaneous live snapshots,
// restart, TLS record fragmentation, rules, gzip rotation and a timeline join.
func TestInvestigation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yaml")
	if err := os.WriteFile(path, []byte("version: 1\nrules:\n  - id: REVIEW\n    severity: INFO\n    protocol: TLS\n    domain: review.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rules, err := engine.LoadRules(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := sink.DefaultFileSinkConfig(dir)
	cfg.MaxSizeBytes = 64 << 10
	src, dst := net.ParseIP("192.0.2.11"), net.ParseIP("198.51.100.11")
	for run := 0; run < 2; run++ {
		fs, err := sink.NewFileSink(cfg)
		if err != nil {
			t.Fatal(err)
		}
		e, err := engine.NewEngine(layers.LinkTypeEthernet, flow.DefaultEvictionConfig(), fs)
		if err != nil {
			t.Fatal(err)
		}
		e.EnableFingerprints()
		if err = e.EnableAnalysis(rules, true, filepath.Join(dir, "profile.json")); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 32; i++ {
				e.ActiveFlows(12)
				e.Metrics()
			}
		}()
		for i := 0; i < 1800; i++ {
			host := fmt.Sprintf("app-%d.example.test", i%5)
			if i == 1421 {
				host = "sub.review.test"
			}
			ts := time.Unix(1700000000+int64(run*1800+i), 0)
			hello := buildTestTLSClientHello(host)
			split := 15 + i%20
			first := append([]byte{22, 3, 3, 0, byte(split - 5)}, hello[5:split]...)
			last := append([]byte{22, 3, 3, 0, byte(len(hello) - split)}, hello[split:]...)
			port := uint16(20000 + i)
			for j, p := range [][]byte{first, last} {
				seq := uint32(100 + j*len(first))
				if _, err = e.ProcessFrame(serializeTCPWithSeq(src, dst, port, 443, seq, true, false, p), ts); err != nil {
					t.Fatal(err)
				}
			}
		}
		wg.Wait()
		if err = e.Close(); err != nil {
			t.Fatal(err)
		}
		if m := e.Metrics(); m.DroppedAlerts+m.DroppedFlows != 0 || m.EmittedFlows != 1800 || m.EmittedAlerts != 1 {
			t.Fatalf("%+v", m)
		}
	}
	rows, err := history.Read(context.Background(), dir, history.Query{Rule: "REVIEW", Limit: 10})
	if err != nil || len(rows) != 2 {
		t.Fatal(len(rows), err)
	}
	if rows[0].Details["flow_id"] == rows[1].Details["flow_id"] {
		t.Fatal("ID collision")
	}
	for _, r := range rows {
		if r.Details["ja4"] == "" {
			t.Fatal("missing fingerprint")
		}
		related, err := history.Read(context.Background(), dir, history.Query{FlowID: r.Details["flow_id"], Limit: 5})
		if err != nil || len(related) != 2 {
			t.Fatal(len(related), err)
		}
	}
}
