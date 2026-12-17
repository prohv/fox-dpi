package test

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"fox-dpi/internal/capture"
	"fox-dpi/internal/engine"
	"fox-dpi/internal/flow"
	"fox-dpi/internal/sink"
	"github.com/google/gopacket/layers"
)

// Every timed batch starts with an empty table. Time includes drain without sink formatting.
func BenchmarkFreshFlows(b *testing.B) {
	const n = 256
	frames := make([][]byte, 0, n*2)
	var size int64
	src, dst := net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.2")
	for i := 0; i < n; i++ {
		host := fmt.Sprintf("app-%d.example.test", i)
		port := uint16(20000 + i)
		if i%2 == 0 {
			h := buildTestTLSClientHello(host)
			frames = append(frames, serializeTCPWithSeq(src, dst, port, 443, 100, false, true, h[:15]), serializeTCPWithSeq(src, dst, port, 443, 115, false, true, h[15:]))
		} else {
			frames = append(frames, serializeFrame(src, dst, port, 80, true, false, true, false, false, []byte("GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")))
		}
	}
	for _, p := range frames {
		size += int64(len(p))
	}
	now := time.Now()
	eng, err := engine.NewEngine(layers.LinkTypeEthernet, flow.DefaultEvictionConfig())
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(size)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hits := 0
		for _, p := range frames {
			f, err := eng.ProcessFrame(p, now)
			if err != nil {
				b.Fatal(err)
			}
			if f.L7Identified && f.L7Metadata.Host != "" {
				hits++
			}
		}
		if got := eng.Table().DrainAll(nil); got != n || hits != n {
			b.Fatalf("flows=%d identified=%d", got, hits)
		}
	}
	b.ReportMetric(float64(len(frames))*float64(b.N)/b.Elapsed().Seconds(), "frames/s")
}

// Includes PCAP reads, engine startup, flushing and sink close.
func BenchmarkOfflineFile(b *testing.B) {
	cfg := sink.DefaultFileSinkConfig(b.TempDir())
	cfg.MaxSizeBytes = 1 << 20
	path := filepath.Join(fixtureDir, "sample.pcap")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		src, err := capture.OpenOffline(path)
		if err != nil {
			b.Fatal(err)
		}
		out, err := sink.NewFileSink(cfg)
		if err != nil {
			b.Fatal(err)
		}
		e, err := engine.NewEngine(src.LinkType(), flow.DefaultEvictionConfig(), out)
		if err != nil {
			b.Fatal(err)
		}
		if err = e.Run(context.Background(), src); err != nil {
			b.Fatal(err)
		}
		src.Close()
		if err = e.Close(); err != nil {
			b.Fatal(err)
		}
		m := e.Metrics()
		if m.TotalPackets != 50 || m.DropPackets != 0 || m.EmittedFlows != 11 || m.DroppedFlows+m.DroppedAlerts != 0 {
			b.Fatalf("%+v", m)
		}
	}
}

// BenchmarkInspectionModes keeps transport mix and output identical across
// feature switches. Each iteration parses fresh ClientHellos and drains events.
func BenchmarkInspectionModes(b *testing.B) {
	src, dst := net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.2")
	var frames [][]byte
	for i := 0; i < 100; i++ {
		port := uint16(30000 + i)
		host := fmt.Sprintf("app-%d.example.test", i)
		hello := buildTestTLSClientHello(host)
		frames = append(frames, serializeTCPWithSeq(src, dst, port, 443, 100, true, false, hello))
		for j := 0; j < 19; j++ {
			frames = append(frames, serializeTCPWithSeq(src, dst, port, 443, uint32(100+len(hello)+j*256), true, false, make([]byte, 256)))
		}
	}
	for _, mode := range []string{"default", "timeline", "fingerprints", "behavior", "all"} {
		b.Run(mode, func(b *testing.B) {
			e, err := engine.NewEngine(layers.LinkTypeEthernet, flow.DefaultEvictionConfig())
			if err != nil {
				b.Fatal(err)
			}
			if mode == "timeline" {
				e.EnableTimeline(nil)
			}
			if mode == "fingerprints" || mode == "all" {
				e.EnableFingerprints()
			}
			if mode == "behavior" || mode == "all" {
				var rules *engine.Rules
				if mode == "all" {
					rules = &engine.Rules{Version: 1, Rules: []engine.Rule{{ID: "CONTROL", Protocol: "TLS", Domain: "absent.test", Severity: "INFO"}}}
				}
				if err = e.EnableAnalysis(rules, true, ""); err != nil {
					b.Fatal(err)
				}
			}
			ts := time.Unix(1700000000, 0)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for _, pkt := range frames {
					f, err := e.ProcessFrame(pkt, ts)
					if err != nil || !f.L7Identified {
						b.Fatal("missing TLS", err)
					}
				}
				// The benchmark uses the no-op sink, whose Close leaves counters intact.
				if err := e.Close(); err != nil {
					b.Fatal(err)
				}
				ts = ts.Add(time.Second)
			}
			b.StopTimer()
			m := e.Metrics()
			if m.EmittedFlows != uint64(100*b.N) || m.EmittedAlerts != 0 || m.DropPackets != 0 {
				b.Fatal(m)
			}
			b.ReportMetric(float64(len(frames)*b.N)/b.Elapsed().Seconds(), "frames/s")
		})
	}
}
