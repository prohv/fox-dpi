package engine

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fox-dpi/internal/flow"

	"github.com/google/gopacket/layers"
)

func TestWritePrometheusAndHandler(t *testing.T) {
	eng, err := NewEngine(layers.LinkTypeEthernet, flow.DefaultEvictionConfig())
	if err != nil {
		t.Fatalf("failed to init engine: %v", err)
	}
	defer eng.Close()

	eng.prom.recordL7("TLS")
	eng.prom.recordL7("HTTP")
	eng.prom.recordAlert("CLOUD_METADATA_SSRF")
	eng.prom.recordHandshakeRTT(12 * time.Millisecond)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	eng.MetricsHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	ct := rec.Header().Get("Content-Type")
	if !strings.Contains(ct, "text/plain; version=0.0.4") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}

	body := rec.Body.String()
	expected := []string{
		"foxdpi_packets_total 0",
		`foxdpi_l7_flows_total{protocol="TLS"} 1`,
		`foxdpi_l7_flows_total{protocol="HTTP"} 1`,
		`foxdpi_security_alerts_total{rule="CLOUD_METADATA_SSRF",severity="HIGH"} 1`,
		`foxdpi_tcp_handshake_rtt_seconds_bucket{le="0.005"} 0`,
		`foxdpi_tcp_handshake_rtt_seconds_bucket{le="0.025"} 1`,
		`foxdpi_tcp_handshake_rtt_seconds_bucket{le="+Inf"} 1`,
		"foxdpi_tcp_handshake_rtt_seconds_count 1",
	}
	for _, want := range expected {
		if !strings.Contains(body, want) {
			t.Errorf("expected %q in Prometheus output:\n%s", want, body)
		}
	}

	hReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hRec := httptest.NewRecorder()
	eng.MetricsHandler().ServeHTTP(hRec, hReq)
	if hRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for /healthz, got %d", hRec.Code)
	}
}

func BenchmarkPromStatsRecord(b *testing.B) {
	var p promStats
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p.recordL7("TLS")
		p.recordAlert("CLOUD_METADATA_SSRF")
		p.recordHandshakeRTT(15 * time.Millisecond)
	}
}
