package engine

import (
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// Fixed TCP handshake RTT histogram bounds in nanoseconds (5ms..1s).
var rttBucketBoundsNs = [8]int64{
	int64(5 * time.Millisecond),
	int64(10 * time.Millisecond),
	int64(25 * time.Millisecond),
	int64(50 * time.Millisecond),
	int64(100 * time.Millisecond),
	int64(250 * time.Millisecond),
	int64(500 * time.Millisecond),
	int64(1000 * time.Millisecond),
}

var rttBucketLabels = [8]string{
	"0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1.0",
}

type alertRuleMeta struct {
	rule     string
	severity string
}

var knownAlertRules = [15]alertRuleMeta{
	{rule: "PROTOCOL_PADDING_EVASION", severity: "HIGH"},
	{rule: "PORT_SPOOF_HTTP", severity: "HIGH"},
	{rule: "HTTP_DUPLICATE_HOST", severity: "WARN"},
	{rule: "DIRECT_IP_HTTPS", severity: "WARN"},
	{rule: "PORT_SPOOF_TLS", severity: "WARN"},
	{rule: "SUSPICIOUS_HIGH_PORT_TLS", severity: "HIGH"},
	{rule: "DNS_TUNNELING_EXFILTRATION", severity: "HIGH"},
	{rule: "ANOMALOUS_DNS_PORT", severity: "INFO"},
	{rule: "CLOUD_METADATA_SSRF", severity: "HIGH"},
	{rule: "ANOMALOUS_NON_TLS_PORT_443", severity: "HIGH"},
	{rule: "TCP_ILLEGAL_FLAGS", severity: "HIGH"},
	{rule: "SSRF_INTERNAL_EGRESS", severity: "HIGH"},
	{rule: "PLAINTEXT_SECRET_LEAK", severity: "HIGH"},
	{rule: "RECON_SENSITIVE_FILE_PROBE", severity: "WARN"},
	{rule: "AI_AGENT_SUSPICIOUS_EXFIL", severity: "HIGH"},
}

// promStats holds lock-free, zero-allocation atomic counters for Prometheus exposition.
type promStats struct {
	additional uint64
	l7TLS      uint64
	l7HTTP     uint64
	l7DNS      uint64
	l7QUIC     uint64
	l7Other    uint64

	alerts [len(knownAlertRules)]uint64

	rttBuckets [9]uint64 // 8 finite buckets + +Inf
	rttSumNs   uint64
	rttCount   uint64
}

func (p *promStats) recordL7(proto string) {
	switch proto {
	case "TLS":
		atomic.AddUint64(&p.l7TLS, 1)
	case "HTTP":
		atomic.AddUint64(&p.l7HTTP, 1)
	case "DNS":
		atomic.AddUint64(&p.l7DNS, 1)
	case "QUIC":
		atomic.AddUint64(&p.l7QUIC, 1)
	default:
		if proto != "" {
			atomic.AddUint64(&p.l7Other, 1)
		}
	}
}

func (p *promStats) recordAlert(rule string) {
	for i := range knownAlertRules {
		if knownAlertRules[i].rule == rule {
			atomic.AddUint64(&p.alerts[i], 1)
			return
		}
	}
	atomic.AddUint64(&p.additional, 1)
}

func (p *promStats) recordHandshakeRTT(d time.Duration) {
	if d < 0 {
		return
	}
	ns := int64(d)
	atomic.AddUint64(&p.rttSumNs, uint64(ns))
	atomic.AddUint64(&p.rttCount, 1)
	for i, bound := range rttBucketBoundsNs {
		if ns <= bound {
			atomic.AddUint64(&p.rttBuckets[i], 1)
		}
	}
	atomic.AddUint64(&p.rttBuckets[8], 1)
}

// WritePrometheus writes bounded-cardinality engine metrics in Prometheus text exposition format (0.0.4).
func (e *Engine) WritePrometheus(w io.Writer) {
	m := e.Metrics()

	fmt.Fprintln(w, "# HELP foxdpi_packets_total Total packets processed by the engine.")
	fmt.Fprintln(w, "# TYPE foxdpi_packets_total counter")
	fmt.Fprintf(w, "foxdpi_packets_total %d\n", m.TotalPackets)

	fmt.Fprintln(w, "# HELP foxdpi_bytes_total Total wire bytes processed by the engine.")
	fmt.Fprintln(w, "# TYPE foxdpi_bytes_total counter")
	fmt.Fprintf(w, "foxdpi_bytes_total %d\n", m.TotalBytes)

	fmt.Fprintln(w, "# HELP foxdpi_packet_drops_total Total malformed or unsupported packets dropped.")
	fmt.Fprintln(w, "# TYPE foxdpi_packet_drops_total counter")
	fmt.Fprintf(w, "foxdpi_packet_drops_total %d\n", m.DropPackets)

	fmt.Fprintln(w, "# HELP foxdpi_active_flows Current number of active flows in the flow table.")
	fmt.Fprintln(w, "# TYPE foxdpi_active_flows gauge")
	fmt.Fprintf(w, "foxdpi_active_flows %d\n", m.ActiveFlows)

	fmt.Fprintln(w, "# HELP foxdpi_evicted_flows_total Total flows evicted from the flow table.")
	fmt.Fprintln(w, "# TYPE foxdpi_evicted_flows_total counter")
	fmt.Fprintf(w, "foxdpi_evicted_flows_total %d\n", m.EvictedFlows)

	fmt.Fprintln(w, "# HELP foxdpi_emitted_flows_total Total flow records emitted to the telemetry sink.")
	fmt.Fprintln(w, "# TYPE foxdpi_emitted_flows_total counter")
	fmt.Fprintf(w, "foxdpi_emitted_flows_total %d\n", m.EmittedFlows)

	fmt.Fprintln(w, "# HELP foxdpi_dropped_flows_total Total flow records dropped due to sink backpressure.")
	fmt.Fprintln(w, "# TYPE foxdpi_dropped_flows_total counter")
	fmt.Fprintf(w, "foxdpi_dropped_flows_total %d\n", m.DroppedFlows)

	fmt.Fprintln(w, "# HELP foxdpi_emitted_alerts_total Total security alerts emitted to the telemetry sink.")
	fmt.Fprintln(w, "# TYPE foxdpi_emitted_alerts_total counter")
	fmt.Fprintf(w, "foxdpi_emitted_alerts_total %d\n", m.EmittedAlerts)

	fmt.Fprintln(w, "# HELP foxdpi_dropped_alerts_total Total security alerts dropped due to sink backpressure.")
	fmt.Fprintln(w, "# TYPE foxdpi_dropped_alerts_total counter")
	fmt.Fprintf(w, "foxdpi_dropped_alerts_total %d\n", m.DroppedAlerts)

	fmt.Fprintln(w, "# HELP foxdpi_l7_flows_total Flows classified by Layer 7 protocol.")
	fmt.Fprintln(w, "# TYPE foxdpi_l7_flows_total counter")
	fmt.Fprintf(w, "foxdpi_l7_flows_total{protocol=\"TLS\"} %d\n", atomic.LoadUint64(&e.prom.l7TLS))
	fmt.Fprintf(w, "foxdpi_l7_flows_total{protocol=\"HTTP\"} %d\n", atomic.LoadUint64(&e.prom.l7HTTP))
	fmt.Fprintf(w, "foxdpi_l7_flows_total{protocol=\"DNS\"} %d\n", atomic.LoadUint64(&e.prom.l7DNS))
	fmt.Fprintf(w, "foxdpi_l7_flows_total{protocol=\"QUIC\"} %d\n", atomic.LoadUint64(&e.prom.l7QUIC))
	fmt.Fprintf(w, "foxdpi_l7_flows_total{protocol=\"OTHER\"} %d\n", atomic.LoadUint64(&e.prom.l7Other))

	fmt.Fprintln(w, "# HELP foxdpi_security_alerts_total Security alerts fired by rule and severity.")
	fmt.Fprintln(w, "# TYPE foxdpi_security_alerts_total counter")
	fmt.Fprintf(w, "foxdpi_additional_findings_total %d\n", atomic.LoadUint64(&e.prom.additional))
	for i, meta := range knownAlertRules {
		fmt.Fprintf(w, "foxdpi_security_alerts_total{rule=%q,severity=%q} %d\n",
			meta.rule, meta.severity, atomic.LoadUint64(&e.prom.alerts[i]))
	}

	fmt.Fprintln(w, "# HELP foxdpi_tcp_handshake_rtt_seconds TCP 3-way handshake round-trip time distribution.")
	fmt.Fprintln(w, "# TYPE foxdpi_tcp_handshake_rtt_seconds histogram")
	for i, lbl := range rttBucketLabels {
		fmt.Fprintf(w, "foxdpi_tcp_handshake_rtt_seconds_bucket{le=%q} %d\n",
			lbl, atomic.LoadUint64(&e.prom.rttBuckets[i]))
	}
	fmt.Fprintf(w, "foxdpi_tcp_handshake_rtt_seconds_bucket{le=\"+Inf\"} %d\n",
		atomic.LoadUint64(&e.prom.rttBuckets[8]))
	fmt.Fprintf(w, "foxdpi_tcp_handshake_rtt_seconds_sum %.9f\n",
		float64(atomic.LoadUint64(&e.prom.rttSumNs))/1e9)
	fmt.Fprintf(w, "foxdpi_tcp_handshake_rtt_seconds_count %d\n",
		atomic.LoadUint64(&e.prom.rttCount))
}

// MetricsHandler returns an HTTP handler exposing /metrics and /healthz.
func (e *Engine) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		e.WritePrometheus(w)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}
