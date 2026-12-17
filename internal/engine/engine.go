package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"fox-dpi/internal/capture"
	"fox-dpi/internal/flow"
	"fox-dpi/internal/owner"
	"fox-dpi/internal/protocol"
	"fox-dpi/internal/reassembly"
	"fox-dpi/internal/sink"

	"github.com/google/gopacket/layers"
)

var cloudMetadataIP = netip.MustParseAddr("169.254.169.254")

// Metrics exposes real-time aggregate packet and flow counters.
type Metrics struct {
	TotalPackets  uint64
	TotalBytes    uint64
	DropPackets   uint64
	ActiveFlows   int
	EvictedFlows  uint64
	EmittedFlows  uint64
	EmittedAlerts uint64
	DroppedFlows  uint64
	DroppedAlerts uint64
}

// Engine orchestrates zero-alloc packet decapsulation and flow table state.
type Engine struct {
	analysis     *analysis
	table        *flow.FlowTable
	decapsulator *capture.Decapsulator
	dispatcher   *protocol.Dispatcher
	quic         *protocol.QUICInspector
	worker       *flow.EvictionWorker
	evictConfig  flow.EvictionConfig
	secConfig    SecurityConfig
	sink         sink.Sink
	prom         promStats
	session      string
	nextID       uint64
	owners       *owner.Cache

	totalPackets uint64
	totalBytes   uint64
	dropPackets  uint64
}

// NewEngine initializes an engine configured for the provided link layer.
func NewEngine(linkType layers.LinkType, cfg flow.EvictionConfig, sinks ...sink.Sink) (*Engine, error) {
	d, err := capture.NewDecapsulator(linkType)
	if err != nil {
		return nil, fmt.Errorf("init decapsulator: %w", err)
	}

	var s sink.Sink = sink.NewNoopSink()
	if len(sinks) > 0 && sinks[0] != nil {
		s = sinks[0]
	}

	tbl := flow.NewFlowTable()
	eng := &Engine{
		table:        tbl,
		decapsulator: d,
		dispatcher:   protocol.NewDispatcher(),
		evictConfig:  cfg,
		secConfig:    DefaultSecurityConfig(),
		sink:         s,
	}

	worker := flow.NewEvictionWorker(tbl, cfg, eng.emitFlowEvent)
	eng.worker = worker

	return eng, nil
}

// SetSecurityConfig updates the engine's port allowlists and detection options.
func (e *Engine) SetSecurityConfig(cfg SecurityConfig) {
	e.secConfig = cfg
}

// Table returns the underlying flow table.
func (e *Engine) Table() *flow.FlowTable {
	return e.table
}

// ProcessFrame decapsulates a single raw frame, reassembles streams, and updates L7 metadata.
func (e *Engine) ProcessFrame(data []byte, ts time.Time) (*flow.Flow, error) {
	atomic.AddUint64(&e.totalPackets, 1)
	atomic.AddUint64(&e.totalBytes, uint64(len(data)))

	pkt, err := e.decapsulator.Decode(data)
	if err != nil {
		atomic.AddUint64(&e.dropPackets, 1)
		return nil, err
	}

	key := flow.NewFlowKey(pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort, pkt.Proto)
	f, shard := e.table.LockFlow(key, pkt.SrcIP, pkt.SrcPort, pkt.Length, pkt.TCPFlags, ts, e.emitFlowEvent)
	defer shard.Unlock()
	if e.session != "" {
		e.observe(f)
	}

	// MITRE T1205: Illegal TCP flag combinations (SYN+FIN or SYN+RST)
	if pkt.Proto == 6 && (!f.AlertEmitted || e.analysis != nil) && (pkt.TCPFlags&capture.FlagSYN) != 0 && (pkt.TCPFlags&(capture.FlagFIN|capture.FlagRST)) != 0 {
		e.emitAlert(f, "TCP_ILLEGAL_FLAGS", "HIGH",
			fmt.Sprintf("Illegal TCP flag combination detected (flags=0x%02x)", pkt.TCPFlags))
	}

	// L7 Inspection Pipeline
	if len(pkt.Payload) > 0 && !f.L7Bypass {
		if pkt.Proto == 17 { // UDP (e.g. DNS, QUIC)
			if e.quic != nil {
				if m, ok := e.quic.Inspect(pkt.Payload, ts, f.Observation.ID); ok {
					if f.L7Metadata.Protocol != "QUIC" {
						e.prom.recordL7("QUIC")
					}
					f.SetL7Metadata(m)
					f.L7ProbeCount++
					f.L7Bypass = m.Details["ja4"] != "" || f.L7ProbeCount >= 4
					return f, nil
				}
				if f.L7Metadata.Protocol == "QUIC" {
					return f, nil
				}
			} else if (pkt.DstPort == 443 || pkt.SrcPort == 443) && len(pkt.Payload) > 0 && (pkt.Payload[0]&0x40 != 0) {
				f.L7Identified = true
				f.L7Bypass = true
				f.SetL7Metadata(protocol.Metadata{
					Protocol: "QUIC",
				})
				e.prom.recordL7("QUIC")
				return f, nil
			}

			verdict, meta, _ := e.dispatcher.Dispatch(pkt.Payload, 17)
			if verdict == protocol.VerdictMatched {
				f.SetL7Metadata(meta)
				e.prom.recordL7(meta.Protocol)
				e.checkSecurityAlerts(f)
			} else if (pkt.DstPort == 123 || pkt.SrcPort == 123) && len(pkt.Payload) >= 48 {
				// NTP (UDP:123): mode 3 (client), 4 (server), or 5 (broadcast)
				mode := pkt.Payload[0] & 0x07
				if mode >= 3 && mode <= 5 {
					f.SetL7Metadata(protocol.Metadata{Protocol: "NTP"})
					e.prom.recordL7("NTP")
				}
			}
		} else if pkt.Proto == 6 { // TCP (e.g. TLS, HTTP)
			if f.L7ProbeCount == 0 {
				if f.Reassembler == nil {
					f.Reassembler = reassembly.GetReassembler(pkt.TCPSeq)
				}
				stream := f.Reassembler.Push(pkt.TCPSeq, pkt.Payload)
				if len(stream) > 0 {
					verdict, meta, _ := e.dispatcher.Dispatch(stream, 6)
					if verdict == protocol.VerdictMatched {
						f.SetL7Metadata(meta)
						e.prom.recordL7(meta.Protocol)
						e.checkSecurityAlerts(f)
					} else if verdict == protocol.VerdictUnknown {
						// MITRE T1571: Non-TLS/non-HTTP protocol masquerading on port 443 (e.g. SSH).
						// Require cleartext evidence even after SYN. Missing records can leave only
						// random ciphertext, which cannot identify the application protocol.
						if (!f.AlertEmitted || e.analysis != nil) && (pkt.DstPort == 443 || pkt.SrcPort == 443) && len(stream) >= 32 {
							if isCleartextNonTLSBanner(stream) {
								e.emitAlert(f, "ANOMALOUS_NON_TLS_PORT_443", "HIGH",
									"Non-TLS protocol traffic detected on HTTPS port 443")
							}
						}
						if len(stream) >= 512 {
							// Free reassembly buffer at 512B, then allow bounded stateless packet re-sampling
							reassembly.PutReassembler(f.Reassembler)
							f.Reassembler = nil
							f.L7ProbeCount = 1
						}
					}
				}
			} else {
				// Adaptive stateless re-sampling past 512B padding threshold (MITRE T1001.003)
				verdict, meta, _ := e.dispatcher.Dispatch(pkt.Payload, 6)
				if verdict == protocol.VerdictMatched {
					f.SetL7Metadata(meta)
					e.prom.recordL7(meta.Protocol)
					e.checkSecurityAlerts(f)
				} else {
					f.L7ProbeCount++
					if f.L7ProbeCount >= 16 {
						f.L7Bypass = true
					}
				}
			}
		}
	}

	return f, nil
}

func (e *Engine) emitAlert(f *flow.Flow, rule, severity, msg string) {
	if e.analysis != nil {
		for i, r := range knownAlertRules {
			if r.rule == rule {
				bit := uint16(1) << i
				if f.FindingMask&bit != 0 {
					return
				}
				f.FindingMask |= bit
				break
			}
		}
	} else if f.AlertEmitted || e.sink == nil {
		return
	}
	f.AlertEmitted = true
	e.emitFinding(f, rule, severity, msg, eventDetails(f))
}

func (e *Engine) emitFinding(f *flow.Flow, rule, severity, msg string, details map[string]string) {
	protoStr := "TCP"
	if f.Key.Proto == 17 {
		protoStr = "UDP"
	}
	e.prom.recordAlert(rule)
	e.sink.EmitAlert(sink.AlertEvent{
		Timestamp: f.LastSeen,
		Rule:      rule,
		Severity:  severity,
		SrcIP:     f.InitiatorIP.String(),
		DstIP:     f.ResponderIP().String(),
		SrcPort:   f.InitiatorPort,
		DstPort:   f.ResponderPort(),
		Protocol:  protoStr,
		Message:   msg,
		Details:   details,
	})
}

func (e *Engine) checkSecurityAlerts(f *flow.Flow) {
	if (f.AlertEmitted && e.analysis == nil) || !f.L7Identified || e.sink == nil {
		return
	}

	respIP := f.ResponderIP()
	respPort := f.ResponderPort()

	// Rule -1: Cloud Metadata Service SSRF (MITRE T1552.005)
	if respIP == cloudMetadataIP {
		e.emitAlert(f, "CLOUD_METADATA_SSRF", "HIGH",
			"Egress to cloud instance metadata service (169.254.169.254)")
		if e.analysis == nil {
			return
		}
	}

	// Rule 0: Protocol Padding Evasion (Junk noise prepended before L7 payload)
	if f.L7Metadata.PaddingOffset > 0 {
		e.emitAlert(f, "PROTOCOL_PADDING_EVASION", "HIGH",
			fmt.Sprintf("Protocol padding detected: %d junk bytes prepended before %s payload", f.L7Metadata.PaddingOffset, f.L7Metadata.Protocol))
		if e.analysis == nil {
			return
		}
	}

	// Rule 0.5: Non-TLS protocol (e.g. SSH) masquerading on HTTPS port 443 (MITRE T1571)
	if f.L7Metadata.Protocol == "SSH" && (f.InitiatorPort == 443 || respPort == 443) {
		e.emitAlert(f, "ANOMALOUS_NON_TLS_PORT_443", "HIGH",
			"Non-TLS protocol traffic detected on HTTPS port 443")
		if e.analysis == nil {
			return
		}
	}

	// Rule 1: HTTP Checks
	if f.L7Metadata.Protocol == "HTTP" {
		if respPort == 443 {
			e.emitAlert(f, "PORT_SPOOF_HTTP", "HIGH",
				"Cleartext HTTP traffic detected on HTTPS port 443")
			if e.analysis == nil {
				return
			}
		}

		if dupHost := f.L7Metadata.DuplicateHost; dupHost != "" {
			e.emitAlert(f, "HTTP_DUPLICATE_HOST", "WARN",
				fmt.Sprintf("Ambiguous HTTP request: duplicate Host header (%s vs %s)", f.L7Metadata.Host, dupHost))
			if e.analysis == nil {
				return
			}
		}

		if e.secConfig.EnableInternalSSRF && isInternalIP(respIP) {
			e.emitAlert(f, "SSRF_INTERNAL_EGRESS", "HIGH",
				fmt.Sprintf("Potential SSRF: HTTP egress to internal/loopback IP %s", respIP))
			if e.analysis == nil {
				return
			}
		}

		if path := f.L7Metadata.Path; path != "" {
			if hasSensitiveQueryParam(path) {
				e.emitAlert(f, "PLAINTEXT_SECRET_LEAK", "HIGH",
					"Sensitive credential or API key detected in cleartext HTTP query string")
				if e.analysis == nil {
					return
				}
			}
			if isReconProbePath(path) {
				e.emitAlert(f, "RECON_SENSITIVE_FILE_PROBE", "WARN",
					fmt.Sprintf("Sensitive configuration/recon probe detected: %s", path))
				if e.analysis == nil {
					return
				}
			}
		}

		if isExfilWebhookHost(f.L7Metadata.Host) {
			e.emitAlert(f, "AI_AGENT_SUSPICIOUS_EXFIL", "HIGH",
				fmt.Sprintf("Outbound request to disposable webhook/exfiltration host %s", f.L7Metadata.Host))
			if e.analysis == nil {
				return
			}
		}
	}

	// Rule 2: TLS Port Checks
	if f.L7Metadata.Protocol == "TLS" {
		// Fast-path: standard HTTPS and infrastructure ports with valid SNI (99% of traffic), exit immediately in 1 cycle
		if e.secConfig.StandardTLSPorts.Has(respPort) && f.L7Metadata.Host != "direct-ip" {
			if isExfilWebhookHost(f.L7Metadata.Host) {
				e.emitAlert(f, "AI_AGENT_SUSPICIOUS_EXFIL", "HIGH",
					fmt.Sprintf("Encrypted TLS connection to disposable webhook/exfiltration host %s", f.L7Metadata.Host))
			}
			return
		}

		if f.L7Metadata.Host == "direct-ip" && e.secConfig.StandardTLSPorts.Has(respPort) {
			e.emitAlert(f, "DIRECT_IP_HTTPS", "WARN",
				fmt.Sprintf("Direct-IP HTTPS connection to %s (omitted SNI extension)", respIP))
			return
		}

		if respPort == 80 || respPort == 8080 {
			e.emitAlert(f, "PORT_SPOOF_TLS", "WARN",
				fmt.Sprintf("Encrypted TLS traffic detected on plain HTTP port %d", respPort))
			return
		}

		// TLS on arbitrary non-standard port (e.g. 4444, 1337 - C2 beaconing)
		e.emitAlert(f, "SUSPICIOUS_HIGH_PORT_TLS", "HIGH",
			fmt.Sprintf("Encrypted TLS traffic detected on non-standard port %d", respPort))
		return
	}

	// Rule 3: DNS Tunneling Exfiltration via High-Entropy QNAME (MITRE T1071.004)
	if f.L7Metadata.Protocol == "DNS" && f.L7Metadata.Role == "query" && f.L7Metadata.Host != "" {
		host := f.L7Metadata.Host
		firstDot := strings.IndexByte(host, '.')
		sublabel := host
		if firstDot != -1 {
			sublabel = host[:firstDot]
		}
		// 2ns Fast-Gate: Normal subdomains (www, api, auth) are <= 45 chars
		if len(sublabel) > 45 {
			entropy := protocol.FastShannonEntropy(sublabel)
			if entropy > 4.2 {
				e.emitAlert(f, "DNS_TUNNELING_EXFILTRATION", "HIGH",
					fmt.Sprintf("Unusually long high-entropy DNS label: entropy %.2f bits/byte (length %d)", entropy, len(sublabel)))
				return
			}
		}
	}

	// Rule 4: DNS on non-standard port (not standard DNS 53, DoT 853, and not LAN multicast 5353 mDNS / 5355 LLMNR)
	if f.L7Metadata.Protocol == "DNS" && f.L7Metadata.Role == "query" && !e.secConfig.StandardDNSPorts.Has(respPort) {
		e.emitAlert(f, "ANOMALOUS_DNS_PORT", "INFO",
			fmt.Sprintf("DNS traffic detected on non-standard port %d", respPort))
		return
	}
}

// isInternalIP reports whether addr is RFC1918 private or loopback with zero heap allocations.
func isInternalIP(addr netip.Addr) bool {
	return addr.IsPrivate() || addr.IsLoopback()
}

// hasSensitiveQueryParam scans HTTP query parameters for cleartext secrets without heap allocations.
func hasSensitiveQueryParam(path string) bool {
	_, query, _ := strings.Cut(path, "?")
	for query != "" {
		var pair string
		pair, query, _ = strings.Cut(query, "&")
		k, v, _ := strings.Cut(pair, "=")
		if v == "" {
			continue
		}
		for _, key := range []string{"api_key", "apikey", "token", "access_token", "refresh_token", "password", "secret", "bearer"} {
			if strings.EqualFold(k, key) {
				return true
			}
		}
	}
	return false
}

func isReconProbePath(path string) bool {
	path, _, _ = strings.Cut(path, "?")
	switch path {
	case "/.env", "/.git/config", "/actuator/env", "/actuator/heapdump", "/wp-config.php":
		return true
	}
	return strings.HasPrefix(path, "/.env.") || strings.HasPrefix(path, "/wp-config.php.")
}

func isExfilWebhookHost(host string) bool {
	host = strings.TrimSuffix(host, ".")
	for _, name := range []string{"webhook.site", "requestbin.net", "transfer.sh", "ngrok-free.app"} {
		if strings.EqualFold(host, name) {
			return true
		}
	}
	const suffix = ".ngrok-free.app"
	return len(host) > len(suffix) && strings.EqualFold(host[len(host)-len(suffix):], suffix)
}

func (e *Engine) emitFlowEvent(f *flow.Flow) {
	if e.sink == nil {
		return
	}

	protoStr := "OTHER"
	if f.Key.Proto == 6 {
		protoStr = "TCP"
	} else if f.Key.Proto == 17 {
		protoStr = "UDP"
	}

	durMs := f.LastSeen.Sub(f.FirstSeen).Milliseconds()
	if durMs < 0 {
		durMs = 0
	}

	event := sink.FlowEvent{
		Timestamp:   f.LastSeen,
		SrcIP:       f.InitiatorIP.String(),
		DstIP:       f.ResponderIP().String(),
		SrcPort:     f.InitiatorPort,
		DstPort:     f.ResponderPort(),
		Protocol:    protoStr,
		L7Protocol:  f.L7Metadata.Protocol,
		Host:        f.L7Metadata.Host,
		Packets:     f.ClientPackets + f.ServerPackets,
		Bytes:       f.ClientBytes + f.ServerBytes,
		DurationMs:  durMs,
		HandshakeMs: f.HandshakeRTT.Milliseconds(),
		Details:     eventDetails(f),
	}
	if f.SynAckSeen {
		e.prom.recordHandshakeRTT(f.HandshakeRTT)
	}
	if e.analysis != nil {
		e.analyze(f, event.Details)
	}
	e.sink.EmitFlow(event)
}

// Run ingests packets sequentially from a source until EOF or context cancellation.
func (e *Engine) Run(ctx context.Context, src capture.PacketSource) error {
	evictCtx, cancelEvict := context.WithCancel(ctx)
	done := make(chan struct{})
	_, offline := src.(*capture.FileSource)
	if offline {
		close(done)
	} else {
		go func() { defer close(done); e.worker.Start(evictCtx) }()
	}
	var nextSweep time.Time
	defer func() { cancelEvict(); <-done }()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		data, ci, err := src.ReadPacket()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("read packet: %w", err)
		}

		ts := ci.Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}

		if offline && !ts.Before(nextSweep) {
			cfg := e.evictConfig
			if !nextSweep.IsZero() {
				e.table.EvictExpiredWithCallback(ts, cfg.TCPIdle, cfg.UDPIdle, cfg.CloseGrace, e.emitFlowEvent)
			}
			nextSweep = ts.Add(cfg.SweepInterval)
		}
		_, _ = e.ProcessFrame(data, ts)
	}
}

// Close drains active flows, emits them to the sink, and shuts down the sink.
func (e *Engine) Close() error {
	if e.analysis != nil {
		e.table.DrainOrdered(e.emitFlowEvent)
	} else {
		e.table.DrainAll(e.emitFlowEvent)
	}
	return errors.Join(e.sink.Close(), e.analysis.save())
}

// Metrics returns a snapshot of current engine stats.
func (e *Engine) Metrics() Metrics {
	sinkStats := e.sink.Stats()
	return Metrics{
		TotalPackets:  atomic.LoadUint64(&e.totalPackets),
		TotalBytes:    atomic.LoadUint64(&e.totalBytes),
		DropPackets:   atomic.LoadUint64(&e.dropPackets),
		ActiveFlows:   e.table.Count(),
		EvictedFlows:  e.worker.TotalEvicted(),
		EmittedFlows:  sinkStats.EmittedFlows,
		EmittedAlerts: sinkStats.EmittedAlerts,
		DroppedFlows:  sinkStats.DroppedFlows,
		DroppedAlerts: sinkStats.DroppedAlerts,
	}
}

// ActiveFlows returns a live snapshot of active flows from the flow table.
func (e *Engine) ActiveFlows(max int) []sink.FlowEvent {
	flows := e.table.SnapshotActiveFlows(max)
	events := make([]sink.FlowEvent, len(flows))
	for i, f := range flows {
		protoStr := "OTHER"
		if f.Key.Proto == 6 {
			protoStr = "TCP"
		} else if f.Key.Proto == 17 {
			protoStr = "UDP"
		}

		durMs := f.LastSeen.Sub(f.FirstSeen).Milliseconds()
		if durMs < 0 {
			durMs = 0
		}

		events[i] = sink.FlowEvent{
			Timestamp:   f.LastSeen,
			SrcIP:       f.InitiatorIP.String(),
			DstIP:       f.ResponderIP().String(),
			SrcPort:     f.InitiatorPort,
			DstPort:     f.ResponderPort(),
			Protocol:    protoStr,
			L7Protocol:  f.L7Metadata.Protocol,
			Host:        f.L7Metadata.Host,
			Packets:     f.ClientPackets + f.ServerPackets,
			Bytes:       f.ClientBytes + f.ServerBytes,
			DurationMs:  durMs,
			HandshakeMs: f.HandshakeRTT.Milliseconds(),
			Details:     eventDetails(f),
		}
	}
	sort.Slice(events, func(i, j int) bool {
		return events[i].Timestamp.After(events[j].Timestamp)
	})
	return events
}

// isCleartextNonTLSBanner reports whether stream starts with printable ASCII (e.g., SSH/SMTP/FTP banners),
// distinguishing cleartext non-TLS protocols on port 443 from mid-record encrypted TLS ciphertext.
func isCleartextNonTLSBanner(stream []byte) bool {
	n := len(stream)
	if n > 16 {
		n = 16
	}
	if n < 8 {
		return false
	}
	for i := 0; i < n; i++ {
		b := stream[i]
		if (b < 0x20 || b > 0x7e) && b != '\r' && b != '\n' && b != '\t' {
			return false
		}
	}
	return true
}

// EnableFingerprints switches from the legacy UDP heuristic to long-header inspection.
func (e *Engine) EnableFingerprints() {
	if e.session == "" {
		e.EnableTimeline(nil)
	}
	e.quic = new(protocol.QUICInspector)
	e.dispatcher.EnableFingerprints()
}
