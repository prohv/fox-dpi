package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"fox-dpi/internal/history"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"fox-dpi/internal/capture"
	"fox-dpi/internal/engine"
	"fox-dpi/internal/flow"
	"fox-dpi/internal/owner"
	"fox-dpi/internal/sink"
	"fox-dpi/internal/tui"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/mattn/go-isatty"
)

// Version is the current release of Fox DPI.
const Version = "v0.1.7"

func main() {
	pcapFile := flag.String("f", "", "Path to PCAP file for offline analysis")
	ifaceName := flag.String("i", "", "Interface to capture live ('capture' for auto-detection, e.g. -i capture, -i Wi-Fi)")
	outputDir := flag.String("o", "output", "Directory to store flows.jsonl and alerts.jsonl")
	rotateMB := flag.Int("rotate-mb", 10, "Maximum telemetry file size in MB before gzip rotation")
	headlessFlag := flag.Bool("headless", false, "Disable interactive TUI and run in headless streaming mode")
	allowTLSPorts := flag.String("allow-tls-ports", "", "Comma-separated extra TLS ports to whitelist (e.g. 3000,9000)")
	allowDNSPorts := flag.String("allow-dns-ports", "", "Comma-separated extra DNS ports to whitelist (e.g. 5354)")
	alertInternalSSRF := flag.Bool("alert-internal-ssrf", false, "Emit SSRF_INTERNAL_EGRESS alerts for HTTP traffic to RFC1918/loopback IPs")
	metricsAddr := flag.String("metrics-addr", "", "Optional HTTP listen address for Prometheus /metrics (e.g. :9100)")
	listIfaces := flag.Bool("list", false, "List available network interfaces and exit")
	versionFlag := flag.Bool("version", false, "Print foxdpi version and exit")

	process := flag.Bool("process", false, "Correlate live local sockets with programs (implies -timeline)")
	timeline := flag.Bool("timeline", false, "Add flow IDs and directional counters to events")
	browse := flag.Bool("history", false, "Read existing JSONL history from -o without capture")
	var q history.Query
	flag.StringVar(&q.Process, "program", "", "Exact program name")
	flag.StringVar(&q.Destination, "destination", "", "Destination IP or host")
	flag.StringVar(&q.Rule, "rule", "", "Alert rule ID")
	flag.StringVar(&q.FlowID, "flow-id", "", "Show related events for this exact flow")
	flag.IntVar(&q.Limit, "limit", 200, "History rows (1..10000)")
	since := flag.Duration("since", 0, "History lookback, e.g. 1h")
	until := flag.String("until", "", "End of history range (RFC3339)")
	fingerprints := flag.Bool("fingerprints", false, "Validate QUIC headers and fingerprint complete TLS and QUIC ClientHello messages")
	learn := flag.Bool("behavior", false, "Score completed flows against recent local history")
	state := flag.String("behavior-state", "", "Local behavior state file (implies -behavior)")
	rulesPath := flag.String("rules", "", "Local YAML detection rules")
	validate := flag.Bool("check-rules", false, "Validate -rules and exit")
	flag.Parse()
	var rules *engine.Rules
	if *validate || *rulesPath != "" {
		var err error
		rules, err = engine.LoadRules(*rulesPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if *validate {
			fmt.Printf("Validated %d rules\n", len(rules.Rules))
			return
		}
		for _, r := range rules.Rules {
			if r.Novel && !*learn && *state == "" || r.Process != "" && !*process || r.JA4 != "" && !*fingerprints {
				fmt.Fprintf(os.Stderr, "Rule %s requires matching -behavior, -process or -fingerprints option\n", r.ID)
				os.Exit(2)
			}
		}
	}
	if *browse {
		if *pcapFile != "" || *ifaceName != "" || *since < 0 {
			fmt.Fprintln(os.Stderr, "history requires a nonnegative lookback and no capture source")
			os.Exit(2)
		}
		if *until != "" {
			end, err := time.Parse(time.RFC3339, *until)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			q.Until = end
		}
		if *since > 0 {
			end := q.Until
			if end.IsZero() {
				end = time.Now()
			}
			q.Since = end.Add(-*since)
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
		defer cancel()
		rows, err := history.Read(ctx, *outputDir, q)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		if !*headlessFlag && isatty.IsTerminal(os.Stdout.Fd()) && isatty.IsTerminal(os.Stdin.Fd()) {
			if _, e := tea.NewProgram(tui.History{Rows: rows}, tea.WithAltScreen(), tea.WithContext(ctx)).Run(); e != nil {
				fmt.Fprintln(os.Stderr, e)
				os.Exit(1)
			}
		} else {
			enc := json.NewEncoder(os.Stdout)
			for _, row := range rows {
				if e := enc.Encode(row); e != nil {
					fmt.Fprintln(os.Stderr, e)
					os.Exit(1)
				}
			}
		}
		if err != nil {
			os.Exit(1)
		}
		return
	}
	if *process && *pcapFile != "" {
		fmt.Fprintln(os.Stderr, "-process requires live capture")
		os.Exit(2)
	}

	if *versionFlag {
		fmt.Printf("foxdpi %s\n", Version)
		return
	}

	if *listIfaces {
		printInterfaces()
		return
	}

	if *pcapFile == "" && *ifaceName == "" {
		fmt.Printf("Fox DPI (%s) - Passive Layer 7 Deep Packet Inspection Engine\n", Version)
		fmt.Println("Usage:")
		fmt.Println("  foxdpi -i capture                   # Auto-detect active Wi-Fi/Ethernet and capture live")
		fmt.Println("  foxdpi -i <iface>                   # Capture live on specific interface (e.g. -i Wi-Fi)")
		fmt.Println("  foxdpi -f <path.pcap> [-o <out_dir>] # Replay and analyze offline PCAP")
		fmt.Println("  foxdpi -list                        # List available network interfaces")
		fmt.Println("  foxdpi -version                     # Print version and exit")
		fmt.Println()
		flag.PrintDefaults()
		os.Exit(1)
	}

	secCfg := engine.DefaultSecurityConfig()
	secCfg.EnableInternalSSRF = *alertInternalSSRF
	if extraTLS, err := engine.ParsePorts(*allowTLSPorts); err != nil {
		fmt.Fprintf(os.Stderr, "Invalid -allow-tls-ports: %v\n", err)
		os.Exit(1)
	} else {
		for _, p := range extraTLS {
			secCfg.StandardTLSPorts.Add(p)
		}
	}
	if extraDNS, err := engine.ParsePorts(*allowDNSPorts); err != nil {
		fmt.Fprintf(os.Stderr, "Invalid -allow-dns-ports: %v\n", err)
		os.Exit(1)
	} else {
		for _, p := range extraDNS {
			secCfg.StandardDNSPorts.Add(p)
		}
	}

	// Initialize Telemetry Sink
	sinkCfg := sink.DefaultFileSinkConfig(*outputDir)
	if *rotateMB > 0 {
		sinkCfg.MaxSizeBytes = int64(*rotateMB) * 1024 * 1024
	}
	fileSink, err := sink.NewFileSink(sinkCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing telemetry sink: %v\n", err)
		os.Exit(1)
	}

	isLive := (*ifaceName != "")
	isTTY := (isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())) &&
		(isatty.IsTerminal(os.Stdin.Fd()) || isatty.IsCygwinTerminal(os.Stdin.Fd()))
	useTUI := isLive && !*headlessFlag && isTTY

	var tuiBridge *tui.EventBridge
	var telemetrySink sink.Sink = fileSink
	if useTUI {
		tuiBridge = tui.NewEventBridge(fileSink, 512, 128)
		telemetrySink = tuiBridge
	} else if isLive {
		telemetrySink = sink.NewConsoleAlertSink(fileSink, true)
	}

	// Open Packet Source
	var src capture.PacketSource
	var captureDesc string

	if *pcapFile != "" {
		s, err := capture.OpenOffline(*pcapFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error opening PCAP file: %v\n", err)
			_ = telemetrySink.Close()
			os.Exit(1)
		}
		src = s
		captureDesc = fmt.Sprintf("Offline PCAP Replay (%s)", *pcapFile)
	} else {
		s, err := capture.OpenLive(*ifaceName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "\n[!] Error starting live capture on %q:\n  %v\n\n", *ifaceName, err)
			_ = telemetrySink.Close()
			os.Exit(1)
		}
		src = s
		linkName := s.LinkType().String()
		if s.LinkType() == 101 || s.LinkType() == 228 { // LinkTypeRaw or LinkTypeIPv4
			linkName = "Raw IPv4"
		}
		if namer, ok := s.(interface {
			InterfaceName() string
			IP() net.IP
		}); ok {
			captureDesc = fmt.Sprintf("Live Capture on %s (%s) [Data Link: %s]", namer.InterfaceName(), namer.IP(), linkName)
		} else {
			captureDesc = fmt.Sprintf("Live Capture on %s [Data Link: %s]", *ifaceName, linkName)
		}
	}
	defer src.Close()

	// Initialize DPI Engine
	eng, err := engine.NewEngine(src.LinkType(), flow.DefaultEvictionConfig(), telemetrySink)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing engine: %v\n", err)
		_ = telemetrySink.Close()
		os.Exit(1)
	}
	eng.SetSecurityConfig(secCfg)

	var metricsSrv *http.Server
	if *metricsAddr != "" {
		ln, err := net.Listen("tcp", *metricsAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error starting metrics server on %s: %v\n", *metricsAddr, err)
			_ = telemetrySink.Close()
			os.Exit(1)
		}
		metricsSrv = &http.Server{
			Handler:           eng.MetricsHandler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			_ = metricsSrv.Serve(ln)
		}()
	}

	// Cooperative Signal Handling for Graceful Shutdown
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *process {
		eng.EnableTimeline(owner.Start(ctx))
	} else if *timeline {
		eng.EnableTimeline(nil)
	}

	if *fingerprints {
		eng.EnableFingerprints()
	}
	if *learn || *state != "" || rules != nil {
		if err := eng.EnableAnalysis(rules, *learn || *state != "", *state); err != nil {
			fmt.Fprintln(os.Stderr, err)
			_ = eng.Close()
			os.Exit(1)
		}
	}
	// Interrupt blocking socket read immediately upon Ctrl+C for responsive teardown
	go func() {
		<-ctx.Done()
		_ = src.Close()
	}()

	startTime := time.Now()

	if useTUI {
		model := tui.NewModel(tuiBridge, eng.Metrics, eng.ActiveFlows, captureDesc)
		prog := tea.NewProgram(model, tea.WithAltScreen())

		errCh := make(chan error, 1)
		go func() {
			errCh <- eng.Run(ctx, src)
		}()

		if _, progErr := prog.Run(); progErr != nil {
			fmt.Fprintf(os.Stderr, "TUI error: %v\n", progErr)
		}

		stop()
		_ = src.Close()
		err = <-errCh
	} else {
		fmt.Printf("[+] Fox DPI started. Mode: %s\n", captureDesc)
		fmt.Printf("[+] Telemetry sink streaming to: %s/\n", *outputDir)
		if isLive {
			fmt.Println("[+] Press Ctrl+C to stop capture and view session summary.")
		}
		err = eng.Run(ctx, src)
	}
	elapsed := time.Since(startTime)

	// Explicitly drain active flows and flush telemetry sinks
	closeErr := eng.Close()
	if metricsSrv != nil {
		shutCtx, cancelShut := context.WithTimeout(context.Background(), 2*time.Second)
		_ = metricsSrv.Shutdown(shutCtx)
		cancelShut()
	}

	if err != nil && err != context.Canceled {
		fmt.Fprintf(os.Stderr, "[!] Engine encountered error: %v\n", err)
	}

	// Print Operational Summary
	printSummary(eng.Metrics(), elapsed, *outputDir, captureDesc)
	if closeErr != nil {
		fmt.Fprintln(os.Stderr, closeErr)
		os.Exit(1)
	}
}

func printInterfaces() {
	ifaces, err := net.Interfaces()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error listing network interfaces: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Available Network Interfaces:")
	fmt.Println("--------------------------------------------------------------------------------")
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		var addrStrs []string
		for _, a := range addrs {
			addrStrs = append(addrStrs, a.String())
		}
		mac := iface.HardwareAddr.String()
		if mac == "" {
			mac = "none"
		}
		fmt.Printf(" [%2d] %-20s MTU: %-5d MAC: %-17s IPs: %s\n",
			iface.Index, iface.Name, iface.MTU, mac, strings.Join(addrStrs, ", "))
	}
	fmt.Println("--------------------------------------------------------------------------------")
}

func printSummary(m engine.Metrics, elapsed time.Duration, outDir, captureDesc string) {
	fmt.Print(tui.RenderSummary(m, elapsed, outDir, captureDesc))
}

func formatNumber(n uint64) string {
	in := fmt.Sprintf("%d", n)
	out := make([]byte, 0, len(in)+(len(in)-1)/3)
	for i, c := range in {
		if i > 0 && (len(in)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, byte(c))
	}
	return string(out)
}

func formatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}
