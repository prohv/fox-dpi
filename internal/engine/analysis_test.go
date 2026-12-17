package engine

import (
	"fox-dpi/internal/flow"
	"fox-dpi/internal/protocol"
	"fox-dpi/internal/sink"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRules(t *testing.T) {
	good := "version: 1\nrules:\n  - id: DEMO\n    severity: WARN\n    domain: example.org\n    cooldown: 5m\n"
	cfg, err := parseRules(strings.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	f := &flow.Flow{L7Metadata: protocol.Metadata{Host: "foo.EXAMPLE.org."}}
	if !cfg.Rules[0].matches(f, false) {
		t.Fatal("subdomain")
	}
	f.L7Metadata.Host = "notexample.org"
	if cfg.Rules[0].matches(f, false) {
		t.Fatal("domain boundary")
	}
	for _, bad := range []string{good + "    extra: 2", good + "---\n", strings.Replace(good, "DEMO", "DIRECT_IP_HTTPS", 1), good + "    port: 70000", good + strings.Split(good, "rules:\n")[1], strings.Replace(good, "5m", "-2s", 1), strings.Replace(good, "example.org", "&name foo", 1), strings.Repeat(" ", 65537)} {
		if _, err := parseRules(strings.NewReader(bad)); err == nil {
			t.Fatal("accepted invalid rule")
		}
	}
}
func TestBehaviorWarmupAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	e := new(Engine)
	if err := e.EnableAnalysis(nil, true, path); err != nil {
		t.Fatal(err)
	}
	f := &flow.Flow{InitiatorIP: netip.MustParseAddr("192.0.2.1"), ClientBytes: 4096, L7Metadata: protocol.Metadata{Host: "normal.test"}}
	for i := 0; i < 8; i++ {
		f.LastSeen = time.Unix(int64(i), 0)
		if _, alarm := e.analysis.state.score(f, map[string]string{}); alarm {
			t.Fatal("cold start")
		}
	}
	if err := e.analysis.save(); err != nil {
		t.Fatal(err)
	}
	if err := e.EnableAnalysis(nil, true, path); err != nil {
		t.Fatal(err)
	}
	f.ClientBytes = 2 << 20
	if _, alarm := e.analysis.state.score(f, map[string]string{}); alarm {
		t.Fatal("known backup")
	}
	f.L7Metadata.Host = "new.test"
	if novel, alarm := e.analysis.state.score(f, map[string]string{}); !novel || !alarm {
		t.Fatal("missed novel burst")
	}
	f.LastSeen = f.LastSeen.Add(25 * time.Hour)
	if _, alarm := e.analysis.state.score(f, map[string]string{}); alarm {
		t.Fatal("expiry")
	}
}
func TestIndependentFindings(t *testing.T) {
	e := &Engine{sink: sink.NewNoopSink()}
	f := &flow.Flow{L7Identified: true, L7Metadata: protocol.Metadata{Protocol: "HTTP", DuplicateHost: "two", Path: "/?token=demo"}}
	e.checkSecurityAlerts(f)
	e.checkSecurityAlerts(f)
	if e.sink.Stats().EmittedAlerts != 1 {
		t.Fatal("legacy")
	}
	e.analysis = &analysis{}
	f.AlertEmitted = false
	e.checkSecurityAlerts(f)
	e.checkSecurityAlerts(f)
	if e.sink.Stats().EmittedAlerts != 3 {
		t.Fatal("multi-rule or deduplication")
	}
}
func FuzzRuleDecoder(f *testing.F) {
	f.Add("version: 1\nrules: []")
	f.Fuzz(func(t *testing.T, s string) { _, _ = parseRules(strings.NewReader(s)) })
}

// Same remote support service, different inventory context. A shared cloud
// endpoint alone must never be treated as proof of unauthorized administration.
func TestRemoteSupportAndCloudControls(t *testing.T) {
	rules, err := parseRules(strings.NewReader("version: 1\nrules:\n  - id: REVIEW_SUPPORT\n    severity: INFO\n    process: helper.exe\n    domain: remote.example.test\n    cooldown: 1h\n  - id: REVIEW_UPLOAD\n    severity: WARN\n    domain: storage.example.test\n    min_bytes: 1048576\n    novel: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{sink: sink.NewNoopSink()}
	if err = e.EnableAnalysis(rules, true, ""); err != nil {
		t.Fatal(err)
	}
	f := &flow.Flow{InitiatorIP: netip.MustParseAddr("192.0.2.2"), Observation: &flow.Observation{Name: "support.exe", Status: "matched", LocalFirst: true}, ClientBytes: 8192, LastSeen: time.Unix(1, 0)}
	f.L7Metadata.Host = "remote.example.test"
	run := func() { f.LastSeen = f.LastSeen.Add(time.Second); e.analyze(f, eventDetails(f)) }
	run()
	f.Observation.Name = "helper.exe"
	f.Observation.Status = "ambiguous"
	run()
	if e.sink.Stats().EmittedAlerts != 0 {
		t.Fatal("approved or ambiguous owner")
	}
	f.Observation.Status = "matched"
	run()
	run()
	if e.sink.Stats().EmittedAlerts != 1 {
		t.Fatal("support review or cooldown")
	}
	f.Observation.Name = "editor.exe"
	f.L7Metadata.Host = "sync.example.test"
	for i := 0; i < 10; i++ {
		run()
	}
	f.ClientBytes = 8 << 20
	run()
	if e.sink.Stats().EmittedAlerts != 1 {
		t.Fatal("known sync")
	}
	f.L7Metadata.Host = "storage.example.test"
	run()
	if e.sink.Stats().EmittedAlerts != 3 {
		t.Fatal("missing independent volume and rule findings")
	}
}

func TestExpiredEventsOrdered(t *testing.T) {
	tab := flow.NewFlowTable()
	var seen []int64
	w := flow.NewEvictionWorker(tab, flow.DefaultEvictionConfig(), func(f *flow.Flow) { seen = append(seen, f.LastSeen.Unix()) })
	w.OrderEvents()
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	for i := uint16(1); i <= 16; i++ {
		tab.GetOrCreate(flow.NewFlowKey(a, i, b, 443, 6), a, i, 60, 0, time.Unix(int64(i), 0))
	}
	w.Sweep(time.Unix(100, 0))
	if w.TotalEvicted() != 16 || len(seen) != 16 {
		t.Fatal("lost expired flows")
	}
	for i, n := range seen {
		if n != int64(i+1) {
			t.Fatal(seen)
		}
	}
}
