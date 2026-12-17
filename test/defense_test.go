package test

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"fox-dpi/internal/engine"
	"fox-dpi/internal/flow"
	"github.com/google/gopacket/layers"
)

// Expected labels describe observable metadata, never the intent of the sender.
// FOXDPI_SEED replays a scheduled run with the same fragmentation and timing.
func TestDefenseCampaign(t *testing.T) {
	seed := int64(47291)
	if raw := os.Getenv("FOXDPI_SEED"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		seed = n
	}
	t.Logf("seed=%d", seed)
	rng := rand.New(rand.NewSource(seed))
	cases := []struct{ target, host, rule string }{
		{"/auth?token=synthetic-marker", "login.test", "PLAINTEXT_SECRET_LEAK"},
		{"/auth?TOKEN=synthetic-marker", "login.test", "PLAINTEXT_SECRET_LEAK"},
		{"/auth?access_token=synthetic-marker", "login.test", "PLAINTEXT_SECRET_LEAK"},
		{"/items?page_token=next", "shop.test", ""},
		{"/search?note=token=help", "docs.test", ""},
		{"/auth?password=", "login.test", ""},
		{"/.environment/help", "docs.test", ""},
		{"/actuator/environment-guide", "docs.test", ""},
		{"/.env.local?x=1", "service.test", "RECON_SENSITIVE_FILE_PROBE"},
		{"/.git/config", "service.test", "RECON_SENSITIVE_FILE_PROBE"},
		{"/", "safewebhook.site", ""},
		{"/", "WEBHOOK.SITE.", "AI_AGENT_SUSPICIOUS_EXFIL"},
		{"/", "status.test\r\nHost: second.test", "HTTP_DUPLICATE_HOST"},
	}
	dst, src := net.ParseIP("198.51.100.23"), net.ParseIP("192.0.2.10")
	snk := new(captureSink)
	e, err := engine.NewEngine(layers.LinkTypeEthernet, flow.DefaultEvictionConfig(), snk)
	if err != nil {
		t.Fatal(err)
	}
	e.EnableTimeline(nil)
	now := time.Unix(1700000000, 0)
	tp, fp, tn, fn := 0, 0, 0, 0
	leaks := 0
	for trial := 0; trial < 20; trial++ {
		for _, index := range rng.Perm(len(cases)) {
			c := cases[index]
			data := []byte(fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: fixture\r\n\r\n", c.target, c.host))
			before := len(snk.alerts)
			port := uint16(10000 + trial*len(cases) + index)
			for at := 0; at < len(data); {
				end := min(len(data), at+1+rng.Intn(31))
				frame := serializeTCPWithSeq(src, dst, port, 80, uint32(1200+at), false, true, data[at:end])
				now = now.Add(time.Duration(rng.Intn(100)) * time.Microsecond)
				if _, err := e.ProcessFrame(frame, now); err != nil {
					t.Fatal(err)
				}
				at = end
			}
			found := ""
			if len(snk.alerts) > before {
				found = snk.alerts[before].Rule
			}
			if found != c.rule && trial == 0 {
				t.Logf("case %d got %q want %q", index, found, c.rule)
			}
			switch {
			case c.rule == "" && found == "":
				tn++
			case c.rule == "":
				fp++
			case found == c.rule:
				tp++
			default:
				fn++
			}
			if len(snk.alerts) > before+1 {
				t.Fatal("duplicate")
			}
		}
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	for _, a := range snk.alerts {
		if strings.Contains(string(a.AppendJSON(nil)), "synthetic-marker") {
			leaks++
		}
	}
	for _, f := range snk.flows {
		if strings.Contains(string(f.AppendJSON(nil)), "synthetic-marker") {
			leaks++
		}
	}
	t.Logf("TP=%d FP=%d TN=%d FN=%d exposed records=%d", tp, fp, tn, fn, leaks)
	if fp+fn+leaks != 0 || len(snk.flows) != 20*len(cases) {
		t.Fail()
	}
}

func TestDNSResponseAndUsualPorts(t *testing.T) {
	for _, tc := range []struct {
		src, dst uint16
		response bool
		want     int
	}{{53, 56610, true, 0}, {56610, 53, false, 0}, {56610, 9000, false, 1}} {
		s := new(captureSink)
		e, _ := engine.NewEngine(layers.LinkTypeEthernet, flow.DefaultEvictionConfig(), s)
		p := buildDNSQueryPacket("service.example.test")
		if tc.response {
			p[2] |= 128
		}
		e.ProcessFrame(serializeFrame(net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), tc.src, tc.dst, false, false, false, false, false, p), time.Now())
		e.Close()
		if len(s.alerts) != tc.want {
			t.Errorf("case %+v: %+v", tc, s.alerts)
		}
	}
}

func TestLossAndMalformedTraffic(t *testing.T) {
	s := new(captureSink)
	e, _ := engine.NewEngine(layers.LinkTypeEthernet, flow.DefaultEvictionConfig(), s)
	e.EnableFingerprints()
	now := time.Unix(10000, 0)
	p := serializeFrame(net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), 50120, 443, false, false, false, false, false, []byte{64, 5, 8, 27})
	for i := 0; i < len(p); i++ {
		e.ProcessFrame(p[:i], now)
	}
	f, err := e.ProcessFrame(p, now)
	if err != nil || f.L7Identified {
		t.Fatalf("UDP lookalike: %v %+v", err, f)
	}
	e.Close()
	if len(s.alerts) > 0 || e.Metrics().DropPackets == 0 {
		t.Fatal("expected rejects without findings")
	}
	for _, row := range s.flows {
		if !json.Valid(row.AppendJSON(nil)) {
			t.Fatal("bad JSON")
		}
	}
}
