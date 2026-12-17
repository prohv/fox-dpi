package owner

import (
	"context"
	"fox-dpi/internal/flow"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestLookup(t *testing.T) {
	a, b := netip.MustParseAddrPort("192.0.2.1:8001"), netip.MustParseAddrPort("192.0.2.2:443")
	k := flow.NewFlowKey(b.Addr(), b.Port(), a.Addr(), a.Port(), 6)
	now := time.Now()
	var c Cache
	rows := table{}
	c.latest.Store(&rows)
	rows.add(a, b, 6, 34, "demo", now)
	if c.Lookup(k, now, now).PID != 34 || c.Lookup(k, now.Add(time.Second), now.Add(time.Second)).Status != "expired" {
		t.Fatal("identity or reuse")
	}
	rows.add(b, a, 6, 35, "other", now)
	if c.Lookup(k, now, now).Status != "ambiguous" {
		t.Fatal("shared tuple")
	}
}

func TestWindowsOwnership(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows TCP table")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	a, b := conn.LocalAddr().(*net.TCPAddr).AddrPort(), listener.Addr().(*net.TCPAddr).AddrPort()
	m := snapshot(context.Background())[flow.NewFlowKey(a.Addr(), a.Port(), b.Addr(), b.Port(), 6)]
	if m.Status != "ambiguous" && m.PID != os.Getpid() {
		t.Fatalf("loopback owner %+v", m)
	}
}
