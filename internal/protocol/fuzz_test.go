package protocol

import (
	"os"
	"testing"
	"time"
)

func FuzzProtocolBounds(f *testing.F) {
	for _, p := range [][]byte{{22, 3, 3, 0, 4, 1, 0, 0, 0}, buildDNSQueryFixture("example.com", 1), []byte("GET / HTTP/1.1\r\nHost: test\r\n\r\n")} {
		f.Add(p)
	}
	for _, n := range []string{"9001", "9369"} {
		p, err := os.ReadFile("testdata/rfc" + n + ".bin")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p []byte) {
		if len(p) > 16384 {
			return
		}
		d := NewDispatcher()
		d.Dispatch(p, 6)
		d.Dispatch(p, 17)
		d.EnableFingerprints()
		d.Dispatch(p, 6)
		var q QUICInspector
		m, _ := q.Inspect(p, time.Time{}, "fuzz")
		if m.Details["confidence"] == "header_only" && m.Host != "" {
			t.Fatal("unverified hostname")
		}
	})
}
