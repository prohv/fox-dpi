package protocol

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestRFCInitials(t *testing.T) {
	for _, name := range []string{"rfc9001", "rfc9369"} {
		p, err := os.ReadFile("testdata/" + name + ".bin")
		if err != nil {
			t.Fatal(err)
		}
		var q QUICInspector
		m, ok := q.Inspect(p, time.Time{}, "test")
		if !ok || m.Host != "example.com" || !strings.HasPrefix(m.Details["ja4"], "q13d") {
			t.Fatalf("%s %+v", name, m)
		}
		for i := range p {
			if m, _ := q.Inspect(p[:i], time.Time{}, "test"); m.Host != "" {
				t.Fatal("truncated", i)
			}
		}
		p[len(p)-1] ^= 1
		if m, _ := q.Inspect(p, time.Time{}, "test"); m.Host != "" || m.Details["ja4"] != "" {
			t.Fatal("corrupted")
		}
	}
}
func TestJA4Reference(t *testing.T) {
	if digest([]uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}, nil) != "8daaf6152771" {
		t.Fatal("FoxIO cipher hash")
	}
	if digest([]uint16{5, 10, 11, 13, 18, 21, 23, 27, 35, 43, 45, 51, 0x4469, 0xff01}, []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}) != "e5627efa2ab1" {
		t.Fatal("FoxIO extension hash")
	}
}
