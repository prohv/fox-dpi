package capture

import (
	"github.com/google/gopacket/layers"
	"testing"
)

func FuzzFrames(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 20})
	f.Fuzz(func(t *testing.T, p []byte) {
		for _, link := range []layers.LinkType{layers.LinkTypeEthernet, layers.LinkTypeRaw} {
			d, err := NewDecapsulator(link)
			if err != nil {
				t.Fatal(err)
			}
			pkt, err := d.Decode(p)
			if err == nil && len(pkt.Payload) > len(p) {
				t.Fatal("invalid payload")
			}
		}
	})
}
