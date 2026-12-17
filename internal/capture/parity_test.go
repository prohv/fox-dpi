package capture

import (
	"encoding/binary"
	"github.com/google/gopacket/layers"
	"reflect"
	"testing"
)

func TestFixedHeaderParity(t *testing.T) {
	for _, link := range []layers.LinkType{layers.LinkTypeEthernet, layers.LinkTypeIPv4} {
		d, _ := NewDecapsulator(link)
		for _, proto := range []byte{6, 17} {
			for flags := 0; flags < 256; flags++ {
				ip := make([]byte, 51)
				ip[0] = 0x45
				ip[3] = byte(len(ip))
				ip[9] = proto
				ip[12] = 192
				ip[16] = 198
				binary.BigEndian.PutUint16(ip[20:], 38000)
				binary.BigEndian.PutUint16(ip[22:], 443)
				if proto == 6 {
					ip[24] = 12
					ip[32] = 0x50
					ip[33] = byte(flags)
				} else {
					ip[25] = 31
				}
				data := ip
				if link == layers.LinkTypeEthernet {
					data = append(make([]byte, 14), ip...)
					data[12] = 8
				}
				if !d.fixedIPv4(data) {
					t.Fatal("missed fast path")
				}
				got := d.output
				want, err := d.decodeLayers(data)
				if err != nil || !reflect.DeepEqual(got, *want) {
					t.Fatalf("flags %d: %+v vs %+v (%v)", flags, got, want, err)
				}
			}
		}
	}
}
