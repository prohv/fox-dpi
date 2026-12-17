package reassembly

import (
	"bytes"
	"testing"
)

func FuzzSegmentation(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: service.test\r\n\r\n"), uint16(3))
	f.Fuzz(func(t *testing.T, p []byte, step uint16) {
		if len(p) == 0 || len(p) > MaxBufferSize {
			return
		}
		r := GetReassembler(100)
		defer PutReassembler(r)
		var got []byte
		for i := 0; i < len(p); {
			end := min(len(p), i+1+int(step)%128)
			got = r.Push(uint32(100+i), p[i:end])
			i = end
		}
		if !bytes.Equal(got, p) {
			t.Fatal("segmentation changed bytes")
		}
	})
}
