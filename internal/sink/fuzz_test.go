package sink

import (
	"encoding/json"
	"testing"
	"unicode/utf8"
)

func FuzzEventEncoding(f *testing.F) {
	f.Add("test\n\"\\\\\xff")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 8192 {
			return
		}
		flow := FlowEvent{Host: s, Details: map[string]string{"sample": s}}
		alert := AlertEvent{Message: s, Details: flow.Details}
		for _, p := range [][]byte{flow.AppendJSON(nil), alert.AppendJSON(nil)} {
			if !utf8.Valid(p) || !json.Valid(p) {
				t.Fatal("invalid JSONL")
			}
		}
	})
}
