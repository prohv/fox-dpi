package history

import (
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRotated(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "flows.1.1.jsonl.gz"))
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	z.Write([]byte(`{"timestamp":"2026-01-02T01:02:03Z","host":"a.test","details":{"process":"demo","flow_id":"x","path":"?token=secret"}}`))
	z.Close()
	f.Close()
	os.WriteFile(filepath.Join(dir, "alerts.jsonl"), []byte("{\"timestamp\":\"2026-01-01T00:00:00Z\",\"rule\":\"R\",\"details\":{\"flow_id\":\"x\"}}\n"), 0600)
	ctx := context.Background()
	for _, q := range []Query{{Process: "DEMO", Limit: 4}, {Destination: "a.test", Limit: 2}, {Limit: 1}, {Since: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), Limit: 4}} {
		rows, err := Read(ctx, dir, q)
		if err != nil || len(rows) != 1 || rows[0].Host != "a.test" || rows[0].Details["path"] != "" {
			t.Fatalf("%v %v", rows, err)
		}
	}
	rows, err := Read(ctx, dir, Query{FlowID: "x", Limit: 3})
	if err != nil || len(rows) != 2 || rows[1].Rule != "R" {
		t.Fatal(rows, err)
	}
	os.WriteFile(filepath.Join(dir, "flows.jsonl"), []byte("{"), 0600)
	if _, err = Read(ctx, dir, Query{Limit: 1}); err == nil {
		t.Fatal("missing gap warning")
	}
}
