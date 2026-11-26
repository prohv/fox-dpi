package engine

import "testing"

func TestPortSetBoundaries(t *testing.T) {
	var ps PortSet
	for _, port := range []uint16{0, 1, 63, 64, 443, 8443, 65535} {
		if ps.Has(port) {
			t.Fatalf("expected empty PortSet not to have port %d", port)
		}
		ps.Add(port)
		if !ps.Has(port) {
			t.Fatalf("expected PortSet to have port %d after Add", port)
		}
	}
	if ps.Has(444) || ps.Has(65534) {
		t.Fatalf("unexpected neighbor bit set in PortSet")
	}
}

func TestDefaultSecurityConfig(t *testing.T) {
	cfg := DefaultSecurityConfig()
	for _, p := range []uint16{443, 8443, 6443, 9443, 5432, 6380} {
		if !cfg.StandardTLSPorts.Has(p) {
			t.Errorf("expected default TLS port %d", p)
		}
	}
	for _, p := range []uint16{53, 853, 5353, 5355} {
		if !cfg.StandardDNSPorts.Has(p) {
			t.Errorf("expected default DNS port %d", p)
		}
	}
}

func TestParsePorts(t *testing.T) {
	ports, err := ParsePorts(" 3000, 5173 , 9000 ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ports) != 3 || ports[0] != 3000 || ports[1] != 5173 || ports[2] != 9000 {
		t.Fatalf("unexpected ports: %v", ports)
	}

	if empty, err := ParsePorts("  "); err != nil || len(empty) != 0 {
		t.Fatalf("expected empty slice, got %v, %v", empty, err)
	}

	for _, bad := range []string{"0", "65536", "abc", "-1"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}
