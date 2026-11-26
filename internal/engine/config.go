package engine

import (
	"fmt"
	"strconv"
	"strings"
)

// PortSet is a fixed-size 65,536-bit lookup table for O(1), zero-allocation port checks.
type PortSet [1024]uint64

// Add inserts a TCP/UDP port into the bitset.
func (p *PortSet) Add(port uint16) {
	p[port>>6] |= 1 << (port & 63)
}

// Has reports whether port is present in the bitset.
func (p *PortSet) Has(port uint16) bool {
	return (p[port>>6] & (1 << (port & 63))) != 0
}

// SecurityConfig controls configurable alert whitelists and optional detection rules.
type SecurityConfig struct {
	StandardTLSPorts   PortSet
	StandardDNSPorts   PortSet
	EnableInternalSSRF bool
}

// DefaultSecurityConfig returns the standard enterprise TLS and DNS port allowlists.
func DefaultSecurityConfig() SecurityConfig {
	var cfg SecurityConfig
	for _, p := range []uint16{443, 8443, 6443, 9443, 5432, 6380} {
		cfg.StandardTLSPorts.Add(p)
	}
	for _, p := range []uint16{53, 853, 5353, 5355} {
		cfg.StandardDNSPorts.Add(p)
	}
	return cfg
}

// ParsePorts parses a comma-separated list of TCP/UDP port numbers (1..65535).
func ParsePorts(csv string) ([]uint16, error) {
	if strings.TrimSpace(csv) == "" {
		return nil, nil
	}
	parts := strings.Split(csv, ",")
	ports := make([]uint16, 0, len(parts))
	for _, raw := range parts {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		v, err := strconv.ParseUint(trimmed, 10, 16)
		if err != nil || v == 0 {
			return nil, fmt.Errorf("invalid port %q: must be 1..65535", trimmed)
		}
		ports = append(ports, uint16(v))
	}
	return ports, nil
}
