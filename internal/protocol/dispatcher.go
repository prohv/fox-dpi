package protocol

import (
	"bytes"
	"encoding/binary"
)

// Dispatcher coordinates protocol parsers using fast magic-byte prefix matching.
type Dispatcher struct {
	dns  *DNSDissector
	tls  *TLSDissector
	http *HTTPDissector
}

// NewDispatcher initializes standard dissectors.
func NewDispatcher() *Dispatcher {
	return &Dispatcher{
		dns:  NewDNSDissector(),
		tls:  NewTLSDissector(),
		http: NewHTTPDissector(),
	}
}

func (d *Dispatcher) EnableFingerprints() { d.tls.Fingerprint = true }

// Dispatch routes the payload to the matching dissector based on transport protocol and magic bytes.
func (d *Dispatcher) Dispatch(payload []byte, proto uint8) (Verdict, Metadata, error) {
	if len(payload) == 0 {
		return VerdictUnknown, Metadata{}, nil
	}

	// UDP Path: Evaluate DNS, STUN, DHCP, SSDP
	if proto == 17 {
		if v, m, err := d.dns.Inspect(payload); v != VerdictUnknown {
			return v, m, err
		}
		return inspectExtraUDP(payload)
	}

	// TCP Path: Evaluate TLS, HTTP, and SSH via magic prefix
	if proto == 6 {
		if bytes.HasPrefix(payload, []byte("SSH-")) {
			return VerdictMatched, Metadata{Protocol: "SSH"}, nil
		}
		// 1. Fast-Path: Zero-offset check (99% of normal traffic, 1-cycle check)
		if IsTLSRecordHeader(payload) {
			return d.tls.Inspect(payload)
		}
		if payload[0] == 0x16 && (len(payload) == 1 || payload[1] == 0x03) {
			return VerdictNeedMoreData, Metadata{}, nil
		}

		if v, m, err := d.http.Inspect(payload); v != VerdictUnknown {
			return v, m, err
		}

		// 2. Sliding-Window Scan (Bounded to 64 bytes) for Padding Evasion Defense (MITRE T1001.003)
		limit := len(payload)
		if limit > 64 {
			limit = 64
		}
		if limit >= 2 {
			window := payload[:limit]

			// Fast search for TLS magic bytes 0x16 0x03
			if idx := bytes.Index(window, []byte{0x16, 0x03}); idx != -1 {
				v, m, err := d.tls.Inspect(payload[idx:])
				if v == VerdictMatched {
					m.PaddingOffset = idx
					return v, m, err
				} else if v == VerdictNeedMoreData {
					return v, m, err
				}
			}

			// Fast search for HTTP verbs
			for i := 1; i <= limit-4; i++ {
				// Reject impossible method starts before constructing a full parser result.
				switch window[i] {
				case 'G', 'P', 'H', 'D', 'O', 'C':
				default:
					continue
				}
				if v, m, err := d.http.Inspect(payload[i:]); v != VerdictUnknown {
					if v == VerdictMatched {
						m.PaddingOffset = i
					}
					return v, m, err
				}
			}
		}
	}

	return VerdictUnknown, Metadata{}, nil
}

func inspectExtraUDP(payload []byte) (Verdict, Metadata, error) {
	// STUN / WebRTC (RFC 5389): 20+ bytes, top 2 bits 00, magic cookie 0x2112A442 at offset 4..8
	if len(payload) >= 20 && (payload[0]&0xC0) == 0 && binary.BigEndian.Uint32(payload[4:8]) == 0x2112A442 {
		return VerdictMatched, Metadata{Protocol: "STUN"}, nil
	}

	// DHCP (BOOTP): 240+ bytes, op 1 or 2, magic cookie 0x63825363 at offset 236..240
	if len(payload) >= 240 && (payload[0] == 1 || payload[0] == 2) && binary.BigEndian.Uint32(payload[236:240]) == 0x63825363 {
		return VerdictMatched, Metadata{Protocol: "DHCP"}, nil
	}

	// SSDP / UPnP (UDP:1900): M-SEARCH, NOTIFY, or HTTP/1.1 200 OK
	if bytes.HasPrefix(payload, []byte("M-SEARCH ")) ||
		bytes.HasPrefix(payload, []byte("NOTIFY ")) ||
		bytes.HasPrefix(payload, []byte("HTTP/1.1 200 OK")) {
		return VerdictMatched, Metadata{Protocol: "SSDP"}, nil
	}

	return VerdictUnknown, Metadata{}, nil
}
