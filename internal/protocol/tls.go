package protocol

import (
	"encoding/binary"
)

// TLSDissector parses unencrypted TLS ClientHello handshakes to extract SNI hostnames.
type TLSDissector struct{ Fingerprint bool }

func NewTLSDissector() *TLSDissector {
	return &TLSDissector{}
}

func (d *TLSDissector) Name() string {
	return "TLS"
}

// Inspect parses record and handshake headers, skips length vectors, and decodes SNI TLVs.
func (d *TLSDissector) Inspect(payload []byte) (Verdict, Metadata, error) {
	// Must have at least TLS record header (5 bytes)
	if len(payload) < 5 {
		if len(payload) >= 1 && payload[0] == 0x16 {
			return VerdictNeedMoreData, Metadata{}, nil
		}
		return VerdictUnknown, Metadata{}, nil
	}

	// Byte 0: TLS ContentType (0x14=CCS, 0x15=Alert, 0x16=Handshake, 0x17=AppData)
	// Byte 1-2: SSL 3.0 / TLS 1.X (0x03 0x00..0x04)
	contentType := payload[0]
	if !IsTLSRecordHeader(payload) {
		return VerdictUnknown, Metadata{}, nil
	}

	recordLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if recordLen == 0 || recordLen > 18432 {
		return VerdictUnknown, Metadata{}, nil
	}

	// Non-ClientHello TLS record (e.g., mid-stream Application Data 0x17, ServerHello 0x16+0x02, Alert 0x15, CCS 0x14)
	if contentType != 0x16 {
		return VerdictMatched, Metadata{
			Protocol: "TLS",
			Version:  tlsRecordVersion(payload[2]),
		}, nil
	}

	if len(payload) < 9 {
		return VerdictNeedMoreData, Metadata{}, nil
	}

	if len(payload) < 5+recordLen {
		return VerdictNeedMoreData, Metadata{}, nil
	}

	// Non-ClientHello handshake record (e.g., ServerHello 0x02, Certificate 0x0b)
	if payload[5] != 0x01 {
		return VerdictMatched, Metadata{
			Protocol: "TLS",
			Version:  tlsRecordVersion(payload[2]),
		}, nil
	}

	if d.Fingerprint {
		hello := joinHello(payload)
		if hello == nil {
			return VerdictNeedMoreData, Metadata{}, nil
		}
		if m, ok := clientMetadata(hello, 't'); ok {
			return VerdictMatched, m, nil
		}
		return VerdictUnknown, Metadata{}, ErrMalformedData
	}
	if recordLen < 6 {
		return VerdictUnknown, Metadata{}, ErrMalformedData
	}
	payload = payload[:5+recordLen]
	clientVerMajor := payload[9]
	clientVerMinor := payload[10]

	var versionStr string
	if clientVerMajor == 3 {
		switch clientVerMinor {
		case 1:
			versionStr = "TLS 1.0"
		case 2:
			versionStr = "TLS 1.1"
		case 3:
			versionStr = "TLS 1.2/1.3"
		default:
			versionStr = "TLS"
		}
	} else {
		versionStr = "SSL"
	}

	// Offset at start of Session ID (byte 43)
	offset := 43
	if offset >= len(payload) {
		return VerdictNeedMoreData, Metadata{}, nil
	}

	// Skip Session ID
	sessionIDLen := int(payload[offset])
	offset += 1 + sessionIDLen
	if offset+2 > len(payload) {
		return VerdictNeedMoreData, Metadata{}, nil
	}

	// Skip Cipher Suites
	cipherSuitesLen := int(binary.BigEndian.Uint16(payload[offset : offset+2]))
	offset += 2 + cipherSuitesLen
	if offset+1 > len(payload) {
		return VerdictNeedMoreData, Metadata{}, nil
	}

	// Skip Compression Methods
	compressionLen := int(payload[offset])
	offset += 1 + compressionLen
	if offset+2 > len(payload) {
		// Valid TLS ClientHello with no extensions (direct IP or legacy TLS)
		return VerdictMatched, Metadata{
			Protocol: "TLS",
			Host:     "direct-ip",
			SNI:      "none",
			Version:  versionStr,
		}, nil
	}

	// Parse Extensions TLV
	extensionsLen := int(binary.BigEndian.Uint16(payload[offset : offset+2]))
	offset += 2
	extensionsEnd := offset + extensionsLen
	if extensionsEnd > len(payload) {
		return VerdictNeedMoreData, Metadata{}, nil
	}

	for offset+4 <= extensionsEnd {
		extType := binary.BigEndian.Uint16(payload[offset : offset+2])
		extLen := int(binary.BigEndian.Uint16(payload[offset+2 : offset+4]))
		offset += 4

		if offset+extLen > extensionsEnd {
			return VerdictNeedMoreData, Metadata{}, nil
		}

		// Extension 0x0000: Server Name Indication (SNI)
		if extType == 0x0000 {
			if extLen < 5 {
				return VerdictUnknown, Metadata{}, ErrMalformedData
			}
			// Skip Server Name List length (2 bytes)
			// Server Name Type must be host_name (0x00)
			nameType := payload[offset+2]
			if nameType != 0x00 {
				return VerdictUnknown, Metadata{}, ErrMalformedData
			}

			nameLen := int(binary.BigEndian.Uint16(payload[offset+3 : offset+5]))
			if offset+5+nameLen > offset+extLen {
				return VerdictNeedMoreData, Metadata{}, nil
			}

			serverName := InternString(payload[offset+5 : offset+5+nameLen])
			return VerdictMatched, Metadata{
				Protocol: "TLS",
				Host:     serverName,
				SNI:      serverName,
				Version:  versionStr,
			}, nil
		}

		offset += extLen
	}

	// Valid TLS ClientHello without SNI extension (direct IP connection)
	return VerdictMatched, Metadata{
		Protocol: "TLS",
		Host:     "direct-ip",
		SNI:      "none",
		Version:  versionStr,
	}, nil
}

// IsTLSRecordHeader reports whether payload begins with a 5-byte TLS record header
// (ContentType 0x14..0x17 and legacy version 0x03 0x00..0x04).
func IsTLSRecordHeader(payload []byte) bool {
	if len(payload) < 5 {
		return false
	}
	ct := payload[0]
	if ct < 0x14 || ct > 0x17 {
		return false
	}
	return payload[1] == 0x03 && payload[2] <= 0x04
}

func tlsRecordVersion(minor byte) string {
	switch minor {
	case 0:
		return "SSL 3.0"
	case 1:
		return "TLS 1.0"
	case 2:
		return "TLS 1.1"
	case 3, 4:
		return "TLS 1.2/1.3"
	default:
		return "TLS"
	}
}
