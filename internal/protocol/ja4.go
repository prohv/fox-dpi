package protocol

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
)

// cursor consumes length-prefixed fields without trusting network lengths.
type cursor []byte

func (c *cursor) take(n int) []byte {
	if n < 0 || n > len(*c) {
		return nil
	}
	p := (*c)[:n]
	*c = (*c)[n:]
	return p
}
func (c *cursor) vector(width int) []byte {
	b := c.take(width)
	if b == nil {
		return nil
	}
	n := 0
	for _, x := range b {
		n = n<<8 | int(x)
	}
	return c.take(n)
}
func grease(v uint16) bool { return byte(v) == byte(v>>8) && v&15 == 10 }
func codes(p []byte) []uint16 {
	var out []uint16
	for len(p) >= 2 {
		v := binary.BigEndian.Uint16(p)
		p = p[2:]
		if !grease(v) {
			out = append(out, v)
		}
	}
	return out
}
func digest(ids, sig []uint16) string {
	if len(ids) == 0 {
		return "000000000000"
	}
	slices.Sort(ids)
	buf := make([]byte, 0, 5*(len(ids)+len(sig)))
	for i, list := range [][]uint16{ids, sig} {
		if i == 1 && len(list) > 0 {
			buf = append(buf, '_')
		}
		for j, v := range list {
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = hex.AppendEncode(buf, []byte{byte(v >> 8), byte(v)})
		}
	}
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:6])
}
func alnum(x byte) bool { return x >= '0' && x <= '9' || x >= 'a' && x <= 'z' || x >= 'A' && x <= 'Z' }

// fingerprint consumes a complete ClientHello including its four-byte handshake header.
func fingerprint(raw []byte, transport byte) (string, bool) {
	if len(raw) < 4 || len(raw) > 16384 || raw[0] != 1 {
		return "", false
	}
	msg := cursor(raw[1:])
	p := cursor(msg.vector(3))
	if len(p) < 35 {
		return "", false
	}
	version := binary.BigEndian.Uint16(p)
	p = p[34:]
	if session := p.vector(1); session == nil || len(session) > 32 {
		return "", false
	}
	suites := p.vector(2)
	if len(suites) == 0 || len(suites)%2 != 0 || len(p.vector(1)) == 0 {
		return "", false
	}
	cs := codes(suites)
	var exts cursor
	if len(p) > 0 {
		exts = p.vector(2)
		if exts == nil || len(p) > 0 {
			return "", false
		}
	}
	var ids, sig []uint16
	n := 0
	sni := "i"
	alpn := "00"
	ech := false
	for len(exts) > 0 {
		if len(exts) < 4 {
			return "", false
		}
		id := binary.BigEndian.Uint16(exts)
		exts = exts[2:]
		data := cursor(exts.vector(2))
		if data == nil {
			return "", false
		}
		if grease(id) {
			continue
		}
		n++
		if id != 0 && id != 16 {
			ids = append(ids, id)
		}
		switch id {
		case 0:
			names := cursor(data.vector(2))
			if len(data) != 0 || len(names) < 4 || names[0] != 0 {
				return "", false
			}
			names = names[1:]
			if len(names.vector(2)) == 0 {
				return "", false
			}
			sni = "d"
		case 16:
			list := cursor(data.vector(2))
			if len(data) != 0 || len(list) == 0 {
				return "", false
			}
			first := list.vector(1)
			if len(first) == 0 {
				return "", false
			}
			a, z := first[0], first[len(first)-1]
			if alnum(a) && alnum(z) {
				alpn = string([]byte{a, z})
			} else {
				const digits = "0123456789abcdef"
				alpn = string([]byte{digits[a>>4], digits[z&15]})
			}
		case 13:
			vals := data.vector(2)
			if len(vals) == 0 || len(vals)%2 != 0 || len(data) > 0 {
				return "", false
			}
			sig = codes(vals)
		case 43:
			vals := data.vector(1)
			if len(vals) == 0 || len(vals)%2 != 0 || len(data) > 0 {
				return "", false
			}
			version = 0
			for _, v := range codes(vals) {
				version = max(version, v)
			}
		case 0xfe0d:
			ech = true
		}
	}
	ver := map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 2: "s2"}[version]
	if ver == "" {
		ver = "00"
	}
	return fmt.Sprintf("%c%s%s%02d%02d%s_%s_%s", transport, ver, sni, min(99, len(cs)), min(99, n), alpn, digest(cs, nil), digest(ids, sig)), ech
}

func helloRecord(hello []byte) []byte {
	return append([]byte{22, 3, 3, byte(len(hello) >> 8), byte(len(hello))}, hello...)
}

// joinHello joins a bounded handshake spanning more than one TLS record.
func joinHello(p []byte) []byte {
	var buf []byte
	for i := 0; i < 8 && len(p) >= 5 && p[0] == 22 && p[1] == 3; i++ {
		n := int(binary.BigEndian.Uint16(p[3:]))
		if n == 0 || n > len(p)-5 || len(buf)+n > 16384 {
			return nil
		}
		payload := p[5 : 5+n]
		p = p[5+n:]
		if i == 0 && len(payload) >= 4 && helloLength(payload) <= n {
			return payload
		}
		buf = append(buf, payload...)
		if len(buf) >= 4 && helloLength(buf) <= len(buf) {
			return buf
		}
	}
	return nil
}
func helloLength(h []byte) int { return 4 + int(h[1])<<16 + int(h[2])<<8 + int(h[3]) }

func clientMetadata(hello []byte, transport byte) (Metadata, bool) {
	ja, ech := fingerprint(hello, transport)
	if ja == "" {
		return Metadata{}, false
	}
	v, m, _ := new(TLSDissector).Inspect(helloRecord(hello))
	if v != VerdictMatched {
		return Metadata{}, false
	}
	m.Details = m.DetailsMap()
	m.Details["ja4"] = ja
	if ech {
		m.Details["ech_extension"] = "present"
	}
	return m, true
}
