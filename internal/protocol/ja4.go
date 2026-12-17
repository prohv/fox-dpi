package protocol

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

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
func codes(out []uint16, p []byte) []uint16 {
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
	var scratch [256]byte
	buf := scratch[:0]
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

// clientMetadata consumes a complete ClientHello including its four-byte handshake header.
func clientMetadata(raw []byte, transport byte) (Metadata, bool) {
	if len(raw) < 4 || len(raw) > 16384 || raw[0] != 1 {
		return Metadata{}, false
	}
	msg := cursor(raw[1:])
	p := cursor(msg.vector(3))
	if len(p) < 35 {
		return Metadata{}, false
	}
	version := binary.BigEndian.Uint16(p)
	m := Metadata{Protocol: "TLS", Host: "direct-ip", SNI: "none", Version: "TLS"}
	switch version {
	case 0x301:
		m.Version = "TLS 1.0"
	case 0x302:
		m.Version = "TLS 1.1"
	case 0x303:
		m.Version = "TLS 1.2/1.3"
	}
	p = p[34:]
	if session := p.vector(1); session == nil || len(session) > 32 {
		return Metadata{}, false
	}
	suites := p.vector(2)
	if len(suites) == 0 || len(suites)%2 != 0 || len(p.vector(1)) == 0 {
		return Metadata{}, false
	}
	var ciphers [32]uint16
	cs := codes(ciphers[:0], suites)
	var exts cursor
	if len(p) > 0 {
		exts = p.vector(2)
		if exts == nil || len(p) > 0 {
			return Metadata{}, false
		}
	}
	var ids, sig []uint16
	n := 0
	sni := "i"
	alpn := "00"
	ech := false
	for len(exts) > 0 {
		if len(exts) < 4 {
			return Metadata{}, false
		}
		id := binary.BigEndian.Uint16(exts)
		exts = exts[2:]
		data := cursor(exts.vector(2))
		if data == nil {
			return Metadata{}, false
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
				return Metadata{}, false
			}
			names = names[1:]
			name := names.vector(2)
			if len(name) == 0 || len(names) != 0 || sni == "d" {
				return Metadata{}, false
			}
			m.Host = InternString(name)
			m.SNI = m.Host
			sni = "d"
		case 16:
			list := cursor(data.vector(2))
			if len(data) != 0 || len(list) == 0 {
				return Metadata{}, false
			}
			first := list.vector(1)
			if len(first) == 0 {
				return Metadata{}, false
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
				return Metadata{}, false
			}
			sig = codes(nil, vals)
		case 43:
			vals := data.vector(1)
			if len(vals) == 0 || len(vals)%2 != 0 || len(data) > 0 {
				return Metadata{}, false
			}
			version = 0
			for _, v := range codes(nil, vals) {
				version = max(version, v)
			}
		case 0xfe0d:
			ech = true
		}
	}
	ver := "00"
	if version >= 0x300 && version <= 0x304 {
		ver = [...]string{"s3", "10", "11", "12", "13"}[version-0x300]
	} else if version == 2 {
		ver = "s2"
	}
	// JA4 has fixed-width decimal counts. Avoid reflection and formatting on each hello.
	var prefix [10]byte
	prefix[0] = transport
	copy(prefix[1:], ver)
	prefix[3] = sni[0]
	for i, v := range [2]int{min(99, len(cs)), min(99, n)} {
		prefix[4+i*2] = byte(v/10) + '0'
		prefix[5+i*2] = byte(v%10) + '0'
	}
	copy(prefix[8:], alpn)
	m.JA4 = string(prefix[:]) + "_" + digest(cs, nil) + "_" + digest(ids, sig)
	m.ECH = ech
	return m, true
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
