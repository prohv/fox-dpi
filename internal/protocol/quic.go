package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"time"
)

func (c *cursor) vint() int {
	if len(*c) == 0 {
		return -1
	}
	p := c.take(1 << ((*c)[0] >> 6))
	if p == nil {
		return -1
	}
	v := int(p[0] & 63)
	for _, x := range p[1:] {
		v = v<<8 | int(x)
	}
	return v
}

var v1Salt, _ = hex.DecodeString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
var v2Salt, _ = hex.DecodeString("0dede3def700a6db819381be6e269dcbf9bd2ed9")

func expand(secret []byte, label string, n int) []byte {
	label = "tls13 " + label
	info := string([]byte{0, byte(n), byte(len(label))}) + label + "\x00"
	key, _ := hkdf.Expand(sha256.New, secret, info, n)
	return key
}

// Only QUIC client Initial protection is public (RFC 9001 section 5.2).
func openInitial(packet, dcid []byte, offset int, v2 bool) []byte {
	if offset+20 > len(packet) || len(packet) > 16384 {
		return nil
	}
	salt, label := v1Salt, "quic"
	if v2 {
		salt, label = v2Salt, "quicv2"
	}
	initial, _ := hkdf.Extract(sha256.New, dcid, salt)
	secret := expand(initial, "client in", 32)
	hp, _ := aes.NewCipher(expand(secret, label+" hp", 16))
	var mask [16]byte
	hp.Encrypt(mask[:], packet[offset+4:offset+20])
	first := packet[0] ^ mask[0]&15
	if first&12 != 0 {
		return nil
	}
	n := int(first&3) + 1
	header := append([]byte(nil), packet[:offset+n]...)
	header[0] = first
	iv := expand(secret, label+" iv", 12)
	for i := 0; i < n; i++ {
		header[offset+i] ^= mask[i+1]
		iv[12-n+i] ^= header[offset+i]
	}
	key, _ := aes.NewCipher(expand(secret, label+" key", 16))
	aead, _ := cipher.NewGCM(key)
	data, _ := aead.Open(nil, iv, packet[offset+n:], header)
	return data
}

type fragments struct {
	at         time.Time
	buf        [4096]byte
	seen       [4096]bool
	contiguous int
}

// QUICInspector is owned by the serial packet reader. Only authenticated fragments are cached.
type QUICInspector struct{ pending map[string]*fragments }

func (q *QUICInspector) crypto(id string, p cursor, ts time.Time) []byte {
	f := q.pending[id]
	if f == nil || ts.Sub(f.at) > 3*time.Second || ts.Before(f.at) {
		if q.pending == nil {
			q.pending = make(map[string]*fragments)
		}
		if len(q.pending) >= 128 {
			for k, v := range q.pending {
				if ts.Sub(v.at) > 3*time.Second || ts.Before(v.at) {
					delete(q.pending, k)
				}
			}
			if len(q.pending) >= 128 {
				return nil
			}
		}
		f = &fragments{at: ts}
		q.pending[id] = f
	}
	for len(p) > 0 {
		kind := p.vint()
		switch kind {
		case 0, 1:
			continue
		case 2, 3:
			// A client may acknowledge a server Initial before more CRYPTO data.
			if p.vint() < 0 || p.vint() < 0 {
				return nil
			}
			ranges := p.vint()
			if ranges < 0 || ranges > 64 || p.vint() < 0 {
				return nil
			}
			for i := 0; i < ranges; i++ {
				if p.vint() < 0 || p.vint() < 0 {
					return nil
				}
			}
			if kind == 3 && (p.vint() < 0 || p.vint() < 0 || p.vint() < 0) {
				return nil
			}
		case 6:
			off, n := p.vint(), p.vint()
			if off < 0 || n < 0 || off > len(f.buf) || n > len(f.buf)-off || n > len(p) {
				return nil
			}
			for i, x := range p.take(n) {
				j := off + i
				if f.seen[j] && f.buf[j] != x {
					delete(q.pending, id)
					return nil
				}
				f.buf[j] = x
				f.seen[j] = true
			}
			for f.contiguous < len(f.buf) && f.seen[f.contiguous] {
				f.contiguous++
			}
			if f.contiguous >= 4 && helloLength(f.buf[:]) <= f.contiguous {
				delete(q.pending, id)
				return f.buf[:helloLength(f.buf[:])]
			}
		default:
			return nil
		}
	}
	return nil
}

// Inspect checks long headers, then tries to authenticate a client Initial.
// Never classify arbitrary short-header bytes as QUIC or assume HTTP/3.
func (q *QUICInspector) Inspect(packet []byte, ts time.Time, flowID string) (Metadata, bool) {
	if len(packet) < 7 || packet[0]&128 == 0 {
		return Metadata{}, false
	}
	version := binary.BigEndian.Uint32(packet[1:])
	v2 := version == 0x6b3343cf
	if version != 0 && (!v2 && version != 1 || packet[0]&64 == 0) {
		return Metadata{}, false
	}
	p := cursor(packet[5:])
	dcid := p.vector(1)
	scid := p.vector(1)
	if dcid == nil || scid == nil || len(dcid) > 20 || len(scid) > 20 {
		return Metadata{}, false
	}
	kind := (packet[0] >> 4) & 3
	if v2 {
		kind = (kind + 3) & 3
	}
	m := Metadata{Protocol: "QUIC", Version: "v1"}
	if v2 {
		m.Version = "v2"
	}
	if version == 0 {
		if len(p) < 4 || len(p)%4 != 0 {
			return Metadata{}, false
		}
		m.Version = "negotiation"
	} else if kind == 3 {
		if len(p) <= 16 {
			return Metadata{}, false
		}
	} else {
		if kind == 0 {
			if p.take(p.vint()) == nil {
				return Metadata{}, false
			}
		}
		n := p.vint()
		if n < 20 || n > len(p) {
			return Metadata{}, false
		}
		if kind == 0 && len(dcid) >= 8 && len(packet) >= 1200 {
			off := len(packet) - len(p)
			data := openInitial(packet[:off+n], dcid, off, v2)
			if data != nil {
				hello := q.crypto(flowID+":"+string(packet[1:5])+string(dcid), data, ts)
				if meta, ok := clientMetadata(hello, 'q'); ok {
					meta.Protocol = "QUIC"
					meta.Details = meta.DetailsMap()
					meta.Details["quic_version"] = m.Version
					meta.Details["confidence"] = "authenticated_initial"
					return meta, true
				}
				m.Details = map[string]string{"confidence": "authenticated_initial", "quic_version": m.Version}
				return m, true
			}
		}
	}
	m.Details = map[string]string{"confidence": "header_only", "quic_version": m.Version}
	return m, true
}
