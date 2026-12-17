package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	FlagSYN uint8 = 1 << 0
	FlagACK uint8 = 1 << 1
	FlagFIN uint8 = 1 << 2
	FlagRST uint8 = 1 << 3
)

// DecodedPacket holds zero-heap extracted headers from a single wire frame.
type DecodedPacket struct {
	SrcIP    netip.Addr
	DstIP    netip.Addr
	SrcPort  uint16
	DstPort  uint16
	Proto    uint8
	TCPFlags uint8
	TCPSeq   uint32
	Payload  []byte
	Length   int
}

// Decapsulator walks network headers in-place reusing pre-allocated layer structs.
type Decapsulator struct {
	link    layers.LinkType
	eth     layers.Ethernet
	loop    layers.Loopback
	ip4     layers.IPv4
	ip6     layers.IPv6
	tcp     layers.TCP
	udp     layers.UDP
	parser  *gopacket.DecodingLayerParser
	decoded []gopacket.LayerType
	output  DecodedPacket
}

// NewDecapsulator sets up zero-alloc layer decoders for the specified data link type.
func NewDecapsulator(linkType layers.LinkType) (*Decapsulator, error) {
	d := &Decapsulator{
		link:    linkType,
		decoded: make([]gopacket.LayerType, 0, 8),
	}

	var firstType gopacket.LayerType
	var decoders []gopacket.DecodingLayer

	switch linkType {
	case layers.LinkTypeIPv4, layers.LinkTypeRaw:
		firstType = layers.LayerTypeIPv4
		decoders = []gopacket.DecodingLayer{&d.ip4, &d.tcp, &d.udp}
	case layers.LinkTypeIPv6:
		firstType = layers.LayerTypeIPv6
		decoders = []gopacket.DecodingLayer{&d.ip6, &d.tcp, &d.udp}
	case layers.LinkTypeNull, layers.LinkTypeLoop:
		firstType = layers.LayerTypeLoopback
		decoders = []gopacket.DecodingLayer{&d.loop, &d.ip4, &d.ip6, &d.tcp, &d.udp}
	default:
		// Default to Ethernet
		firstType = layers.LayerTypeEthernet
		decoders = []gopacket.DecodingLayer{&d.eth, &d.ip4, &d.ip6, &d.tcp, &d.udp}
	}

	d.parser = gopacket.NewDecodingLayerParser(firstType, decoders...)
	d.parser.IgnoreUnsupported = true

	return d, nil
}

// Decode extracts transport and network fields from raw packet bytes.
func (d *Decapsulator) Decode(data []byte) (*DecodedPacket, error) {
	if len(data) == 0 {
		return nil, errors.New("empty packet data")
	}

	if d.fixedIPv4(data) {
		return &d.output, nil
	}
	return d.decodeLayers(data)
}

// fixedIPv4 handles only complete, unfragmented fixed headers. Delegate
// options, unusual lengths, other links and malformed frames to gopacket.
func (d *Decapsulator) fixedIPv4(data []byte) bool {
	ip := data
	switch d.link {
	case layers.LinkTypeEthernet:
		if len(data) < 14 || data[12] != 8 || data[13] != 0 {
			return false
		}
		ip = data[14:]
	case layers.LinkTypeIPv4, layers.LinkTypeRaw:
	default:
		return false
	}
	if len(ip) < 28 || ip[0] != 0x45 || binary.BigEndian.Uint16(ip[6:])&0x3fff != 0 || int(binary.BigEndian.Uint16(ip[2:])) != len(ip) {
		return false
	}
	t := ip[20:]
	var seq uint32
	var flags byte
	var payload []byte
	switch ip[9] {
	case 6:
		if len(t) < 20 || t[12]>>4 != 5 {
			return false
		}
		seq = binary.BigEndian.Uint32(t[4:])
		flags = (t[13]&2)>>1 | (t[13]&16)>>3 | (t[13]&1)<<2 | (t[13]&4)<<1
		payload = t[20:]
	case 17:
		if int(binary.BigEndian.Uint16(t[4:])) != len(t) {
			return false
		}
		payload = t[8:]
	default:
		return false
	}
	d.output = DecodedPacket{SrcIP: netip.AddrFrom4([4]byte(ip[12:16])), DstIP: netip.AddrFrom4([4]byte(ip[16:20])), Proto: ip[9], SrcPort: binary.BigEndian.Uint16(t), DstPort: binary.BigEndian.Uint16(t[2:]), TCPSeq: seq, TCPFlags: flags, Length: len(data), Payload: payload}
	return true
}

func (d *Decapsulator) decodeLayers(data []byte) (*DecodedPacket, error) {
	d.decoded = d.decoded[:0]
	d.output = DecodedPacket{
		Length: len(data),
	}

	err := d.parser.DecodeLayers(data, &d.decoded)
	if err != nil && len(d.decoded) == 0 {
		return nil, fmt.Errorf("decapsulate packet: %w", err)
	}

	hasNetwork := false
	hasTransport := false

	// Extract layers in order
	for _, typ := range d.decoded {
		switch typ {
		case layers.LayerTypeIPv4:
			src, ok1 := netip.AddrFromSlice(d.ip4.SrcIP)
			dst, ok2 := netip.AddrFromSlice(d.ip4.DstIP)
			if ok1 && ok2 {
				d.output.SrcIP = src.Unmap()
				d.output.DstIP = dst.Unmap()
				d.output.Proto = uint8(d.ip4.Protocol)
				hasNetwork = true
			}
		case layers.LayerTypeIPv6:
			src, ok1 := netip.AddrFromSlice(d.ip6.SrcIP)
			dst, ok2 := netip.AddrFromSlice(d.ip6.DstIP)
			if ok1 && ok2 {
				d.output.SrcIP = src.Unmap()
				d.output.DstIP = dst.Unmap()
				d.output.Proto = uint8(d.ip6.NextHeader)
				hasNetwork = true
			}
		case layers.LayerTypeTCP:
			d.output.SrcPort = uint16(d.tcp.SrcPort)
			d.output.DstPort = uint16(d.tcp.DstPort)
			d.output.Payload = d.tcp.Payload
			d.output.TCPSeq = d.tcp.Seq
			d.output.TCPFlags = 0
			if d.tcp.SYN {
				d.output.TCPFlags |= FlagSYN
			}
			if d.tcp.ACK {
				d.output.TCPFlags |= FlagACK
			}
			if d.tcp.FIN {
				d.output.TCPFlags |= FlagFIN
			}
			if d.tcp.RST {
				d.output.TCPFlags |= FlagRST
			}
			hasTransport = true
		case layers.LayerTypeUDP:
			d.output.SrcPort = uint16(d.udp.SrcPort)
			d.output.DstPort = uint16(d.udp.DstPort)
			d.output.Payload = d.udp.Payload
			hasTransport = true
		}
	}

	if !hasNetwork || !hasTransport {
		return nil, errors.New("packet missing network or transport layer")
	}

	return &d.output, nil
}
