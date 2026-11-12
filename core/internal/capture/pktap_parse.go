package capture

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"time"
)

// Direction indicates packet flow direction reported by macOS PKTAP.
type Direction uint8

const (
	DirUnknown Direction = iota
	DirInbound
	DirOutbound
)

func (d Direction) String() string {
	switch d {
	case DirInbound:
		return "in"
	case DirOutbound:
		return "out"
	default:
		return "unknown"
	}
}

// Proto represents the decoded L4 transport protocol.
type Proto uint8

const (
	ProtoOther Proto = iota
	ProtoTCP
	ProtoUDP
)

func (p Proto) String() string {
	switch p {
	case ProtoTCP:
		return "tcp"
	case ProtoUDP:
		return "udp"
	default:
		return "other"
	}
}

// Packet holds decoded macOS PKTAP metadata, L3/L4 headers, and L4 payload.
type Packet struct {
	Timestamp time.Time
	IfName    string // e.g. "en0", "lo0", "utun4"
	Direction Direction
	PID       int32
	Comm      string
	EPID      int32
	EComm     string
	Proto     Proto
	SrcIP     netip.Addr
	SrcPort   uint16
	DstIP     netip.Addr
	DstPort   uint16
	Payload   []byte // L4 payload (slice into copy of packet)
	Length    int    // total IP packet length in bytes
}

const (
	pktapMinHeaderLen = 108

	pthTypeNone   = 0
	pthTypePacket = 1

	pthFlagDirIn  = 0x00000010
	pthFlagDirOut = 0x00000020

	dltNull        = 0
	dltEN10MB      = 1
	dltRaw         = 12
	dltRawOpenBSD  = 14
	dltRawLinkType = 101
	dltLoop        = 108
	dltIPv4        = 228
	dltIPv6        = 229

	etherTypeIPv4 = 0x0800
	etherTypeIPv6 = 0x86DD
	etherTypeVLAN = 0x8100
	etherTypeQinQ = 0x88A8

	afInet        = 2
	afInet6Darwin = 30
	afInet6BSD    = 28
	afInet6OpenBS = 24
	afInet6Linux  = 10

	ipProtoTCP = 6
	ipProtoUDP = 17
)

// ParsePKTAPPacket parses a raw macOS DLT_PKTAP (link-type 258) frame into Packet.
func ParsePKTAPPacket(raw []byte, ts time.Time) (Packet, bool) {
	if len(raw) < pktapMinHeaderLen {
		return Packet{}, false
	}

	pthLen := binary.LittleEndian.Uint32(raw[0:4])
	if pthLen < pktapMinHeaderLen || int(pthLen) > len(raw) {
		return Packet{}, false
	}

	pthTypeNext := binary.LittleEndian.Uint32(raw[4:8])
	if pthTypeNext != pthTypePacket && pthTypeNext != pthTypeNone {
		return Packet{}, false
	}

	frame := raw[pthLen:]
	if len(frame) == 0 {
		return Packet{}, false
	}

	pthDLT := binary.LittleEndian.Uint32(raw[8:12])
	ifName := cStringBytes(raw[12:36])
	pthFlags := binary.LittleEndian.Uint32(raw[36:40])
	_ = binary.LittleEndian.Uint32(raw[40:44]) // pth_protocol_family
	pid := int32(binary.LittleEndian.Uint32(raw[52:56]))
	comm := cStringBytes(raw[56:76])
	epid := int32(binary.LittleEndian.Uint32(raw[84:88]))
	ecomm := cStringBytes(raw[88:108])

	dir := DirUnknown
	if pthFlags&pthFlagDirOut != 0 {
		dir = DirOutbound
	} else if pthFlags&pthFlagDirIn != 0 {
		dir = DirInbound
	}

	ipVersion, ipData, ok := unwrapLinkLayer(pthDLT, frame)
	if !ok {
		return Packet{}, false
	}

	pkt := Packet{
		Timestamp: ts,
		IfName:    ifName,
		Direction: dir,
		PID:       pid,
		Comm:      comm,
		EPID:      epid,
		EComm:     ecomm,
	}

	var l4Proto uint8
	var l4Data []byte
	var isNonFirstFrag bool

	switch ipVersion {
	case 4:
		var ok4 bool
		l4Proto, l4Data, isNonFirstFrag, ok4 = parseIPv4(ipData, &pkt)
		if !ok4 {
			return Packet{}, false
		}
	case 6:
		var ok6 bool
		l4Proto, l4Data, isNonFirstFrag, ok6 = parseIPv6(ipData, &pkt)
		if !ok6 {
			return Packet{}, false
		}
	default:
		return Packet{}, false
	}

	if isNonFirstFrag {
		pkt.Proto = ProtoOther
		return pkt, true
	}

	if !parseL4(l4Proto, l4Data, &pkt) {
		return Packet{}, false
	}

	return pkt, true
}

func unwrapLinkLayer(dlt uint32, frame []byte) (ipVersion uint8, ipData []byte, ok bool) {
	switch dlt {
	case dltEN10MB:
		if len(frame) < 14 {
			return 0, nil, false
		}
		etherType := binary.BigEndian.Uint16(frame[12:14])
		off := 14
		for tags := 0; tags < 4 && (etherType == etherTypeVLAN || etherType == etherTypeQinQ); tags++ {
			if off+4 > len(frame) {
				return 0, nil, false
			}
			etherType = binary.BigEndian.Uint16(frame[off+2 : off+4])
			off += 4
		}
		switch etherType {
		case etherTypeIPv4:
			return 4, frame[off:], true
		case etherTypeIPv6:
			return 6, frame[off:], true
		default:
			return 0, nil, false
		}

	case dltNull, dltLoop:
		if len(frame) < 4 {
			return 0, nil, false
		}
		afLE := binary.LittleEndian.Uint32(frame[0:4])
		afBE := binary.BigEndian.Uint32(frame[0:4])
		switch {
		case afLE == afInet || afBE == afInet:
			return 4, frame[4:], true
		case isAFInet6(afLE) || isAFInet6(afBE):
			return 6, frame[4:], true
		default:
			return 0, nil, false
		}

	case dltRaw, dltRawOpenBSD, dltRawLinkType, dltIPv4, dltIPv6:
		if len(frame) < 1 {
			return 0, nil, false
		}
		switch frame[0] >> 4 {
		case 4:
			return 4, frame, true
		case 6:
			return 6, frame, true
		default:
			return 0, nil, false
		}

	default:
		return 0, nil, false
	}
}

func isAFInet6(af uint32) bool {
	return af == afInet6Darwin || af == afInet6BSD || af == afInet6OpenBS || af == afInet6Linux
}

func parseIPv4(data []byte, pkt *Packet) (proto uint8, l4 []byte, nonFirstFrag bool, ok bool) {
	if len(data) < 20 {
		return 0, nil, false, false
	}
	if data[0]>>4 != 4 {
		return 0, nil, false, false
	}
	ihl := int(data[0]&0x0f) * 4
	if ihl < 20 || ihl > len(data) {
		return 0, nil, false, false
	}

	totalLen := int(binary.BigEndian.Uint16(data[2:4]))
	ipEnd := len(data)
	switch {
	case totalLen == 0:
		// Handle TSO/offloaded packets where IP total length is 0.
		pkt.Length = len(data)
	case totalLen < ihl:
		return 0, nil, false, false
	default:
		pkt.Length = totalLen
		if totalLen < ipEnd {
			ipEnd = totalLen
		}
	}

	fragOff := binary.BigEndian.Uint16(data[6:8]) & 0x1fff
	proto = data[9]

	var src, dst [4]byte
	copy(src[:], data[12:16])
	copy(dst[:], data[16:20])
	pkt.SrcIP = netip.AddrFrom4(src)
	pkt.DstIP = netip.AddrFrom4(dst)

	if fragOff != 0 {
		return proto, nil, true, true
	}
	return proto, data[ihl:ipEnd], false, true
}

func parseIPv6(data []byte, pkt *Packet) (proto uint8, l4 []byte, nonFirstFrag bool, ok bool) {
	if len(data) < 40 {
		return 0, nil, false, false
	}
	if data[0]>>4 != 6 {
		return 0, nil, false, false
	}

	payloadLen := int(binary.BigEndian.Uint16(data[4:6]))
	nextHdr := data[6]

	ipEnd := len(data)
	if payloadLen > 0 {
		pkt.Length = 40 + payloadLen
		if 40+payloadLen < ipEnd {
			ipEnd = 40 + payloadLen
		}
	} else {
		pkt.Length = len(data)
	}

	var src, dst [16]byte
	copy(src[:], data[8:24])
	copy(dst[:], data[24:40])
	pkt.SrcIP = netip.AddrFrom16(src)
	pkt.DstIP = netip.AddrFrom16(dst)

	off := 40
	for hops := 0; hops < 8; hops++ {
		switch nextHdr {
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			if off+2 > ipEnd {
				return nextHdr, nil, true, true
			}
			nextHdr = data[off]
			hdrLen := (int(data[off+1]) + 1) * 8
			if off+hdrLen > ipEnd {
				return nextHdr, nil, true, true
			}
			off += hdrLen
		case 44: // Fragment header
			if off+8 > ipEnd {
				return nextHdr, nil, true, true
			}
			nextHdr = data[off]
			fragOff := binary.BigEndian.Uint16(data[off+2:off+4]) >> 3
			off += 8
			if fragOff != 0 {
				return nextHdr, nil, true, true
			}
		case 51: // Authentication Header (AH)
			if off+2 > ipEnd {
				return nextHdr, nil, true, true
			}
			nextHdr = data[off]
			hdrLen := (int(data[off+1]) + 2) * 4
			if off+hdrLen > ipEnd {
				return nextHdr, nil, true, true
			}
			off += hdrLen
		default:
			return nextHdr, data[off:ipEnd], false, true
		}
	}

	return nextHdr, data[off:ipEnd], false, true
}

func parseL4(proto uint8, l4 []byte, pkt *Packet) bool {
	switch proto {
	case ipProtoTCP:
		pkt.Proto = ProtoTCP
		if len(l4) < 20 {
			return false
		}
		pkt.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		pkt.DstPort = binary.BigEndian.Uint16(l4[2:4])
		dataOff := int(l4[12]>>4) * 4
		if dataOff < 20 {
			return false
		}
		if dataOff < len(l4) {
			pkt.Payload = l4[dataOff:]
		}
		return true

	case ipProtoUDP:
		pkt.Proto = ProtoUDP
		if len(l4) < 8 {
			return false
		}
		pkt.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		pkt.DstPort = binary.BigEndian.Uint16(l4[2:4])
		udpLen := int(binary.BigEndian.Uint16(l4[4:6]))
		udpEnd := len(l4)
		if udpLen >= 8 && udpLen < udpEnd {
			udpEnd = udpLen
		}
		if udpEnd > 8 {
			pkt.Payload = l4[8:udpEnd]
		}
		return true

	default:
		pkt.Proto = ProtoOther
		if len(l4) > 0 {
			pkt.Payload = l4
		}
		return true
	}
}

func cStringBytes(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}
