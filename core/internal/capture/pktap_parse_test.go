package capture

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

type pktapOpts struct {
	hdrLen   uint32
	typeNext uint32
	dlt      uint32
	ifName   string
	flags    uint32
	protoFam uint32
	pid      int32
	comm     string
	epid     int32
	ecomm    string
}

func buildPKTAPHeader(o pktapOpts) []byte {
	hdrLen := o.hdrLen
	if hdrLen == 0 {
		hdrLen = 108
	}
	typeNext := o.typeNext
	if typeNext == 0 {
		typeNext = pthTypePacket
	}
	hdr := make([]byte, hdrLen)
	binary.LittleEndian.PutUint32(hdr[0:4], hdrLen)
	binary.LittleEndian.PutUint32(hdr[4:8], typeNext)
	binary.LittleEndian.PutUint32(hdr[8:12], o.dlt)
	copy(hdr[12:36], o.ifName)
	binary.LittleEndian.PutUint32(hdr[36:40], o.flags)
	binary.LittleEndian.PutUint32(hdr[40:44], o.protoFam)
	binary.LittleEndian.PutUint32(hdr[52:56], uint32(o.pid))
	copy(hdr[56:76], o.comm)
	binary.LittleEndian.PutUint32(hdr[84:88], uint32(o.epid))
	copy(hdr[88:108], o.ecomm)
	return hdr
}

func buildIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16, payload []byte) []byte {
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 5 << 4 // 20-byte TCP header
	tcp[13] = 0x18   // PSH+ACK
	copy(tcp[20:], payload)

	ip := make([]byte, 20+len(tcp))
	ip[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[8] = 64 // TTL
	ip[9] = ipProtoTCP
	s := netip.MustParseAddr(srcIP).As4()
	d := netip.MustParseAddr(dstIP).As4()
	copy(ip[12:16], s[:])
	copy(ip[16:20], d[:])
	copy(ip[20:], tcp)
	return ip
}

func buildIPv6UDP(srcIP, dstIP string, srcPort, dstPort uint16, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)

	ip6 := make([]byte, 40+len(udp))
	ip6[0] = 0x60 // IPv6
	binary.BigEndian.PutUint16(ip6[4:6], uint16(len(udp)))
	ip6[6] = ipProtoUDP
	ip6[7] = 64
	s := netip.MustParseAddr(srcIP).As16()
	d := netip.MustParseAddr(dstIP).As16()
	copy(ip6[8:24], s[:])
	copy(ip6[24:40], d[:])
	copy(ip6[40:], udp)
	return ip6
}

func TestParsePKTAP_EN10MB_IPv4TCP_En0(t *testing.T) {
	ts := time.Unix(1700000000, 123000)
	payload := []byte("GET / HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n")
	ipPkt := buildIPv4TCP("192.168.1.42", "160.79.104.10", 54321, 443, payload)

	// 14-byte Ethernet header + 4-byte 802.1Q VLAN tag
	eth := make([]byte, 18)
	binary.BigEndian.PutUint16(eth[12:14], etherTypeVLAN)
	binary.BigEndian.PutUint16(eth[14:16], 100) // VLAN ID 100
	binary.BigEndian.PutUint16(eth[16:18], etherTypeIPv4)

	raw := buildPKTAPHeader(pktapOpts{
		hdrLen:   124, // test larger XNU pktap_header size (>108)
		dlt:      dltEN10MB,
		ifName:   "en0",
		flags:    pthFlagDirOut,
		protoFam: afInet,
		pid:      4242,
		comm:     "curl",
		epid:     1234,
		ecomm:    "zsh",
	})
	raw = append(raw, eth...)
	raw = append(raw, ipPkt...)
	// Add 4 trailing Ethernet padding bytes to verify IP totalLen trimming.
	raw = append(raw, 0, 0, 0, 0)

	pkt, ok := ParsePKTAPPacket(raw, ts)
	if !ok {
		t.Fatalf("ParsePKTAPPacket returned ok=false")
	}
	if !pkt.Timestamp.Equal(ts) {
		t.Fatalf("timestamp mismatch: got %v, want %v", pkt.Timestamp, ts)
	}
	if pkt.IfName != "en0" {
		t.Fatalf("IfName = %q, want en0", pkt.IfName)
	}
	if pkt.Direction != DirOutbound {
		t.Fatalf("Direction = %v, want DirOutbound", pkt.Direction)
	}
	if pkt.PID != 4242 || pkt.Comm != "curl" {
		t.Fatalf("PID/Comm = (%d, %q), want (4242, curl)", pkt.PID, pkt.Comm)
	}
	if pkt.EPID != 1234 || pkt.EComm != "zsh" {
		t.Fatalf("EPID/EComm = (%d, %q), want (1234, zsh)", pkt.EPID, pkt.EComm)
	}
	if pkt.Proto != ProtoTCP {
		t.Fatalf("Proto = %v, want ProtoTCP", pkt.Proto)
	}
	if pkt.SrcIP != netip.MustParseAddr("192.168.1.42") || pkt.SrcPort != 54321 {
		t.Fatalf("unexpected src: %v:%d", pkt.SrcIP, pkt.SrcPort)
	}
	if pkt.DstIP != netip.MustParseAddr("160.79.104.10") || pkt.DstPort != 443 {
		t.Fatalf("unexpected dst: %v:%d", pkt.DstIP, pkt.DstPort)
	}
	if pkt.Length != len(ipPkt) {
		t.Fatalf("Length = %d, want %d", pkt.Length, len(ipPkt))
	}
	if !bytes.Equal(pkt.Payload, payload) {
		t.Fatalf("Payload = %q, want %q", pkt.Payload, payload)
	}
}

func TestParsePKTAP_DLTNull_Lo0AndUtun4(t *testing.T) {
	ts := time.Unix(1700000001, 0)
	payload := []byte("CONNECT claude.ai:443 HTTP/1.1\r\n\r\n")

	t.Run("lo0 little-endian AF_INET", func(t *testing.T) {
		ipPkt := buildIPv4TCP("127.0.0.1", "127.0.0.1", 51234, 7890, payload)
		nullHdr := make([]byte, 4)
		binary.LittleEndian.PutUint32(nullHdr, afInet)

		raw := buildPKTAPHeader(pktapOpts{
			dlt:      dltNull,
			ifName:   "lo0",
			flags:    pthFlagDirOut,
			protoFam: afInet,
			pid:      8080,
			comm:     "node",
			epid:     8080,
			ecomm:    "node",
		})
		raw = append(raw, nullHdr...)
		raw = append(raw, ipPkt...)

		pkt, ok := ParsePKTAPPacket(raw, ts)
		if !ok {
			t.Fatalf("expected ok=true for lo0 DLT_NULL")
		}
		if pkt.IfName != "lo0" || pkt.Direction != DirOutbound || pkt.Proto != ProtoTCP {
			t.Fatalf("unexpected metadata: %+v", pkt)
		}
		if pkt.SrcIP != netip.MustParseAddr("127.0.0.1") || pkt.DstPort != 7890 {
			t.Fatalf("unexpected endpoints: %v:%d -> %v:%d", pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort)
		}
		if !bytes.Equal(pkt.Payload, payload) {
			t.Fatalf("Payload mismatch: got %q, want %q", pkt.Payload, payload)
		}
	})

	t.Run("utun4 big-endian AF_INET inbound", func(t *testing.T) {
		ipPkt := buildIPv4TCP("1.1.1.1", "198.18.0.1", 443, 60000, []byte{0x16, 0x03, 0x03})
		nullHdr := make([]byte, 4)
		binary.BigEndian.PutUint32(nullHdr, afInet)

		raw := buildPKTAPHeader(pktapOpts{
			dlt:      dltNull,
			ifName:   "utun4",
			flags:    pthFlagDirIn,
			protoFam: afInet,
			pid:      9001,
			comm:     "mihomo",
			epid:     -1,
			ecomm:    "",
		})
		raw = append(raw, nullHdr...)
		raw = append(raw, ipPkt...)

		pkt, ok := ParsePKTAPPacket(raw, ts)
		if !ok {
			t.Fatalf("expected ok=true for utun4 DLT_NULL")
		}
		if pkt.IfName != "utun4" || pkt.Direction != DirInbound || pkt.PID != 9001 || pkt.EPID != -1 {
			t.Fatalf("unexpected metadata: %+v", pkt)
		}
		if pkt.SrcIP != netip.MustParseAddr("1.1.1.1") || pkt.SrcPort != 443 || pkt.DstPort != 60000 {
			t.Fatalf("unexpected endpoints: %v:%d -> %v:%d", pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort)
		}
		if !bytes.Equal(pkt.Payload, []byte{0x16, 0x03, 0x03}) {
			t.Fatalf("unexpected payload: %x", pkt.Payload)
		}
	})
}

func TestParsePKTAP_DLTRaw_IPv6UDP(t *testing.T) {
	ts := time.Unix(1700000002, 500000)
	dnsPayload := []byte{0xab, 0xcd, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01}
	ip6Pkt := buildIPv6UDP("2001:db8::1", "2606:4700:4700::1111", 53535, 53, dnsPayload)

	raw := buildPKTAPHeader(pktapOpts{
		dlt:      dltRaw,
		ifName:   "utun4",
		flags:    pthFlagDirOut,
		protoFam: afInet6Darwin,
		pid:      555,
		comm:     "mDNSResponder",
		epid:     777,
		ecomm:    "Safari",
	})
	raw = append(raw, ip6Pkt...)

	pkt, ok := ParsePKTAPPacket(raw, ts)
	if !ok {
		t.Fatalf("expected ok=true for DLT_RAW IPv6 UDP")
	}
	if pkt.IfName != "utun4" || pkt.Direction != DirOutbound || pkt.Proto != ProtoUDP {
		t.Fatalf("unexpected metadata: %+v", pkt)
	}
	if pkt.PID != 555 || pkt.Comm != "mDNSResponder" || pkt.EPID != 777 || pkt.EComm != "Safari" {
		t.Fatalf("unexpected proc metadata: %+v", pkt)
	}
	if pkt.SrcIP != netip.MustParseAddr("2001:db8::1") || pkt.SrcPort != 53535 {
		t.Fatalf("unexpected src: %v:%d", pkt.SrcIP, pkt.SrcPort)
	}
	if pkt.DstIP != netip.MustParseAddr("2606:4700:4700::1111") || pkt.DstPort != 53 {
		t.Fatalf("unexpected dst: %v:%d", pkt.DstIP, pkt.DstPort)
	}
	if pkt.Length != len(ip6Pkt) {
		t.Fatalf("Length = %d, want %d", pkt.Length, len(ip6Pkt))
	}
	if !bytes.Equal(pkt.Payload, dnsPayload) {
		t.Fatalf("Payload mismatch: got %x, want %x", pkt.Payload, dnsPayload)
	}
}

func TestParsePKTAP_MalformedAndTruncated(t *testing.T) {
	ts := time.Now()

	// Empty and short frames must never panic.
	for _, bad := range [][]byte{nil, {}, make([]byte, 50), make([]byte, 107)} {
		if _, ok := ParsePKTAPPacket(bad, ts); ok {
			t.Fatalf("expected ok=false for len=%d", len(bad))
		}
	}

	// Build a valid frame and test every truncated prefix.
	ipPkt := buildIPv4TCP("10.0.0.1", "10.0.0.2", 1234, 80, []byte("hello"))
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], etherTypeIPv4)
	valid := append(buildPKTAPHeader(pktapOpts{dlt: dltEN10MB, ifName: "en0", flags: pthFlagDirIn}), eth...)
	valid = append(valid, ipPkt...)

	for i := 0; i < len(valid); i++ {
		_, _ = ParsePKTAPPacket(valid[:i], ts)
	}

	// Non-IP EtherType (ARP 0x0806) should cleanly return false.
	arpEth := make([]byte, 42)
	binary.BigEndian.PutUint16(arpEth[12:14], 0x0806)
	arpFrame := append(buildPKTAPHeader(pktapOpts{dlt: dltEN10MB, ifName: "en0"}), arpEth...)
	if _, ok := ParsePKTAPPacket(arpFrame, ts); ok {
		t.Fatalf("expected ok=false for ARP frame")
	}
}
