package sniffer

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestDNSCachePutLookupAndEviction(t *testing.T) {
	cache := NewDNSCache(2, 10*time.Second)

	ip1 := netip.MustParseAddr("1.1.1.1")
	ip2 := netip.MustParseAddr("8.8.8.8")
	ip3 := netip.MustParseAddr("9.9.9.9")

	cache.Put(ip1, "One.One.One.One.", 10*time.Second)
	cache.Put(ip2, "dns.google", 10*time.Second)

	if got, ok := cache.Lookup(ip1); !ok || got != "one.one.one.one" {
		t.Fatalf("expected normalized domain for ip1, got (%q, %v)", got, ok)
	}

	// Inserting 3rd entry should evict oldest (ip1).
	cache.Put(ip3, "dns.quad9.net", 10*time.Second)
	if _, ok := cache.Lookup(ip1); ok {
		t.Fatalf("expected ip1 to be evicted")
	}
	if got, ok := cache.Lookup(ip3); !ok || got != "dns.quad9.net" {
		t.Fatalf("expected dns.quad9.net for ip3, got (%q, %v)", got, ok)
	}

	// TTL expiration
	shortIP := netip.MustParseAddr("192.0.2.1")
	cache.Put(shortIP, "short.example.com", 20*time.Millisecond)
	time.Sleep(30 * time.Millisecond)
	if _, ok := cache.Lookup(shortIP); ok {
		t.Fatalf("expected expired entry to miss")
	}
}

func TestIngestDNSResponseCNAMEAndCompression(t *testing.T) {
	// Construct a real DNS response wire payload with:
	// Question: api.anthropic.com (offset 12)
	// Answer 1: pointer to offset 12 (api.anthropic.com) -> CNAME edge.anthropic.com (using pointer to "anthropic.com" @ offset 16)
	// Answer 2: pointer to CNAME target -> A 160.79.104.10 (TTL 300)
	// Answer 3: pointer to CNAME target -> AAAA 2607:6bc0::10 (TTL 300)
	var pkt []byte

	// DNS Header (12 bytes)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0x1234) // ID
	binary.BigEndian.PutUint16(hdr[2:4], 0x8180) // QR=1, RD=1, RA=1, RCODE=0
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(hdr[6:8], 3)      // ANCOUNT=3
	pkt = append(pkt, hdr...)

	// Question @ offset 12: "api.anthropic.com"
	// offset 12: 3 "api" (4 bytes)
	// offset 16: 9 "anthropic" (10 bytes)
	// offset 26: 3 "com" (4 bytes)
	// offset 30: 0
	qnameOff := len(pkt)
	pkt = append(pkt, 3, 'a', 'p', 'i')
	anthropicOff := len(pkt)
	pkt = append(pkt, 9, 'a', 'n', 't', 'h', 'r', 'o', 'p', 'i', 'c')
	pkt = append(pkt, 3, 'c', 'o', 'm', 0)
	pkt = append(pkt, 0, 1, 0, 1) // QTYPE=A, QCLASS=IN

	// Answer 1: CNAME api.anthropic.com -> edge.anthropic.com
	pkt = append(pkt, 0xC0, byte(qnameOff)) // compressed owner name
	pkt = append(pkt, 0, 5, 0, 1)           // TYPE=CNAME, CLASS=IN
	pkt = append(pkt, 0, 0, 1, 44)          // TTL=300
	pkt = append(pkt, 0, 7)                 // RDLENGTH = 1+4+2 = 7
	cnameTargetOff := len(pkt)
	pkt = append(pkt, 4, 'e', 'd', 'g', 'e', 0xC0, byte(anthropicOff))

	// Answer 2: A edge.anthropic.com -> 160.79.104.10
	pkt = append(pkt, 0xC0, byte(cnameTargetOff))
	pkt = append(pkt, 0, 1, 0, 1)  // TYPE=A, CLASS=IN
	pkt = append(pkt, 0, 0, 1, 44) // TTL=300
	pkt = append(pkt, 0, 4)        // RDLENGTH=4
	pkt = append(pkt, 160, 79, 104, 10)

	// Answer 3: AAAA edge.anthropic.com -> 2607:6bc0::10
	pkt = append(pkt, 0xC0, byte(cnameTargetOff))
	pkt = append(pkt, 0, 28, 0, 1) // TYPE=AAAA, CLASS=IN
	pkt = append(pkt, 0, 0, 1, 44) // TTL=300
	pkt = append(pkt, 0, 16)       // RDLENGTH=16
	ip6 := netip.MustParseAddr("2607:6bc0::10").As16()
	pkt = append(pkt, ip6[:]...)

	cache := NewDNSCache(128, time.Minute)
	domain := cache.IngestDNSResponse(pkt)
	if domain != "api.anthropic.com" {
		t.Fatalf("got query domain %q, want %q", domain, "api.anthropic.com")
	}

	if got, ok := cache.Lookup(netip.MustParseAddr("160.79.104.10")); !ok || got != "api.anthropic.com" {
		t.Fatalf("expected A record mapped to api.anthropic.com, got (%q, %v)", got, ok)
	}
	if got, ok := cache.Lookup(netip.MustParseAddr("2607:6bc0::10")); !ok || got != "api.anthropic.com" {
		t.Fatalf("expected AAAA record mapped to api.anthropic.com, got (%q, %v)", got, ok)
	}
}

func TestIngestDNSResponsePointerLoopAndTruncated(t *testing.T) {
	cache := NewDNSCache(64, time.Minute)

	// Self-referencing compression pointer at offset 12 (0xC0 0x0C) must not hang or panic.
	loopPkt := make([]byte, 18)
	binary.BigEndian.PutUint16(loopPkt[2:4], 0x8180)
	binary.BigEndian.PutUint16(loopPkt[4:6], 1)
	loopPkt[12] = 0xC0
	loopPkt[13] = 0x0C
	if dom := cache.IngestDNSResponse(loopPkt); dom != "" {
		t.Fatalf("expected empty domain on pointer loop, got %q", dom)
	}

	// Query (QR=0) should be ignored.
	queryPkt := make([]byte, 20)
	binary.BigEndian.PutUint16(queryPkt[2:4], 0x0100)
	binary.BigEndian.PutUint16(queryPkt[4:6], 1)
	if dom := cache.IngestDNSResponse(queryPkt); dom != "" {
		t.Fatalf("expected empty domain on DNS query, got %q", dom)
	}

	// Truncated inputs must never panic.
	for i := 0; i < len(loopPkt); i++ {
		_ = cache.IngestDNSResponse(loopPkt[:i])
	}
}

func buildTLSClientHello(sni string) []byte {
	var exts []byte
	if sni != "" {
		nameBytes := []byte(sni)
		// ServerName entry: type(1)=0x00, len(2), name
		entry := make([]byte, 3+len(nameBytes))
		entry[0] = 0x00
		binary.BigEndian.PutUint16(entry[1:3], uint16(len(nameBytes)))
		copy(entry[3:], nameBytes)

		// ServerNameList: listLen(2) + entry
		sniBody := make([]byte, 2+len(entry))
		binary.BigEndian.PutUint16(sniBody[0:2], uint16(len(entry)))
		copy(sniBody[2:], entry)

		// Dummy extension before SNI (e.g. supported_versions 0x002b)
		exts = append(exts, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04)

		// SNI extension (type 0x0000)
		sniExt := make([]byte, 4+len(sniBody))
		binary.BigEndian.PutUint16(sniExt[0:2], 0x0000)
		binary.BigEndian.PutUint16(sniExt[2:4], uint16(len(sniBody)))
		copy(sniExt[4:], sniBody)
		exts = append(exts, sniExt...)
	}

	// ClientHello body
	var body []byte
	body = append(body, 0x03, 0x03)       // TLS 1.2 legacy version
	body = append(body, make([]byte, 32)...) // Random
	body = append(body, 0x00)             // SessionID len = 0
	body = append(body, 0x00, 0x02, 0x13, 0x01) // 1 cipher suite
	body = append(body, 0x01, 0x00)       // 1 compression method (null)
	if len(exts) > 0 {
		extLen := make([]byte, 2)
		binary.BigEndian.PutUint16(extLen, uint16(len(exts)))
		body = append(body, extLen...)
		body = append(body, exts...)
	}

	// Handshake header: type=0x01 + uint24 length
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	// TLS Record header: type=0x16, ver=0x0301, len(2)
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestExtractTLSSNI(t *testing.T) {
	ch := buildTLSClientHello("API.Anthropic.COM")
	if got := ExtractTLSSNI(ch); got != "api.anthropic.com" {
		t.Fatalf("got SNI %q, want %q", got, "api.anthropic.com")
	}

	// No SNI extension
	noSNI := buildTLSClientHello("")
	if got := ExtractTLSSNI(noSNI); got != "" {
		t.Fatalf("expected empty SNI, got %q", got)
	}

	// Truncated at every single byte prefix must never panic.
	for i := 0; i < len(ch); i++ {
		_ = ExtractTLSSNI(ch[:i])
	}

	// Non-TLS data
	if got := ExtractTLSSNI([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")); got != "" {
		t.Fatalf("expected empty SNI on HTTP traffic, got %q", got)
	}
}

func TestExtractHTTPDomain(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "CONNECT with port",
			in:   "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n",
			want: "api.anthropic.com",
		},
		{
			name: "GET with Host header and port",
			in:   "GET / HTTP/1.1\r\nUser-Agent: curl\r\nHost: Claude.AI:443\r\n\r\n",
			want: "claude.ai",
		},
		{
			name: "POST with lowercase host header",
			in:   "POST /v1/messages HTTP/1.1\r\nhost: api.openai.com\r\n\r\n",
			want: "api.openai.com",
		},
		{
			name: "GET proxy absolute URI fallback",
			in:   "GET http://example.org:8080/index.html HTTP/1.1\r\nUser-Agent: test\r\n",
			want: "example.org",
		},
		{
			name: "non-HTTP binary",
			in:   "\x16\x03\x01\x00\x20randombytes",
			want: "",
		},
		{
			name: "truncated",
			in:   "GET /",
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExtractHTTPDomain([]byte(tc.in)); got != tc.want {
				t.Fatalf("ExtractHTTPDomain(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestExtractSOCKS5Domain(t *testing.T) {
	// SOCKS5 TCP CONNECT with ATYP=0x03 (domain = "api.anthropic.com", port = 443)
	domain := "API.Anthropic.com"
	tcpReq := []byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}
	tcpReq = append(tcpReq, []byte(domain)...)
	tcpReq = append(tcpReq, 0x01, 0xBB) // port 443

	if got := ExtractSOCKS5Domain(tcpReq); got != "api.anthropic.com" {
		t.Fatalf("got SOCKS5 TCP domain %q, want %q", got, "api.anthropic.com")
	}

	// SOCKS5 UDP associate datagram with ATYP=0x03 (domain = "dns.google", port = 53)
	udpDomain := "dns.google"
	udpReq := []byte{0x00, 0x00, 0x00, 0x03, byte(len(udpDomain))}
	udpReq = append(udpReq, []byte(udpDomain)...)
	udpReq = append(udpReq, 0x00, 0x35) // port 53
	udpReq = append(udpReq, 0xAA, 0xBB) // UDP payload

	if got := ExtractSOCKS5Domain(udpReq); got != "dns.google" {
		t.Fatalf("got SOCKS5 UDP domain %q, want %q", got, "dns.google")
	}

	// ATYP=0x01 (IPv4) should return ""
	ipv4Req := []byte{0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xBB}
	if got := ExtractSOCKS5Domain(ipv4Req); got != "" {
		t.Fatalf("expected empty domain for IPv4 ATYP, got %q", got)
	}

	// Truncated inputs must never panic and must return ""
	for i := 0; i < len(tcpReq); i++ {
		if got := ExtractSOCKS5Domain(tcpReq[:i]); got != "" {
			t.Fatalf("expected empty domain for truncated len %d, got %q", i, got)
		}
	}
}
