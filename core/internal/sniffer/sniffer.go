package sniffer

import (
	"bytes"
	"container/list"
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	defaultDNSMaxEntries = 4096
	defaultDNSTTL        = 5 * time.Minute
	maxDNSTTL            = 24 * time.Hour
	maxDNSNameJumps      = 16
	maxDNSNameLen        = 255
	maxHTTPScanBytes     = 4096
)

type dnsEntry struct {
	ip        netip.Addr
	domain    string
	expiresAt time.Time
	elem      *list.Element
}

// DNSCache maps IP addresses to resolved domain names with TTL expiration and bounded size.
type DNSCache struct {
	maxEntries int
	defaultTTL time.Duration

	mu      sync.RWMutex
	entries map[netip.Addr]*dnsEntry
	order   *list.List // front = oldest inserted/updated, back = newest
}

// NewDNSCache creates a bounded TTL DNS cache.
func NewDNSCache(maxEntries int, defaultTTL time.Duration) *DNSCache {
	if maxEntries <= 0 {
		maxEntries = defaultDNSMaxEntries
	}
	if defaultTTL <= 0 {
		defaultTTL = defaultDNSTTL
	}
	return &DNSCache{
		maxEntries: maxEntries,
		defaultTTL: defaultTTL,
		entries:    make(map[netip.Addr]*dnsEntry, min(maxEntries, 256)),
		order:      list.New(),
	}
}

// Put stores an IP -> domain mapping with the specified TTL (or defaultTTL if ttl <= 0).
func (c *DNSCache) Put(ip netip.Addr, domain string, ttl time.Duration) {
	if c == nil || !ip.IsValid() {
		return
	}
	ip = ip.Unmap()
	domain = normalizeDomain(domain)
	if domain == "" {
		return
	}
	if ttl <= 0 {
		ttl = c.defaultTTL
	}
	if ttl > maxDNSTTL {
		ttl = maxDNSTTL
	}

	now := time.Now()
	exp := now.Add(ttl)

	c.mu.Lock()
	defer c.mu.Unlock()

	if existing, ok := c.entries[ip]; ok {
		existing.domain = domain
		existing.expiresAt = exp
		c.order.MoveToBack(existing.elem)
		return
	}

	// Evict expired entries from the front first, then oldest if still at capacity.
	for len(c.entries) >= c.maxEntries {
		front := c.order.Front()
		if front == nil {
			break
		}
		ev := front.Value.(*dnsEntry)
		c.order.Remove(front)
		delete(c.entries, ev.ip)
	}

	e := &dnsEntry{
		ip:        ip,
		domain:    domain,
		expiresAt: exp,
	}
	e.elem = c.order.PushBack(e)
	c.entries[ip] = e
}

// Lookup returns the cached domain for ip if present and not expired.
func (c *DNSCache) Lookup(ip netip.Addr) (string, bool) {
	if c == nil || !ip.IsValid() {
		return "", false
	}
	ip = ip.Unmap()
	now := time.Now()

	c.mu.RLock()
	e, ok := c.entries[ip]
	if !ok || !now.Before(e.expiresAt) {
		c.mu.RUnlock()
		return "", false
	}
	domain := e.domain
	c.mu.RUnlock()
	return domain, true
}

// IngestDNSResponse parses a raw DNS wire payload (UDP payload, or TCP DNS with 2-byte length prefix stripped);
// extracts A / AAAA answers (following CNAME chains) and records ip -> query domain in DNSCache.
// Returns the query domain if any.
func (c *DNSCache) IngestDNSResponse(payload []byte) string {
	if len(payload) < 12 {
		return ""
	}

	flags := binary.BigEndian.Uint16(payload[2:4])
	isResponse := flags&0x8000 != 0
	rcode := flags & 0x000f
	if !isResponse || rcode != 0 {
		return ""
	}

	qdCount := int(binary.BigEndian.Uint16(payload[4:6]))
	anCount := int(binary.BigEndian.Uint16(payload[6:8]))

	offset := 12
	var queryDomain string

	for i := 0; i < qdCount; i++ {
		name, nextOff, ok := readDNSName(payload, offset)
		if !ok || nextOff+4 > len(payload) {
			return ""
		}
		if i == 0 {
			queryDomain = name
		}
		offset = nextOff + 4 // QTYPE (2) + QCLASS (2)
	}

	if anCount == 0 || offset >= len(payload) {
		return queryDomain
	}

	type cnamePair struct {
		owner  string
		target string
	}
	type ipRecord struct {
		owner string
		ip    netip.Addr
		ttl   uint32
	}

	var cnames []cnamePair
	var ips []ipRecord

	for i := 0; i < anCount && offset < len(payload); i++ {
		owner, nextOff, ok := readDNSName(payload, offset)
		if !ok || nextOff+10 > len(payload) {
			break
		}
		rrType := binary.BigEndian.Uint16(payload[nextOff : nextOff+2])
		rrClass := binary.BigEndian.Uint16(payload[nextOff+2 : nextOff+4])
		rrTTL := binary.BigEndian.Uint32(payload[nextOff+4 : nextOff+8])
		rdLen := int(binary.BigEndian.Uint16(payload[nextOff+8 : nextOff+10]))

		rdataStart := nextOff + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(payload) {
			break
		}
		offset = rdataEnd

		if rrClass != 1 { // CLASS IN
			continue
		}

		switch rrType {
		case 1: // A
			if rdLen == 4 {
				var b4 [4]byte
				copy(b4[:], payload[rdataStart:rdataEnd])
				ips = append(ips, ipRecord{
					owner: owner,
					ip:    netip.AddrFrom4(b4),
					ttl:   rrTTL,
				})
			}
		case 28: // AAAA
			if rdLen == 16 {
				var b16 [16]byte
				copy(b16[:], payload[rdataStart:rdataEnd])
				ips = append(ips, ipRecord{
					owner: owner,
					ip:    netip.AddrFrom16(b16),
					ttl:   rrTTL,
				})
			}
		case 5: // CNAME
			if rdLen > 0 {
				if target, nameEnd, tok := readDNSName(payload, rdataStart); tok && nameEnd <= rdataEnd && target != "" {
					cnames = append(cnames, cnamePair{owner: owner, target: target})
				}
			}
		}
	}

	if c != nil && len(ips) > 0 {
		aliases := make(map[string]struct{}, len(cnames)+1)
		if queryDomain != "" {
			aliases[queryDomain] = struct{}{}
			// Resolve CNAME chain via bounded fixpoint loop (handles out-of-order and cycles safely).
			for iter := 0; iter < 16; iter++ {
				added := false
				for _, cn := range cnames {
					if _, ok := aliases[cn.owner]; ok {
						if _, exists := aliases[cn.target]; !exists {
							aliases[cn.target] = struct{}{}
							added = true
						}
					}
				}
				if !added {
					break
				}
			}
		}

		for _, rec := range ips {
			targetDomain := queryDomain
			if queryDomain != "" {
				if _, ok := aliases[rec.owner]; !ok {
					continue
				}
			} else {
				targetDomain = rec.owner
			}
			if targetDomain == "" {
				continue
			}

			var ttl time.Duration
			if rec.ttl > 0 {
				ttl = time.Duration(rec.ttl) * time.Second
			}
			c.Put(rec.ip, targetDomain, ttl)
		}
	}

	return queryDomain
}

// readDNSName decodes a DNS wire-format domain name starting at start, supporting RFC 1035 compression pointers.
func readDNSName(msg []byte, start int) (string, int, bool) {
	if start < 0 || start >= len(msg) {
		return "", 0, false
	}

	pos := start
	nextOff := -1
	jumps := 0
	totalLen := 0
	var b strings.Builder

	for {
		if pos < 0 || pos >= len(msg) {
			return "", 0, false
		}
		labelLen := msg[pos]
		if labelLen == 0 {
			if nextOff < 0 {
				nextOff = pos + 1
			}
			break
		}

		// Compression pointer (top two bits = 11).
		if labelLen&0xC0 == 0xC0 {
			if pos+1 >= len(msg) {
				return "", 0, false
			}
			ptr := int(labelLen&0x3F)<<8 | int(msg[pos+1])
			if ptr >= len(msg) {
				return "", 0, false
			}
			if nextOff < 0 {
				nextOff = pos + 2
			}
			jumps++
			if jumps > maxDNSNameJumps {
				return "", 0, false
			}
			pos = ptr
			continue
		}

		// Reserved label type (01 or 10).
		if labelLen&0xC0 != 0 {
			return "", 0, false
		}

		n := int(labelLen)
		if pos+1+n > len(msg) {
			return "", 0, false
		}
		totalLen += n + 1
		if totalLen > maxDNSNameLen {
			return "", 0, false
		}

		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.Write(msg[pos+1 : pos+1+n])
		pos += 1 + n
	}

	return normalizeDomain(b.String()), nextOff, true
}

// ExtractTLSSNI parses a TLS ClientHello record and returns the SNI hostname (lowercase, trimmed), or "".
func ExtractTLSSNI(payload []byte) string {
	// TLS record header (5 bytes) + Handshake header (4 bytes).
	if len(payload) < 9 {
		return ""
	}
	if payload[0] != 0x16 { // Handshake record
		return ""
	}
	if payload[1] != 0x03 || payload[2] > 0x04 { // SSL 3.0 .. TLS 1.3
		return ""
	}

	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if recLen < 4 {
		return ""
	}
	// Clamp to available payload so we can still extract SNI if a large ClientHello (e.g. PQ key_share) is split.
	recEnd := min(5+recLen, len(payload))
	if recEnd < 9 {
		return ""
	}

	if payload[5] != 0x01 { // HandshakeType: ClientHello
		return ""
	}
	hsLen := int(payload[6])<<16 | int(payload[7])<<8 | int(payload[8])
	hsEnd := min(9+hsLen, recEnd)

	pos := 9
	// ClientVersion (2) + Random (32)
	if pos+34 > hsEnd {
		return ""
	}
	pos += 34

	// SessionID (1-byte length prefix)
	if pos+1 > hsEnd {
		return ""
	}
	sidLen := int(payload[pos])
	pos += 1 + sidLen
	if pos > hsEnd {
		return ""
	}

	// CipherSuites (2-byte length prefix)
	if pos+2 > hsEnd {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2 + csLen
	if pos > hsEnd {
		return ""
	}

	// CompressionMethods (1-byte length prefix)
	if pos+1 > hsEnd {
		return ""
	}
	cmLen := int(payload[pos])
	pos += 1 + cmLen
	if pos > hsEnd {
		return ""
	}

	// Extensions (2-byte length prefix)
	if pos+2 > hsEnd {
		return ""
	}
	extTotalLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2
	extEnd := min(pos+extTotalLen, hsEnd)

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(payload[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(payload[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}

		if extType == 0x0000 { // server_name extension
			extData := payload[pos : pos+extLen]
			if len(extData) < 2 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(extData[0:2]))
			if 2+listLen > len(extData) {
				return ""
			}
			listEnd := 2 + listLen
			for i := 2; i+3 <= listEnd; {
				nameType := extData[i]
				nameLen := int(binary.BigEndian.Uint16(extData[i+1 : i+3]))
				i += 3
				if i+nameLen > listEnd {
					return ""
				}
				if nameType == 0x00 && nameLen > 0 { // host_name
					host := normalizeDomain(string(extData[i : i+nameLen]))
					if isValidHostname(host) {
						return host
					}
				}
				i += nameLen
			}
			return ""
		}

		pos += extLen
	}

	return ""
}

// ExtractHTTPDomain parses HTTP CONNECT host:port or Host: header and returns normalized hostname, or "".
func ExtractHTTPDomain(payload []byte) string {
	if len(payload) < 10 {
		return ""
	}

	data := payload
	if len(data) > maxHTTPScanBytes {
		data = data[:maxHTTPScanBytes]
	}

	lineEnd := bytes.IndexByte(data, '\n')
	if lineEnd < 0 {
		lineEnd = len(data)
	}
	firstLine := strings.TrimRight(string(data[:lineEnd]), "\r")

	sp1 := strings.IndexByte(firstLine, ' ')
	if sp1 <= 0 {
		return ""
	}
	method := firstLine[:sp1]
	rest := firstLine[sp1+1:]
	sp2 := strings.IndexByte(rest, ' ')
	if sp2 <= 0 {
		return ""
	}
	target := rest[:sp2]
	version := rest[sp2+1:]
	if !strings.HasPrefix(version, "HTTP/") {
		return ""
	}

	switch method {
	case "CONNECT":
		host := normalizeHost(target)
		if isValidHostname(host) {
			return host
		}
		return ""
	case "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE":
		// Scan headers for Host:
		pos := lineEnd + 1
		for pos < len(data) {
			nl := bytes.IndexByte(data[pos:], '\n')
			var line []byte
			if nl < 0 {
				line = data[pos:]
				pos = len(data)
			} else {
				line = data[pos : pos+nl]
				pos += nl + 1
			}
			line = bytes.TrimRight(line, "\r")
			if len(line) == 0 {
				break // End of HTTP headers
			}
			if len(line) >= 5 && strings.EqualFold(string(line[:5]), "host:") {
				host := normalizeHost(string(line[5:]))
				if isValidHostname(host) {
					return host
				}
				return ""
			}
		}

		// Fallback: absolute-form proxy request (e.g. GET http://example.com:8080/path HTTP/1.1).
		if host := extractURIHost(target); isValidHostname(host) {
			return host
		}
		return ""
	default:
		return ""
	}
}

func extractURIHost(target string) string {
	lower := strings.ToLower(target)
	var afterScheme string
	switch {
	case strings.HasPrefix(lower, "http://"):
		afterScheme = target[len("http://"):]
	case strings.HasPrefix(lower, "https://"):
		afterScheme = target[len("https://"):]
	default:
		return ""
	}
	if idx := strings.IndexAny(afterScheme, "/?#"); idx >= 0 {
		afterScheme = afterScheme[:idx]
	}
	if at := strings.LastIndexByte(afterScheme, '@'); at >= 0 {
		afterScheme = afterScheme[at+1:]
	}
	return normalizeHost(afterScheme)
}

// ExtractSOCKS5Domain parses a SOCKS5 CONNECT/UDP request with ATYP=0x03 (domain) and returns hostname, or "".
func ExtractSOCKS5Domain(payload []byte) string {
	if len(payload) < 7 {
		return ""
	}

	// TCP request: VER(0x05) CMD(0x01|0x02|0x03) RSV(0x00) ATYP(0x03) LEN DOMAIN PORT(2)
	isTCPReq := payload[0] == 0x05 &&
		(payload[1] == 0x01 || payload[1] == 0x02 || payload[1] == 0x03) &&
		payload[2] == 0x00 &&
		payload[3] == 0x03

	// UDP request header: RSV(0x00, 0x00) FRAG ATYP(0x03) LEN DOMAIN PORT(2) DATA...
	isUDPReq := payload[0] == 0x00 &&
		payload[1] == 0x00 &&
		payload[3] == 0x03

	if !isTCPReq && !isUDPReq {
		return ""
	}

	domainLen := int(payload[4])
	if domainLen == 0 || 5+domainLen+2 > len(payload) {
		return ""
	}

	host := normalizeDomain(string(payload[5 : 5+domainLen]))
	if !isValidHostname(host) {
		return ""
	}
	return host
}

func normalizeDomain(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, ".")
	return s
}

func normalizeHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}

	if strings.HasPrefix(s, "[") {
		if end := strings.IndexByte(s, ']'); end > 1 {
			s = s[1:end]
		} else {
			return ""
		}
	} else if colon := strings.IndexByte(s, ':'); colon >= 0 {
		// Only strip :port when there's a single colon (host:port); preserve bare IPv6 literals.
		if strings.LastIndexByte(s, ':') == colon {
			portPart := s[colon+1:]
			if portPart == "" || !allDigits(portPart) {
				return ""
			}
			s = s[:colon]
		}
	}

	return normalizeDomain(s)
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func isValidHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	// Accept IP literals (e.g. IPv6 with colons or IPv4) if valid netip.Addr.
	if addr, err := netip.ParseAddr(s); err == nil && addr.IsValid() {
		return true
	}
	if s[0] == '.' || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	prevDot := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		isAlpha := ch >= 'a' && ch <= 'z'
		isDigit := ch >= '0' && ch <= '9'
		if isAlpha || isDigit || ch == '-' || ch == '_' {
			prevDot = false
			continue
		}
		if ch == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			continue
		}
		return false
	}
	return true
}
