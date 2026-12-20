package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/kouxh/flowtap/core/internal/rules"
)

const (
	// DefaultDNSPort 是 FlowTap AI-Only 本地 DNS 监听端口（避免占用 53 与其他软件冲突）。
	DefaultDNSPort = 18953
	// FakeIPNetPrefix 是 FlowTap 专属 AI Fake-IP 网段（与 Clash 的 198.18.0.0/16 完全隔离）。
	FakeIPNetPrefix = "198.19.0.0/16"
	fakeIPBaseHi    = 198
	fakeIPBaseLo    = 19
	dnsRecordTTL    = 30
)

// FakeIPPool 在 198.19.0.0/16 网段内为受保护 AI 域名分配稳定的虚拟 IPv4 并维护反向映射。
type FakeIPPool struct {
	mu           sync.RWMutex
	domainToIP   map[string]netip.Addr
	ipToDomain   map[netip.Addr]string
	nextHostByte uint32
}

func NewFakeIPPool() *FakeIPPool {
	return &FakeIPPool{
		domainToIP:   make(map[string]netip.Addr),
		ipToDomain:   make(map[netip.Addr]string),
		nextHostByte: 10, // 预留 198.19.0.1 ~ 198.19.0.9 给 utun 自身地址与网关
	}
}

func (p *FakeIPPool) Allocate(domain string) netip.Addr {
	norm := normalizeDNSDomain(domain)
	if norm == "" {
		return netip.Addr{}
	}

	p.mu.RLock()
	if existing, ok := p.domainToIP[norm]; ok {
		p.mu.RUnlock()
		return existing
	}
	p.mu.RUnlock()

	p.mu.Lock()
	defer p.mu.Unlock()
	if existing, ok := p.domainToIP[norm]; ok {
		return existing
	}

	// 超过池容量时循环复用并清理旧条目。
	if p.nextHostByte >= 0xFEFE {
		p.nextHostByte = 10
	}
	host := p.nextHostByte
	p.nextHostByte++

	ip := netip.AddrFrom4([4]byte{fakeIPBaseHi, fakeIPBaseLo, byte(host >> 8), byte(host & 0xFF)})
	if oldDom, occupied := p.ipToDomain[ip]; occupied {
		delete(p.domainToIP, oldDom)
	}
	p.domainToIP[norm] = ip
	p.ipToDomain[ip] = norm
	return ip
}

func (p *FakeIPPool) Lookup(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	p.mu.RLock()
	dom, ok := p.ipToDomain[ip]
	p.mu.RUnlock()
	return dom, ok
}

// DNSServer 在 127.0.0.1:<port> 提供轻量本地 DNS（UDP+TCP），仅对受保护 AI 域名返回 198.19.x.x Fake-IP。
type DNSServer struct {
	port        int
	pool        *FakeIPPool
	rulesEngine *rules.Engine

	mu     sync.Mutex
	udpPC  net.PacketConn
	tcpLn  net.Listener
	closed bool
}

func NewDNSServer(port int, pool *FakeIPPool, rulesEngine *rules.Engine) *DNSServer {
	if port <= 0 || port > 65535 {
		port = DefaultDNSPort
	}
	return &DNSServer{
		port:        port,
		pool:        pool,
		rulesEngine: rulesEngine,
	}
}

func (s *DNSServer) Port() int {
	return s.port
}

func (s *DNSServer) Start(ctx context.Context) error {
	addr := fmt.Sprintf("127.0.0.1:%d", s.port)
	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return fmt.Errorf("启动 AI DNS (UDP %s) 失败: %w", addr, err)
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("启动 AI DNS (TCP %s) 失败: %w", addr, err)
	}

	s.mu.Lock()
	s.udpPC = pc
	s.tcpLn = ln
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		s.port = tcpAddr.Port
	}
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	go s.serveUDP(pc)
	go s.serveTCP(ln)
	return nil
}

func (s *DNSServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	pc := s.udpPC
	ln := s.tcpLn
	s.udpPC = nil
	s.tcpLn = nil
	s.mu.Unlock()

	var errs []error
	if pc != nil {
		errs = append(errs, pc.Close())
	}
	if ln != nil {
		errs = append(errs, ln.Close())
	}
	return errors.Join(errs...)
}

func (s *DNSServer) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, peer, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		req := make([]byte, n)
		copy(req, buf[:n])
		go func() {
			if resp := s.handleQuery(req); len(resp) > 0 {
				_, _ = pc.WriteTo(resp, peer)
			}
		}()
	}
}

func (s *DNSServer) serveTCP(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handleTCPConn(conn)
	}
}

func (s *DNSServer) handleTCPConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen <= 0 || msgLen > 4096 {
		return
	}
	req := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	resp := s.handleQuery(req)
	if len(resp) == 0 {
		return
	}
	var outLen [2]byte
	binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
	_, _ = conn.Write(outLen[:])
	_, _ = conn.Write(resp)
}

// handleQuery 解析单个标准 DNS 请求：命中受保护 AI 域名时 A 返回 Fake-IP，AAAA/HTTPS 返回空 NODATA 防止绕过。
func (s *DNSServer) handleQuery(req []byte) []byte {
	qname, qtype, qclass, qEnd, ok := parseDNSQuestion(req)
	if !ok {
		return nil
	}
	norm := normalizeDNSDomain(qname)
	guarded := false
	if s.rulesEngine != nil && norm != "" {
		_, guarded = s.rulesEngine.MatchGuardProvider(norm)
	}

	if !guarded {
		// 非受保护域名（如用户忽略的子域名）转发给公共 DNS 解析，避免误断网。
		if upResp, err := forwardUpstreamDNS(req); err == nil && len(upResp) > 0 {
			return upResp
		}
		return buildDNSResponse(req[:qEnd], qEnd, 3 /* NXDOMAIN */, netip.Addr{})
	}

	// 仅对 A 记录返回 198.19.x.x；AAAA / HTTPS / SVCB 返回空 NOERROR，阻断 IPv6 与 QUIC 绕过。
	if qtype == 1 && qclass == 1 {
		fakeIP := s.pool.Allocate(norm)
		return buildDNSResponse(req[:qEnd], qEnd, 0 /* NOERROR */, fakeIP)
	}
	return buildDNSResponse(req[:qEnd], qEnd, 0 /* NOERROR NODATA */, netip.Addr{})
}

func parseDNSQuestion(pkt []byte) (name string, qtype uint16, qclass uint16, questionEnd int, ok bool) {
	if len(pkt) < 12 {
		return "", 0, 0, 0, false
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return "", 0, 0, 0, false
	}
	off := 12
	var labels []string
	for off < len(pkt) {
		l := int(pkt[off])
		off++
		if l == 0 {
			break
		}
		if l&0xC0 != 0 || off+l > len(pkt) {
			return "", 0, 0, 0, false
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
	if off+4 > len(pkt) {
		return "", 0, 0, 0, false
	}
	qtype = binary.BigEndian.Uint16(pkt[off : off+2])
	qclass = binary.BigEndian.Uint16(pkt[off+2 : off+4])
	return strings.Join(labels, "."), qtype, qclass, off + 4, true
}

func buildDNSResponse(questionSection []byte, qEnd int, rcode uint16, answerIP netip.Addr) []byte {
	if len(questionSection) < 12 || qEnd < 12 {
		return nil
	}
	hasAnswer := answerIP.IsValid() && answerIP.Is4()
	outCap := qEnd
	if hasAnswer {
		outCap += 16
	}
	resp := make([]byte, qEnd, outCap)
	copy(resp, questionSection[:qEnd])

	// Header: QR=1, Opcode=原样, AA=1, TC=0, RD=原样, RA=1, RCODE=rcode
	reqFlags := binary.BigEndian.Uint16(questionSection[2:4])
	flags := uint16(0x8480) | (reqFlags & 0x7900) | (rcode & 0x000F)
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT=1
	if hasAnswer {
		binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
	} else {
		binary.BigEndian.PutUint16(resp[6:8], 0)
	}
	binary.BigEndian.PutUint16(resp[8:10], 0)  // NSCOUNT=0
	binary.BigEndian.PutUint16(resp[10:12], 0) // ARCOUNT=0

	if hasAnswer {
		ip4 := answerIP.As4()
		resp = append(resp,
			0xC0, 0x0C, // 压缩指针指向 offset 12 的 QNAME
			0x00, 0x01, // TYPE A
			0x00, 0x01, // CLASS IN
			0x00, 0x00, 0x00, byte(dnsRecordTTL), // TTL
			0x00, 0x04, // RDLENGTH = 4
			ip4[0], ip4[1], ip4[2], ip4[3],
		)
	}
	return resp
}

func forwardUpstreamDNS(req []byte) ([]byte, error) {
	for _, srv := range []string{"223.5.5.5:53", "1.1.1.1:53"} {
		conn, err := net.DialTimeout("udp4", srv, 1200*time.Millisecond)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := conn.Write(req); err != nil {
			_ = conn.Close()
			continue
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if err == nil && n >= 12 {
			return buf[:n], nil
		}
	}
	return nil, errors.New("upstream dns timeout")
}

func normalizeDNSDomain(d string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(d)), ".")
}
