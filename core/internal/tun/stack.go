package tun

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// DialFunc 由 guard.Gateway.DialGuarded 实现，统一执行精确 IP 锁、国家锁与 Fail-Closed 熔断。
type DialFunc func(ctx context.Context, targetHost string, targetPort uint16) (net.Conn, error)

const (
	tunNICID            tcpip.NICID = 1
	tcpReceiveWindow                = 2 * 1024 * 1024
	tcpMaxInFlight                  = 1024
	tunChannelQueueSize             = 1024
	tunDialTimeout                  = 10 * time.Second
)

type netStack struct {
	dev      *Device
	ep       *channel.Endpoint
	stk      *stack.Stack
	pool     *FakeIPPool
	dialFn   DialFunc
	cancelFn context.CancelFunc
	wg       sync.WaitGroup
}

func startNetStack(parent context.Context, dev *Device, pool *FakeIPPool, dialFn DialFunc) (*netStack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})

	linkEP := channel.New(tunChannelQueueSize, tunMTU, "")
	if tcpErr := s.CreateNIC(tunNICID, linkEP); tcpErr != nil {
		s.Close()
		return nil, fmt.Errorf("创建 netstack NIC 失败: %v", tcpErr)
	}
	// 开启混杂与源地址伪装，使 netstack 透明承接 198.19.0.0/16 下任意 Fake-IP 的连接。
	if tcpErr := s.SetPromiscuousMode(tunNICID, true); tcpErr != nil {
		s.Close()
		return nil, fmt.Errorf("开启 NIC 混杂模式失败: %v", tcpErr)
	}
	if tcpErr := s.SetSpoofing(tunNICID, true); tcpErr != nil {
		s.Close()
		return nil, fmt.Errorf("开启 NIC 源地址伪装失败: %v", tcpErr)
	}

	s.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         tunNICID,
		},
	})

	ctx, cancel := context.WithCancel(parent)
	ns := &netStack{
		dev:      dev,
		ep:       linkEP,
		stk:      s,
		pool:     pool,
		dialFn:   dialFn,
		cancelFn: cancel,
	}

	tcpFwd := tcp.NewForwarder(s, tcpReceiveWindow, tcpMaxInFlight, func(r *tcp.ForwarderRequest) {
		ns.handleTCPForward(ctx, r)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// 阻断发往受保护 AI 域名的 UDP（含 QUIC 443）：返回 false 触发 ICMP 不可达，迫使客户端立刻回落 TCP 走出口锁。
	udpFwd := udp.NewForwarder(s, func(_ *udp.ForwarderRequest) bool {
		return false
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	ns.wg.Add(2)
	go ns.readLoop(ctx)
	go ns.writeLoop(ctx)

	return ns, nil
}

func (ns *netStack) handleTCPForward(ctx context.Context, r *tcp.ForwarderRequest) {
	id := r.ID()
	dstIP := id.Local.Addr()
	dstPort := id.Local.Port()
	if !dstIP.IsValid() {
		r.Complete(true)
		return
	}

	domain, found := ns.pool.Lookup(dstIP)
	if !found || domain == "" {
		// 未在 Fake-IP 映射表内的目标直接 RST 拒绝。
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)

	clientConn := gonet.NewTCPConn(&wq, ep)
	go func() {
		defer clientConn.Close()
		if ns.dialFn == nil {
			return
		}
		dctx, cancel := context.WithTimeout(ctx, tunDialTimeout)
		upConn, err := ns.dialFn(dctx, domain, dstPort)
		cancel()
		if err != nil {
			return
		}
		defer upConn.Close()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(upConn, clientConn)
			if tc, ok := upConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(clientConn, upConn)
			_ = clientConn.CloseWrite()
		}()
		wg.Wait()
	}()
}

func (ns *netStack) readLoop(ctx context.Context) {
	defer ns.wg.Done()
	buf := make([]byte, tunMTU+64)
	for {
		if ctx.Err() != nil {
			return
		}
		pkt, family, err := ns.dev.ReadPacket(buf)
		if err != nil {
			return
		}
		if len(pkt) == 0 || family != unix.AF_INET {
			continue
		}
		copied := make([]byte, len(pkt))
		copy(copied, pkt)
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(copied),
		})
		ns.ep.InjectInbound(header.IPv4ProtocolNumber, pb)
		pb.DecRef()
	}
}

func (ns *netStack) writeLoop(ctx context.Context) {
	defer ns.wg.Done()
	for {
		pkt := ns.ep.ReadContext(ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		raw := v.AsSlice()
		if len(raw) > 0 {
			_ = ns.dev.WriteIPv4(raw)
		}
		v.Release()
		pkt.DecRef()
	}
}

func (ns *netStack) Close() {
	if ns.cancelFn != nil {
		ns.cancelFn()
	}
	if ns.ep != nil {
		ns.ep.Close()
	}
	if ns.dev != nil {
		_ = ns.dev.Close()
	}
	if ns.stk != nil {
		ns.stk.Close()
	}
	ns.wg.Wait()
}
