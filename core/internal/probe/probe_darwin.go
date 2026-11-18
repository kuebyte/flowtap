package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var (
	directFakeIPPrefixes = []netip.Prefix{
		netip.MustParsePrefix("198.18.0.0/15"), // Clash / Surge / sing-box Fake-IP
		netip.MustParsePrefix("30.100.0.0/16"), // Corporate / custom TUN Fake-IP
	}
	directDNSServers = []string{"223.5.5.5:53", "1.1.1.1:53"}
)

const scutilProxyTimeout = 500 * time.Millisecond

// detectSystemProxy queries macOS System Configuration (`scutil --proxy`) and returns
// the active system proxy address ONLY when macOS actually has an HTTP/HTTPS/SOCKS
// proxy toggle enabled. Idle local proxy listeners (e.g. Clash Verge with System Proxy
// turned OFF) are intentionally NOT returned.
func detectSystemProxy(ctx context.Context) string {
	cmdCtx, cancel := context.WithTimeout(ctx, scutilProxyTimeout)
	defer cancel()

	out, err := exec.CommandContext(cmdCtx, "/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return ""
	}
	return parseScutilProxy(string(out))
}

func parseScutilProxy(output string) string {
	kv := make(map[string]string)
	depth := 0
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasSuffix(line, "{") {
			depth++
			continue
		}
		if line == "}" {
			if depth > 0 {
				depth--
			}
			continue
		}
		// Only collect top-level dictionary entries (depth == 1).
		if depth != 1 {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		if k != "" {
			kv[k] = v
		}
	}

	if addr := formatScutilEndpoint(kv["HTTPSEnable"], kv["HTTPSProxy"], kv["HTTPSPort"], false); addr != "" {
		return addr
	}
	if addr := formatScutilEndpoint(kv["HTTPEnable"], kv["HTTPProxy"], kv["HTTPPort"], false); addr != "" {
		return addr
	}
	if addr := formatScutilEndpoint(kv["SOCKSEnable"], kv["SOCKSProxy"], kv["SOCKSPort"], true); addr != "" {
		return addr
	}
	return ""
}

func formatScutilEndpoint(enable, host, port string, socks bool) string {
	if strings.TrimSpace(enable) != "1" {
		return ""
	}
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if host == "" || port == "" {
		return ""
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return ""
	}
	hp := net.JoinHostPort(host, strconv.Itoa(p))
	if socks {
		return "socks5://" + hp
	}
	if p == 1080 {
		return "http://" + hp
	}
	return hp
}

// findDirectInterface locates the physical macOS interface for direct egress:
// prefers en0 (if UP with an IPv4 address), otherwise falls back to the first
// active non-loopback en* interface with an IPv4 address.
func findDirectInterface() (*net.Interface, error) {
	if iface, err := net.InterfaceByName("en0"); err == nil {
		if isUsableDirectInterface(*iface) && hasIPv4(*iface, false) {
			return iface, nil
		}
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list network interfaces: %w", err)
	}

	var linkLocalFallback *net.Interface
	for i := range ifaces {
		iface := ifaces[i]
		if !strings.HasPrefix(iface.Name, "en") || !isUsableDirectInterface(iface) {
			continue
		}
		if hasIPv4(iface, false) {
			copyIface := iface
			return &copyIface, nil
		}
		if linkLocalFallback == nil && hasIPv4(iface, true) {
			copyIface := iface
			linkLocalFallback = &copyIface
		}
	}
	if linkLocalFallback != nil {
		return linkLocalFallback, nil
	}
	return nil, errors.New("no active physical en* interface with IPv4 found")
}

func isUsableDirectInterface(iface net.Interface) bool {
	return iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0
}

func hasIPv4(iface net.Interface, allowLinkLocal bool) bool {
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsLoopback() {
			continue
		}
		if !allowLinkLocal && ip4.IsLinkLocalUnicast() {
			continue
		}
		return true
	}
	return false
}

func boundInterfaceControl(ifaceIndex int) func(network, address string, c syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			if strings.HasPrefix(network, "tcp6") || strings.HasPrefix(network, "udp6") {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifaceIndex)
			} else {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifaceIndex)
			}
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

// newDirectTransport returns an http.Transport whose sockets are bound to the
// physical en0 (or fallback en*) interface via IP_BOUND_IF so direct exit probes
// bypass active TUN interfaces and local proxies.
func newDirectTransport() (*http.Transport, error) {
	iface, err := findDirectInterface()
	if err != nil {
		return nil, err
	}

	ctrl := boundInterfaceControl(iface.Index)
	boundDialer := &net.Dialer{
		Timeout:   4 * time.Second,
		KeepAlive: -1,
		Control:   ctrl,
	}

	dialContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return boundDialer.DialContext(ctx, "tcp4", addr)
		}

		// IP literal: dial directly over the bound physical interface.
		if parsed, err := netip.ParseAddr(host); err == nil {
			if parsed.Is6() && !parsed.Is4In6() {
				return boundDialer.DialContext(ctx, "tcp6", addr)
			}
			return boundDialer.DialContext(ctx, "tcp4", net.JoinHostPort(parsed.Unmap().String(), port))
		}

		// Domain: resolve IPv4, avoiding Fake-IP (198.18.0.0/15) returned by TUN DNS.
		ips := resolveDirectIPv4(ctx, host, ctrl)
		var lastErr error
		for _, ip := range ips {
			conn, dialErr := boundDialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return boundDialer.DialContext(ctx, "tcp4", addr)
	}

	return &http.Transport{
		Proxy:               nil,
		DialContext:         dialContext,
		TLSHandshakeTimeout: 4 * time.Second,
		DisableKeepAlives:   true,
	}, nil
}

func resolveDirectIPv4(ctx context.Context, host string, ctrl func(network, address string, c syscall.RawConn) error) []netip.Addr {
	// First try system resolver with a short budget; keep non-Fake-IP IPv4 results.
	sysCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	addrs, err := net.DefaultResolver.LookupNetIP(sysCtx, "ip4", host)
	cancel()
	if err == nil {
		real := filterRealIPv4(addrs)
		if len(real) > 0 {
			return real
		}
	}

	// System DNS returned Fake-IP (e.g. Clash/Surge TUN) or failed: query public DNS bound to en*.
	for _, dnsServer := range directDNSServers {
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, _, _ string) (net.Conn, error) {
				d := &net.Dialer{
					Timeout: 2 * time.Second,
					Control: ctrl,
				}
				return d.DialContext(dctx, "udp4", dnsServer)
			},
		}
		if addrs, err := resolver.LookupNetIP(ctx, "ip4", host); err == nil {
			real := filterRealIPv4(addrs)
			if len(real) > 0 {
				return real
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil
}

func isDirectFakeIP(a netip.Addr) bool {
	for _, p := range directFakeIPPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func filterRealIPv4(addrs []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		a = a.Unmap()
		if !a.Is4() || isDirectFakeIP(a) || a.IsLoopback() || a.IsUnspecified() {
			continue
		}
		out = append(out, a)
	}
	return out
}
