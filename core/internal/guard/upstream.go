package guard

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const upstreamDialTimeout = 8 * time.Second

type parsedUpstream struct {
	scheme   string // "http" or "socks5"
	hostPort string
	username string
	password string
}

func parseUpstream(raw string) (parsedUpstream, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return parsedUpstream{}, errors.New("上游代理地址为空")
	}
	if !strings.Contains(raw, "://") {
		host, port, err := net.SplitHostPort(raw)
		if err != nil {
			return parsedUpstream{}, fmt.Errorf("上游代理格式无效 %q（应为 host:port 或 http/socks5 URL）", raw)
		}
		if host == "" {
			host = "127.0.0.1"
		}
		if port == "1080" {
			raw = "socks5://" + net.JoinHostPort(host, port)
		} else {
			raw = "http://" + net.JoinHostPort(host, port)
		}
	}

	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return parsedUpstream{}, fmt.Errorf("无法解析上游代理 URL %q", raw)
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return parsedUpstream{}, fmt.Errorf("上游代理缺少端口 %q", raw)
	}

	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}

	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return parsedUpstream{
			scheme:   "http",
			hostPort: u.Host,
			username: user,
			password: pass,
		}, nil
	case "socks5", "socks5h":
		return parsedUpstream{
			scheme:   "socks5",
			hostPort: u.Host,
			username: user,
			password: pass,
		}, nil
	default:
		return parsedUpstream{}, fmt.Errorf("不支持的上游代理协议 %q（仅支持 http / socks5）", u.Scheme)
	}
}

// dialUpstreamTarget dials targetHost:targetPort strictly through the configured upstream proxy,
// ALWAYS forwarding the domain name to the upstream so zero local DNS resolution occurs.
func dialUpstreamTarget(ctx context.Context, upstreamRaw, targetHost string, targetPort uint16) (net.Conn, error) {
	up, err := parseUpstream(upstreamRaw)
	if err != nil {
		return nil, err
	}
	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort)))

	dialer := &net.Dialer{Timeout: upstreamDialTimeout, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", up.hostPort)
	if err != nil {
		return nil, fmt.Errorf("连接上游代理 %s 失败: %w", up.hostPort, err)
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(upstreamDialTimeout)
	}
	_ = conn.SetDeadline(deadline)

	switch up.scheme {
	case "http":
		conn, err = httpConnectHandshake(conn, targetAddr, up.username, up.password)
	case "socks5":
		err = socks5ClientHandshake(conn, targetHost, targetPort, up.username, up.password)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

type prefixedConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func httpConnectHandshake(conn net.Conn, targetAddr, username, password string) (net.Conn, error) {
	var sb strings.Builder
	sb.WriteString("CONNECT ")
	sb.WriteString(targetAddr)
	sb.WriteString(" HTTP/1.1\r\nHost: ")
	sb.WriteString(targetAddr)
	sb.WriteString("\r\nProxy-Connection: Keep-Alive\r\n")
	if username != "" || password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		sb.WriteString("Proxy-Authorization: Basic ")
		sb.WriteString(cred)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")

	if _, err := io.WriteString(conn, sb.String()); err != nil {
		return conn, fmt.Errorf("发送上游 CONNECT 失败: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return conn, fmt.Errorf("读取上游 CONNECT 响应失败: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return conn, fmt.Errorf("上游代理拒绝 CONNECT %s: HTTP %d", targetAddr, resp.StatusCode)
	}
	if br.Buffered() > 0 {
		return &prefixedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func socks5ClientHandshake(conn net.Conn, targetHost string, targetPort uint16, username, password string) error {
	methods := []byte{0x00}
	if username != "" {
		methods = append(methods, 0x02)
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("socks5 握手失败: %w", err)
	}

	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return fmt.Errorf("socks5 读取握手响应失败: %w", err)
	}
	if reply[0] != 0x05 {
		return fmt.Errorf("socks5 版本无效: 0x%02x", reply[0])
	}

	switch reply[1] {
	case 0x00:
		// No auth
	case 0x02:
		if len(username) > 255 || len(password) > 255 {
			return errors.New("socks5 鉴权凭据过长")
		}
		auth := make([]byte, 0, 3+len(username)+len(password))
		auth = append(auth, 0x01, byte(len(username)))
		auth = append(auth, username...)
		auth = append(auth, byte(len(password)))
		auth = append(auth, password...)
		if _, err := conn.Write(auth); err != nil {
			return fmt.Errorf("socks5 发送鉴权失败: %w", err)
		}
		var authReply [2]byte
		if _, err := io.ReadFull(conn, authReply[:]); err != nil {
			return fmt.Errorf("socks5 读取鉴权响应失败: %w", err)
		}
		if authReply[1] != 0x00 {
			return errors.New("socks5 鉴权被拒绝")
		}
	default:
		return fmt.Errorf("socks5 不支持的认证方式 0x%02x", reply[1])
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(targetHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(targetHost) > 255 {
			return errors.New("目标域名过长")
		}
		// Always ATYP=0x03 (domain) for remote DNS resolution on upstream.
		req = append(req, 0x03, byte(len(targetHost)))
		req = append(req, targetHost...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], targetPort)
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 发送 CONNECT 失败: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("socks5 读取 CONNECT 响应失败: %w", err)
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return fmt.Errorf("socks5 上游连接失败 (code=0x%02x)", hdr[1])
	}

	var drainErr error
	switch hdr[3] {
	case 0x01:
		var d [6]byte
		_, drainErr = io.ReadFull(conn, d[:])
	case 0x04:
		var d [18]byte
		_, drainErr = io.ReadFull(conn, d[:])
	case 0x03:
		var l [1]byte
		if _, drainErr = io.ReadFull(conn, l[:]); drainErr == nil {
			buf := make([]byte, int(l[0])+2)
			_, drainErr = io.ReadFull(conn, buf)
		}
	default:
		return fmt.Errorf("socks5 未知绑定地址类型 0x%02x", hdr[3])
	}
	if drainErr != nil {
		return fmt.Errorf("socks5 读取绑定地址失败: %w", drainErr)
	}
	return nil
}
