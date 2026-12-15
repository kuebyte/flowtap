package ctl

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/kouxh/flowtap/core/internal/ipc"
)

const defaultSocketPath = "/var/run/flowtapd.sock"

var reqSeq uint64

// DefaultSocketPath returns FLOWTAP_SOCKET if set, otherwise /var/run/flowtapd.sock.
func DefaultSocketPath() string {
	if env := strings.TrimSpace(os.Getenv("FLOWTAP_SOCKET")); env != "" {
		return env
	}
	return defaultSocketPath
}

// Client speaks FlowTap's NDJSON Unix socket IPC protocol.
type Client struct {
	SocketPath string
}

func NewClient(socketPath string) *Client {
	if strings.TrimSpace(socketPath) == "" {
		socketPath = DefaultSocketPath()
	}
	return &Client{SocketPath: socketPath}
}

func (c *Client) dial(ctx context.Context) (net.Conn, *bufio.Reader, ipc.EventMessage, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return nil, nil, ipc.EventMessage{}, fmt.Errorf("无法连接 FlowTap 守护进程（%s）：%w（请先确认 FlowTap.app 正在运行）", c.SocketPath, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	}

	reader := bufio.NewReaderSize(conn, 128*1024)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		_ = conn.Close()
		return nil, nil, ipc.EventMessage{}, fmt.Errorf("读取 FlowTap 初始快照失败：%w", err)
	}
	var snap ipc.EventMessage
	if err := json.Unmarshal(line, &snap); err != nil {
		_ = conn.Close()
		return nil, nil, ipc.EventMessage{}, fmt.Errorf("解析 FlowTap 快照失败：%w", err)
	}
	if snap.Type != "snapshot" || snap.Status == nil {
		_ = conn.Close()
		return nil, nil, ipc.EventMessage{}, fmt.Errorf("守护进程返回了非预期首帧类型 %q", snap.Type)
	}
	return conn, reader, snap, nil
}

// Snapshot fetches the full current daemon snapshot.
func (c *Client) Snapshot(ctx context.Context) (ipc.EventMessage, error) {
	conn, _, snap, err := c.dial(ctx)
	if err != nil {
		return ipc.EventMessage{}, err
	}
	_ = conn.Close()
	return snap, nil
}

// Call sends a single IPC request and waits for its matching ack.
func (c *Client) Call(ctx context.Context, req ipc.ClientRequest) (ipc.EventMessage, error) {
	conn, reader, _, err := c.dial(ctx)
	if err != nil {
		return ipc.EventMessage{}, err
	}
	defer conn.Close()

	if req.ID == "" {
		req.ID = fmt.Sprintf("ctl-%d", atomic.AddUint64(&reqSeq, 1))
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return ipc.EventMessage{}, fmt.Errorf("编码请求失败：%w", err)
	}
	payload = append(payload, '\n')
	if _, err := conn.Write(payload); err != nil {
		return ipc.EventMessage{}, fmt.Errorf("发送 IPC 请求失败：%w", err)
	}

	for {
		if ctx.Err() != nil {
			return ipc.EventMessage{}, ctx.Err()
		}
		line, err := reader.ReadBytes('\n')
		if err != nil {
			return ipc.EventMessage{}, fmt.Errorf("等待守护进程响应失败：%w", err)
		}
		var msg ipc.EventMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			continue
		}
		if msg.Type != "ack" {
			continue
		}
		if msg.ID != "" && msg.ID != req.ID {
			continue
		}
		if msg.OK == nil || !*msg.OK {
			errText := strings.TrimSpace(msg.Error)
			if errText == "" {
				errText = "守护进程拒绝执行"
			}
			return msg, errors.New(errText)
		}
		return msg, nil
	}
}
