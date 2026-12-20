package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/kouxh/flowtap/core/internal/audit"
	"github.com/kouxh/flowtap/core/internal/clash"
	"github.com/kouxh/flowtap/core/internal/config"
	"github.com/kouxh/flowtap/core/internal/guard"
	"github.com/kouxh/flowtap/core/internal/probe"
)

// SelfCheckResult 描述接管网络后的双连通性自检结果（普通外网 + AI 出口）。
type SelfCheckResult struct {
	GeneralOK    bool   `json:"generalOk"`
	GeneralError string `json:"generalError,omitempty"`
	AIOK         bool   `json:"aiOk"`
	AIExitIP     string `json:"aiExitIp,omitempty"`
	AICountry    string `json:"aiCountry,omitempty"`
	AIError      string `json:"aiError,omitempty"`
}

type StatusPayload struct {
	Monitoring     bool                   `json:"monitoring"`
	GeoIPReady     bool                   `json:"geoipReady"`
	CaptureError   string                 `json:"captureError,omitempty"`
	RulesetVersion string                 `json:"rulesetVersion,omitempty"`
	RulesetURL     string                 `json:"rulesetUrl,omitempty"`
	Probe          probe.Snapshot         `json:"probe"`
	Guard          guard.Status           `json:"guard"`
	IPQuality      *probe.IPQualityReport `json:"ipQuality,omitempty"`
}

type EventMessage struct {
	Type             string                 `json:"type"`
	ID               string                 `json:"id,omitempty"`
	OK               *bool                  `json:"ok,omitempty"`
	Message          string                 `json:"message,omitempty"`
	Error            string                 `json:"error,omitempty"`
	Status           *StatusPayload         `json:"status,omitempty"`
	Flow             *audit.FlowRecord      `json:"flow,omitempty"`
	Flows            []audit.FlowRecord     `json:"flows,omitempty"`
	Providers        []config.AIProvider    `json:"providers,omitempty"`
	IgnoredDomains   []config.DomainRule    `json:"ignoredDomains,omitempty"`
	IgnoredProcesses []config.DomainRule    `json:"ignoredProcesses,omitempty"`
	Clash            *clash.InspectResult   `json:"clash,omitempty"`
	SelfCheck        *SelfCheckResult       `json:"selfCheck,omitempty"`
	IPQuality        *probe.IPQualityReport `json:"ipQuality,omitempty"`
}

type ClientRequest struct {
	ID               string              `json:"id"`
	Method           string              `json:"method"`
	Enabled          *bool               `json:"enabled,omitempty"`
	Providers        []config.AIProvider `json:"providers,omitempty"`
	IgnoredDomains   []config.DomainRule `json:"ignoredDomains,omitempty"`
	IgnoredProcesses []config.DomainRule `json:"ignoredProcesses,omitempty"`
	Guard            *config.GuardConfig `json:"guard,omitempty"`
	RulesetURL       string              `json:"rulesetUrl,omitempty"`
	TargetNode       string              `json:"targetNode,omitempty"`
	DedicatedPort    int                 `json:"dedicatedPort,omitempty"`
	Force            bool                `json:"force,omitempty"`
}

type Handler interface {
	Snapshot() (StatusPayload, []audit.FlowRecord, []config.AIProvider, []config.DomainRule, []config.DomainRule)
	SetMonitoring(enabled bool)
	ProbeNow(ctx context.Context) StatusPayload
	UpdateProviders(providers []config.AIProvider, ignoredDomains []config.DomainRule, ignoredProcesses []config.DomainRule) error
	UpdateRuleset(ctx context.Context, customURL string) (string, error)
	UpdateGuard(guardCfg config.GuardConfig) error
	Rollback() (string, error)
	ProbeGuard(ctx context.Context) StatusPayload
	ClearFlows()
	RequestRestart()
	ClashInspect(ctx context.Context) clash.InspectResult
	ClashApplyLink(ctx context.Context, targetNode string, dedicatedPort int) (string, clash.InspectResult, error)
	ClashRemoveLink(ctx context.Context) (string, clash.InspectResult, error)
	SelfCheck(ctx context.Context) SelfCheckResult
	CheckIPQuality(ctx context.Context, force bool) probe.IPQualityReport
}

type clientSub struct {
	ch chan []byte
}

type Server struct {
	socketPath string
	handler    Handler
	ln         net.Listener

	mu   sync.Mutex
	subs map[*clientSub]struct{}
}

func NewServer(socketPath string, handler Handler) *Server {
	return &Server{
		socketPath: socketPath,
		handler:    handler,
		subs:       make(map[*clientSub]struct{}),
	}
}

func (s *Server) Start(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(s.socketPath), 0o755); err != nil {
		return err
	}
	_ = os.Remove(s.socketPath)

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return err
	}
	// Allow non-root GUI FlowTap.app owned by local user to connect over Unix socket.
	_ = os.Chmod(s.socketPath, 0o666)
	s.ln = ln

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
	}()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					return
				}
				continue
			}
			go s.serveConn(ctx, conn)
		}
	}()

	return nil
}

func (s *Server) Close() error {
	var err error
	if s.ln != nil {
		err = s.ln.Close()
	}
	_ = os.Remove(s.socketPath)
	return err
}

func (s *Server) BroadcastFlow(flow audit.FlowRecord) {
	s.broadcast(EventMessage{
		Type: "flow",
		Flow: &flow,
	})
}

func (s *Server) BroadcastStatus(status StatusPayload) {
	s.broadcast(EventMessage{
		Type:   "status",
		Status: &status,
	})
}

func (s *Server) BroadcastSnapshot() {
	st, flows, providers, ignoredDom, ignoredProc := s.handler.Snapshot()
	s.broadcast(EventMessage{
		Type:             "snapshot",
		Status:           &st,
		Flows:            flows,
		Providers:        providers,
		IgnoredDomains:   ignoredDom,
		IgnoredProcesses: ignoredProc,
	})
}

func (s *Server) broadcast(msg EventMessage) {
	line, err := encodeLine(msg)
	if err != nil {
		return
	}
	s.mu.Lock()
	for sub := range s.subs {
		select {
		case sub.ch <- line:
		default:
			// Slow consumer: drop oldest-unconsumed frame rather than blocking capture loop.
		}
	}
	s.mu.Unlock()
}

func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	sub := &clientSub{ch: make(chan []byte, 256)}
	s.mu.Lock()
	s.subs[sub] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.subs, sub)
		s.mu.Unlock()
	}()

	done := make(chan struct{})
	defer close(done)

	// Writer loop
	go func() {
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case line := <-sub.ch:
				if _, err := conn.Write(line); err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	// Push full initial snapshot immediately on connect
	st, flows, providers, ignoredDom, ignoredProc := s.handler.Snapshot()
	if line, err := encodeLine(EventMessage{
		Type:             "snapshot",
		Status:           &st,
		Flows:            flows,
		Providers:        providers,
		IgnoredDomains:   ignoredDom,
		IgnoredProcesses: ignoredProc,
	}); err == nil {
		select {
		case sub.ch <- line:
		default:
		}
	}

	// Reader loop (NDJSON client requests)
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		raw := scanner.Bytes()
		if len(raw) == 0 {
			continue
		}
		var req ClientRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			s.sendAck(sub, "", false, "invalid json")
			continue
		}
		s.dispatchRequest(ctx, sub, req)
	}
}

func (s *Server) dispatchRequest(ctx context.Context, sub *clientSub, req ClientRequest) {
	switch req.Method {
	case "ping":
		s.sendAck(sub, req.ID, true, "")

	case "set_monitoring":
		if req.Enabled == nil {
			s.sendAck(sub, req.ID, false, "missing enabled")
			return
		}
		s.handler.SetMonitoring(*req.Enabled)
		s.sendAck(sub, req.ID, true, "")
		st, _, _, _, _ := s.handler.Snapshot()
		s.BroadcastStatus(st)

	case "probe_now":
		s.sendAck(sub, req.ID, true, "")
		go func() {
			st := s.handler.ProbeNow(ctx)
			s.BroadcastStatus(st)
		}()

	case "update_providers", "update_rules":
		if err := s.handler.UpdateProviders(req.Providers, req.IgnoredDomains, req.IgnoredProcesses); err != nil {
			s.sendAck(sub, req.ID, false, err.Error())
			return
		}
		s.sendAck(sub, req.ID, true, "")
		s.BroadcastSnapshot()

	case "update_ruleset":
		go func() {
			msg, err := s.handler.UpdateRuleset(ctx, req.RulesetURL)
			if err != nil {
				s.sendAck(sub, req.ID, false, err.Error())
				return
			}
			s.sendAckWithMessage(sub, req.ID, true, msg, "")
			s.BroadcastSnapshot()
		}()

	case "update_guard":
		if req.Guard == nil {
			s.sendAck(sub, req.ID, false, "missing guard config")
			return
		}
		if err := s.handler.UpdateGuard(*req.Guard); err != nil {
			s.sendAck(sub, req.ID, false, err.Error())
			return
		}
		s.sendAck(sub, req.ID, true, "")
		st, _, _, _, _ := s.handler.Snapshot()
		s.BroadcastStatus(st)

	case "rollback":
		msg, err := s.handler.Rollback()
		if err != nil {
			s.sendAck(sub, req.ID, false, err.Error())
			return
		}
		s.sendAckWithMessage(sub, req.ID, true, msg, "")
		s.BroadcastSnapshot()

	case "probe_guard":
		s.sendAck(sub, req.ID, true, "")
		go func() {
			st := s.handler.ProbeGuard(ctx)
			s.BroadcastStatus(st)
		}()

	case "clear_flows":
		s.handler.ClearFlows()
		s.sendAck(sub, req.ID, true, "")
		s.BroadcastSnapshot()

	case "clash_inspect":
		go func() {
			res := s.handler.ClashInspect(ctx)
			s.sendEvent(sub, EventMessage{
				Type:  "ack",
				ID:    req.ID,
				OK:    boolPtr(true),
				Clash: &res,
			})
		}()

	case "clash_apply_link":
		go func() {
			msg, res, err := s.handler.ClashApplyLink(ctx, req.TargetNode, req.DedicatedPort)
			if err != nil {
				s.sendEvent(sub, EventMessage{
					Type:  "ack",
					ID:    req.ID,
					OK:    boolPtr(false),
					Error: err.Error(),
					Clash: &res,
				})
				return
			}
			s.sendEvent(sub, EventMessage{
				Type:    "ack",
				ID:      req.ID,
				OK:      boolPtr(true),
				Message: msg,
				Clash:   &res,
			})
			s.BroadcastSnapshot()
		}()

	case "clash_remove_link":
		go func() {
			msg, res, err := s.handler.ClashRemoveLink(ctx)
			if err != nil {
				s.sendEvent(sub, EventMessage{
					Type:  "ack",
					ID:    req.ID,
					OK:    boolPtr(false),
					Error: err.Error(),
					Clash: &res,
				})
				return
			}
			s.sendEvent(sub, EventMessage{
				Type:    "ack",
				ID:      req.ID,
				OK:      boolPtr(true),
				Message: msg,
				Clash:   &res,
			})
			s.BroadcastSnapshot()
		}()

	case "self_check":
		go func() {
			res := s.handler.SelfCheck(ctx)
			s.sendEvent(sub, EventMessage{
				Type:      "ack",
				ID:        req.ID,
				OK:        boolPtr(res.GeneralOK && res.AIOK),
				SelfCheck: &res,
			})
		}()

	case "ip_quality":
		go func() {
			rep := s.handler.CheckIPQuality(ctx, req.Force)
			s.sendEvent(sub, EventMessage{
				Type:      "ack",
				ID:        req.ID,
				OK:        boolPtr(rep.Error == ""),
				Error:     rep.Error,
				IPQuality: &rep,
			})
			st, _, _, _, _ := s.handler.Snapshot()
			s.BroadcastStatus(st)
		}()

	case "restart":
		s.sendAck(sub, req.ID, true, "")
		go s.handler.RequestRestart()

	default:
		s.sendAck(sub, req.ID, false, "unknown method")
	}
}

func boolPtr(v bool) *bool { return &v }

func (s *Server) sendEvent(sub *clientSub, ev EventMessage) {
	line, err := encodeLine(ev)
	if err != nil {
		return
	}
	select {
	case sub.ch <- line:
	default:
	}
}

func (s *Server) sendAck(sub *clientSub, id string, ok bool, errMsg string) {
	s.sendAckWithMessage(sub, id, ok, "", errMsg)
}

func (s *Server) sendAckWithMessage(sub *clientSub, id string, ok bool, message, errMsg string) {
	line, err := encodeLine(EventMessage{
		Type:    "ack",
		ID:      id,
		OK:      &ok,
		Message: message,
		Error:   errMsg,
	})
	if err != nil {
		return
	}
	select {
	case sub.ch <- line:
	default:
	}
}

func encodeLine(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
