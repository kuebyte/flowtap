package tun

import (
	"context"
	"fmt"
	"sync"

	"github.com/kouxh/flowtap/core/internal/rules"
)

// Manager 统一管理 AI-Only 轻 TUN（utun + 198.19.0.0/16 路由 + 18953 DNS + /etc/resolver）生命周期。
type Manager struct {
	mu          sync.Mutex
	rulesEngine *rules.Engine
	dialFn      DialFunc
	resolverDir string
	dnsPort     int

	active    bool
	lastError string
	ifName    string
	pool      *FakeIPPool
	dnsSrv    *DNSServer
	netStk    *netStack
	cancel    context.CancelFunc
}

func NewManager(rulesEngine *rules.Engine, dialFn DialFunc) *Manager {
	return &Manager{
		rulesEngine: rulesEngine,
		dialFn:      dialFn,
		resolverDir: DefaultResolverDir,
		dnsPort:     DefaultDNSPort,
	}
}

// CleanupStaleResolvers 启动时清理上次异常退出可能遗留的 /etc/resolver 标记文件。
func (m *Manager) CleanupStaleResolvers() {
	_ = CleanupResolvers(m.resolverDir)
}

// Apply 幂等开启或关闭 AI-Only 轻 TUN。关闭后立即释放 utun 与所有 FlowTap /etc/resolver 文件。
func (m *Manager) Apply(parent context.Context, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !enabled {
		m.stopLocked()
		m.lastError = ""
		return nil
	}

	if m.active {
		if err := m.syncResolversLocked(); err != nil {
			m.lastError = err.Error()
			return err
		}
		m.lastError = ""
		return nil
	}

	ctx, cancel := context.WithCancel(parent)
	pool := NewFakeIPPool()
	dnsSrv := NewDNSServer(m.dnsPort, pool, m.rulesEngine)
	if err := dnsSrv.Start(ctx); err != nil {
		cancel()
		m.lastError = err.Error()
		return err
	}

	dev, err := OpenUTUN()
	if err != nil {
		_ = dnsSrv.Close()
		cancel()
		m.lastError = err.Error()
		return err
	}

	ns, err := startNetStack(ctx, dev, pool, m.dialFn)
	if err != nil {
		_ = dev.Close()
		_ = dnsSrv.Close()
		cancel()
		m.lastError = err.Error()
		return err
	}

	m.pool = pool
	m.dnsSrv = dnsSrv
	m.netStk = ns
	m.cancel = cancel
	m.ifName = dev.Name()
	m.active = true

	if err := m.syncResolversLocked(); err != nil {
		m.stopLocked()
		m.lastError = err.Error()
		return err
	}

	m.lastError = ""
	return nil
}

// SyncProviders 在受保护 AI 服务或域名规则更新后，热同步 /etc/resolver 文件。
func (m *Manager) SyncProviders() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return nil
	}
	err := m.syncResolversLocked()
	if err != nil {
		m.lastError = err.Error()
	} else {
		m.lastError = ""
	}
	return err
}

func (m *Manager) syncResolversLocked() error {
	if m.rulesEngine == nil || m.dnsSrv == nil {
		return nil
	}
	provs, _ := m.rulesEngine.SnapshotProviders()
	domains := ExtractResolverDomains(provs)
	if len(domains) == 0 {
		return CleanupResolvers(m.resolverDir)
	}
	return SyncResolvers(m.resolverDir, m.dnsSrv.Port(), domains)
}

func (m *Manager) stopLocked() {
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	if m.netStk != nil {
		m.netStk.Close()
		m.netStk = nil
	}
	if m.dnsSrv != nil {
		_ = m.dnsSrv.Close()
		m.dnsSrv = nil
	}
	m.pool = nil
	m.ifName = ""
	m.active = false
	_ = CleanupResolvers(m.resolverDir)
}

func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}

func (m *Manager) Status() (active bool, ifName string, errStr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active, m.ifName, m.lastError
}

func (m *Manager) Summary() string {
	active, ifName, errStr := m.Status()
	if errStr != "" {
		return "异常：" + errStr
	}
	if !active {
		return "未开启"
	}
	return fmt.Sprintf("运行中（%s · 仅接管 %s）", ifName, FakeIPNetPrefix)
}
