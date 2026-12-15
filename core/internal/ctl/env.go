package ctl

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	shellMarkerStart = "# >>> FlowTap Guard >>>"
	shellMarkerEnd   = "# <<< FlowTap Guard <<<"
	shellNoProxy     = "localhost,127.0.0.1,::1,.local,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
)

// DetectedProxy describes a live loopback proxy listener discovered on the host.
type DetectedProxy struct {
	Address   string `json:"address"`
	Port      int    `json:"port"`
	Label     string `json:"label"`
	Dedicated bool   `json:"dedicated"`
}

// ShellEnvState describes FlowTap's managed proxy block in ~/.zshrc.
type ShellEnvState struct {
	Path         string `json:"path"`
	Enabled      bool   `json:"enabled"`
	ListenPort   int    `json:"listenPort,omitempty"`
	NeedsUpgrade bool   `json:"needsUpgrade"`
	LegacySocks5 bool   `json:"legacySocks5,omitempty"`
}

// HostEnv aggregates local proxy ports, active VPN/TUN interfaces, and ~/.zshrc state.
type HostEnv struct {
	DetectedProxies []DetectedProxy `json:"detectedProxies"`
	HasVPN          bool            `json:"hasVpn"`
	VPNInterfaces   []string        `json:"vpnInterfaces,omitempty"`
	ShellEnv        ShellEnvState   `json:"shellEnv"`
}

var proxyCandidates = []DetectedProxy{
	{Address: "127.0.0.1:17890", Port: 17890, Label: "Clash 专属", Dedicated: true},
	{Address: "127.0.0.1:7897", Port: 7897, Label: "Clash Verge", Dedicated: false},
	{Address: "127.0.0.1:7890", Port: 7890, Label: "Clash", Dedicated: false},
	{Address: "127.0.0.1:6152", Port: 6152, Label: "Surge", Dedicated: false},
	{Address: "127.0.0.1:1087", Port: 1087, Label: "本地 HTTP", Dedicated: false},
	{Address: "socks5://127.0.0.1:1080", Port: 1080, Label: "SOCKS5", Dedicated: false},
}

// ProbeHostEnv probes local proxy listeners, active utun/VPN interfaces, and ~/.zshrc.
func ProbeHostEnv(zshrcPath string) HostEnv {
	if strings.TrimSpace(zshrcPath) == "" {
		zshrcPath = DefaultZshrcPath()
	}
	proxies := DetectLocalProxies()
	vpnIfs := DetectVPNInterfaces()
	shell := InspectShellEnv(zshrcPath)
	return HostEnv{
		DetectedProxies: proxies,
		HasVPN:          len(vpnIfs) > 0,
		VPNInterfaces:   vpnIfs,
		ShellEnv:        shell,
	}
}

// DetectLocalProxies concurrently probes common loopback proxy ports.
func DetectLocalProxies() []DetectedProxy {
	found := make([]bool, len(proxyCandidates))
	var wg sync.WaitGroup
	for i, cand := range proxyCandidates {
		wg.Add(1)
		go func(idx int, port int) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				found[idx] = true
			}
		}(i, cand.Port)
	}
	wg.Wait()

	out := make([]DetectedProxy, 0, len(proxyCandidates))
	for i, ok := range found {
		if ok {
			out = append(out, proxyCandidates[i])
		}
	}
	return out
}

// DetectVPNInterfaces returns active UP utun/ppp/ipsec interfaces that carry a routable IPv4 address.
func DetectVPNInterfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		name := strings.ToLower(iface.Name)
		if !strings.HasPrefix(name, "utun") && !strings.HasPrefix(name, "ppp") && !strings.HasPrefix(name, "ipsec") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(v4)
			if !ok || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
				continue
			}
			out = append(out, fmt.Sprintf("%s (%s)", iface.Name, addr.String()))
			break
		}
	}
	return out
}

// DefaultZshrcPath returns ~/.zshrc.
func DefaultZshrcPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".zshrc"
	}
	return filepath.Join(home, ".zshrc")
}

// InspectShellEnv inspects FlowTap's managed block in zshrcPath.
func InspectShellEnv(zshrcPath string) ShellEnvState {
	st := ShellEnvState{Path: zshrcPath}
	raw, err := os.ReadFile(zshrcPath)
	if err != nil {
		return st
	}
	content := string(raw)
	start := strings.Index(content, shellMarkerStart)
	end := strings.Index(content, shellMarkerEnd)
	if start < 0 || end < 0 || start >= end {
		return st
	}
	block := content[start+len(shellMarkerStart) : end]
	if !strings.Contains(block, "HTTPS_PROXY=") {
		return st
	}
	st.Enabled = true
	st.ListenPort = parsePortFromBlock(block)
	st.LegacySocks5 = strings.Contains(block, "socks5h://")
	st.NeedsUpgrade = st.LegacySocks5 ||
		!strings.Contains(block, "NODE_USE_ENV_PROXY=1") ||
		!strings.Contains(block, "https_proxy=") ||
		!strings.Contains(block, "10.0.0.0/8")
	return st
}

func parsePortFromBlock(block string) int {
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "export HTTPS_PROXY=") {
			continue
		}
		val := strings.Trim(strings.TrimPrefix(line, "export HTTPS_PROXY="), `"'`)
		idx := strings.LastIndex(val, ":")
		if idx < 0 {
			continue
		}
		if p, err := strconv.Atoi(strings.TrimSpace(val[idx+1:])); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 18900
}

// SetShellEnv enables or removes FlowTap's managed block in zshrcPath using the exact
// same format as GuardLauncher.swift.
func SetShellEnv(zshrcPath string, enabled bool, listenPort int) error {
	if strings.TrimSpace(zshrcPath) == "" {
		zshrcPath = DefaultZshrcPath()
	}
	existing := ""
	if raw, err := os.ReadFile(zshrcPath); err == nil {
		existing = string(raw)
	}
	stripped := stripManagedBlock(existing)

	if !enabled {
		return writeTextAtomic(zshrcPath, stripped)
	}

	port := listenPort
	if port <= 0 || port > 65535 {
		port = 18900
	}
	block := fmt.Sprintf(`%s
export PATH="$HOME/.local/bin:$PATH"
export HTTP_PROXY="http://127.0.0.1:%d"
export HTTPS_PROXY="http://127.0.0.1:%d"
export ALL_PROXY="http://127.0.0.1:%d"
export NO_PROXY="%s"
export http_proxy="http://127.0.0.1:%d"
export https_proxy="http://127.0.0.1:%d"
export all_proxy="http://127.0.0.1:%d"
export no_proxy="%s"
export NODE_USE_ENV_PROXY=1
%s`, shellMarkerStart, port, port, port, shellNoProxy, port, port, port, shellNoProxy, shellMarkerEnd)

	var updated string
	if stripped == "" {
		updated = block + "\n"
	} else if strings.HasSuffix(stripped, "\n") {
		updated = stripped + "\n" + block + "\n"
	} else {
		updated = stripped + "\n\n" + block + "\n"
	}
	return writeTextAtomic(zshrcPath, updated)
}

func stripManagedBlock(content string) string {
	start := strings.Index(content, shellMarkerStart)
	end := strings.Index(content, shellMarkerEnd)
	if start < 0 || end < 0 || start >= end {
		return content
	}
	upper := end + len(shellMarkerEnd)
	for upper < len(content) && content[upper] == '\n' {
		upper++
	}
	lower := start
	for lower > 0 && content[lower-1] == '\n' {
		lower--
	}
	out := content[:lower] + content[upper:]
	if out == "" {
		return ""
	}
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	return out
}

func writeTextAtomic(path, content string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".flowtap-zshrc-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// IsDedicatedProxyAddress returns true for FlowTap's Clash dedicated listener convention (:17890).
func IsDedicatedProxyAddress(addr string) bool {
	s := strings.ToLower(strings.TrimSpace(addr))
	return strings.HasSuffix(s, ":17890")
}
