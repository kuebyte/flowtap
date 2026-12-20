package clash

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	vergeRelDir       = "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
	vergeSockPattern  = "/var/run/clash-verge-service/users/*/verge-mihomo.sock"
	defaultDedicated  = 17890
	controllerTimeout = 2 * time.Second
)

// NodeInfo 描述从 Clash / Mihomo 控制器读取到的单个真实落地节点。
type NodeInfo struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	DelayMs int    `json:"delayMs"`
	Alive   bool   `json:"alive"`
}

// InspectResult 汇总本机 Clash 客户端状态、节点列表与联动状态。
type InspectResult struct {
	Installed     bool       `json:"installed"`
	ClientName    string     `json:"clientName"`
	Running       bool       `json:"running"`
	Controller    string     `json:"controller,omitempty"`
	VergeDataDir  string     `json:"vergeDataDir,omitempty"`
	ScriptPath    string     `json:"scriptPath,omitempty"`
	Linked        bool       `json:"linked"`
	LinkedNode    string     `json:"linkedNode,omitempty"`
	DedicatedPort int        `json:"dedicatedPort"`
	SystemProxyOn bool       `json:"systemProxyOn"`
	TunModeOn     bool       `json:"tunModeOn"`
	CurrentMode   string     `json:"currentMode,omitempty"`
	SelectedNode  string     `json:"selectedNode,omitempty"`
	Nodes         []NodeInfo `json:"nodes"`
	GenericScript string     `json:"genericScript"`
}

// ResolveUserHomeFromConfig 根据守护进程配置文件路径推断实际桌面用户的 Home 目录与 UID/GID，
// 避免 root 权限 LaunchDaemon 下误读 /var/root。
func ResolveUserHomeFromConfig(cfgPath string) (home string, uid int, gid int) {
	uid, gid = -1, -1
	clean := filepath.Clean(strings.TrimSpace(cfgPath))
	if clean != "" {
		// 典型路径：/Users/<name>/.config/flowtap/config.yaml
		marker := string(filepath.Separator) + ".config" + string(filepath.Separator) + "flowtap"
		if idx := strings.Index(clean, marker); idx > 0 {
			home = clean[:idx]
		}
	}
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil && h != "" && h != "/var/root" {
			home = h
		}
	}
	if home == "" {
		// 兜底查找 /Users 下第一个含 Clash Verge 目录的用户
		if matches, err := filepath.Glob(filepath.Join("/Users/*", vergeRelDir)); err == nil && len(matches) > 0 {
			home = filepath.Dir(filepath.Dir(filepath.Dir(matches[0])))
		}
	}
	if home != "" {
		if st, err := os.Stat(home); err == nil {
			if raw, ok := st.Sys().(*syscall.Stat_t); ok {
				uid = int(raw.Uid)
				gid = int(raw.Gid)
			}
		}
	}
	return home, uid, gid
}

// Inspect 检查本机 Clash Verge / Mihomo 运行状态、节点列表与脚本联动状态。
func Inspect(ctx context.Context, cfgPath string, listenPort int) InspectResult {
	if listenPort <= 0 {
		listenPort = 18900
	}
	home, uid, _ := ResolveUserHomeFromConfig(cfgPath)
	res := InspectResult{
		ClientName:    "Clash Verge",
		DedicatedPort: defaultDedicated,
		Nodes:         []NodeInfo{},
	}

	if home != "" {
		vergeDir := filepath.Join(home, vergeRelDir)
		if info, err := os.Stat(vergeDir); err == nil && info.IsDir() {
			res.Installed = true
			res.VergeDataDir = vergeDir
			res.ScriptPath = filepath.Join(vergeDir, "profiles", "Script.js")
			inspectVergeFiles(vergeDir, &res)
		}
	}

	ctrl, nodes, selected := queryControllerProxies(ctx, uid)
	if ctrl != "" {
		res.Running = true
		res.Controller = ctrl
		res.Nodes = nodes
		if selected != "" {
			res.SelectedNode = selected
		}
		if liveMode, liveTun, ok := queryLiveMihomoState(ctx, uid); ok {
			if liveMode != "" {
				res.CurrentMode = liveMode
			}
			res.TunModeOn = liveTun
		}
	}

	targetNode := cmp.Or(res.LinkedNode, res.SelectedNode)
	if targetNode == "" && len(res.Nodes) > 0 {
		targetNode = res.Nodes[0].Name
	}
	if targetNode == "" {
		targetNode = "你的目标节点名"
	}
	res.GenericScript = BuildStandaloneScript(listenPort, res.DedicatedPort, targetNode)
	return res
}

// DiscoverUnixSockets 返回本机存在的 Clash Verge Mihomo Unix Socket 列表。
func DiscoverUnixSockets(preferredUID int) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(p string) {
		if p == "" {
			return
		}
		if _, dup := seen[p]; dup {
			return
		}
		if info, err := os.Stat(p); err == nil && (info.Mode()&os.ModeSocket) != 0 {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	if preferredUID >= 0 {
		add(fmt.Sprintf("/var/run/clash-verge-service/users/%d/verge-mihomo.sock", preferredUID))
	}
	if matches, err := filepath.Glob(vergeSockPattern); err == nil {
		slices.Sort(matches)
		for _, m := range matches {
			add(m)
		}
	}
	return out
}

type clashProxiesResp struct {
	Proxies map[string]struct {
		Name    string   `json:"name"`
		Type    string   `json:"type"`
		Now     string   `json:"now"`
		All     []string `json:"all"`
		Alive   bool     `json:"alive"`
		History []struct {
			Delay int `json:"delay"`
		} `json:"history"`
	} `json:"proxies"`
}

func queryControllerProxies(ctx context.Context, preferredUID int) (controller string, nodes []NodeInfo, selected string) {
	type endpoint struct {
		label  string
		unix   string
		base   string
		secret string
	}
	var endpoints []endpoint
	for _, sock := range DiscoverUnixSockets(preferredUID) {
		endpoints = append(endpoints, endpoint{label: "unix://" + sock, unix: sock, base: "http://localhost"})
	}
	endpoints = append(endpoints,
		endpoint{label: "http://127.0.0.1:9090", base: "http://127.0.0.1:9090"},
		endpoint{label: "http://127.0.0.1:9097", base: "http://127.0.0.1:9097"},
	)

	for _, ep := range endpoints {
		client := newControllerHTTPClient(ep.unix, controllerTimeout)
		reqCtx, cancel := context.WithTimeout(ctx, controllerTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, ep.base+"/proxies", nil)
		if err != nil {
			cancel()
			continue
		}
		if ep.secret != "" {
			req.Header.Set("Authorization", "Bearer "+ep.secret)
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		var parsed clashProxiesResp
		if err := json.Unmarshal(body, &parsed); err != nil {
			continue
		}
		nodes, selected = extractLeafNodes(parsed)
		return ep.label, nodes, selected
	}
	return "", nil, ""
}

func newControllerHTTPClient(unixSock string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
	}
	if unixSock != "" {
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "unix", unixSock)
		}
	} else {
		tr.DialContext = (&net.Dialer{Timeout: timeout}).DialContext
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func extractLeafNodes(parsed clashProxiesResp) (nodes []NodeInfo, selected string) {
	skipNames := map[string]bool{
		"DIRECT":        true,
		"REJECT":        true,
		"REJECT-DROP":   true,
		"PASS":          true,
		"PASS-RULE":     true,
		"COMPATIBLE":    true,
		"GLOBAL":        true,
		"FlowTap-Guard": true,
	}
	groupTypes := map[string]bool{
		"Selector":    true,
		"URLTest":     true,
		"Fallback":    true,
		"LoadBalance": true,
		"Relay":       true,
		"Direct":      true,
		"Reject":      true,
		"RejectDrop":  true,
		"Compatible":  true,
		"Pass":        true,
		"PassRule":    true,
	}

	// 优先从 PROXY 或首个 Selector 策略组读取当前选中节点。
	if grp, ok := parsed.Proxies["PROXY"]; ok && grp.Now != "" && !skipNames[grp.Now] {
		selected = grp.Now
	}

	out := make([]NodeInfo, 0, len(parsed.Proxies))
	for name, p := range parsed.Proxies {
		if selected == "" && p.Type == "Selector" && name != "GLOBAL" && p.Now != "" && !skipNames[p.Now] {
			selected = p.Now
		}
		if skipNames[name] || groupTypes[p.Type] {
			continue
		}
		delay := 0
		if len(p.History) > 0 {
			delay = p.History[len(p.History)-1].Delay
		}
		out = append(out, NodeInfo{
			Name:    name,
			Type:    p.Type,
			DelayMs: delay,
			Alive:   p.Alive,
		})
	}

	// 若 selected 是策略组名，继续向下追一层找到真实叶子节点。
	for range 4 {
		if selected == "" {
			break
		}
		p, ok := parsed.Proxies[selected]
		if !ok || !groupTypes[p.Type] || p.Now == "" || skipNames[p.Now] {
			break
		}
		selected = p.Now
	}

	slices.SortFunc(out, func(a, b NodeInfo) int {
		if a.Name == selected && b.Name != selected {
			return -1
		}
		if b.Name == selected && a.Name != selected {
			return 1
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out, selected
}

func inspectVergeFiles(vergeDir string, res *InspectResult) {
	// 1. 读取 verge.yaml（系统代理、TUN 开关）
	if raw, err := os.ReadFile(filepath.Join(vergeDir, "verge.yaml")); err == nil {
		var v struct {
			EnableSystemProxy bool `yaml:"enable_system_proxy"`
			EnableTunMode     bool `yaml:"enable_tun_mode"`
		}
		if yaml.Unmarshal(raw, &v) == nil {
			res.SystemProxyOn = v.EnableSystemProxy
			res.TunModeOn = v.EnableTunMode
		}
	}

	// 2. 读取 Script.js 检查联动状态
	if raw, err := os.ReadFile(res.ScriptPath); err == nil {
		linked, node := ParseScriptLinkState(string(raw))
		res.Linked = linked
		res.LinkedNode = node
	}

	// 3. 读取 clash-verge.yaml 兜底获取当前代理模式与 TUN 状态
	if raw, err := os.ReadFile(filepath.Join(vergeDir, "clash-verge.yaml")); err == nil {
		var cv struct {
			Mode string `yaml:"mode"`
			Tun  struct {
				Enable bool `yaml:"enable"`
			} `yaml:"tun"`
		}
		if yaml.Unmarshal(raw, &cv) == nil {
			res.CurrentMode = cv.Mode
			if cv.Tun.Enable {
				res.TunModeOn = true
			}
		}
	}
}
