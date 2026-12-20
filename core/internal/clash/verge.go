package clash

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	scriptMarkerStart = "// >>> FlowTap >>>"
	scriptMarkerEnd   = "// <<< FlowTap <<<"
	scriptNodePrefix  = "// flowtap-node: "
)

// BuildVergeScriptBlock 生成注入 Clash Verge 全局 Script.js 的幂等标记代码块。
func BuildVergeScriptBlock(listenPort, dedicatedPort int, targetNode string) string {
	if listenPort <= 0 {
		listenPort = 18900
	}
	if dedicatedPort <= 0 {
		dedicatedPort = defaultDedicated
	}
	node := strings.TrimSpace(targetNode)
	escapedNode := strings.ReplaceAll(strings.ReplaceAll(node, `\`, `\\`), `'`, `\'`)

	var sb strings.Builder
	sb.WriteString("  " + scriptMarkerStart + "\n")
	sb.WriteString("  // FlowTap AI 防封号自动联动（支持在 FlowTap 中一键撤销）\n")
	sb.WriteString("  " + scriptNodePrefix + node + "\n")
	sb.WriteString("  try {\n")
	sb.WriteString("    config.proxies = Array.isArray(config.proxies) ? config.proxies : [];\n")
	sb.WriteString("    config.proxies = config.proxies.filter(function(p) { return p && p.name !== 'FlowTap-Guard'; });\n")
	sb.WriteString(fmt.Sprintf("    config.proxies.push({ name: 'FlowTap-Guard', type: 'http', server: '127.0.0.1', port: %d, udp: false });\n", listenPort))
	if escapedNode != "" {
		sb.WriteString("    config.listeners = Array.isArray(config.listeners) ? config.listeners : [];\n")
		sb.WriteString(fmt.Sprintf("    config.listeners = config.listeners.filter(function(l) { return l && l.name !== 'flowtap-exit' && l.port !== %d; });\n", dedicatedPort))
		sb.WriteString(fmt.Sprintf("    config.listeners.push({ name: 'flowtap-exit', type: 'mixed', port: %d, listen: '127.0.0.1', proxy: '%s' });\n", dedicatedPort, escapedNode))
	}
	sb.WriteString("    config['rule-providers'] = config['rule-providers'] || {};\n")
	sb.WriteString("    config['rule-providers']['flowtap-ai'] = {\n")
	sb.WriteString("      type: 'http',\n")
	sb.WriteString("      behavior: 'classical',\n")
	sb.WriteString(fmt.Sprintf("      url: 'http://127.0.0.1:%d/clash-rules.yaml',\n", listenPort))
	sb.WriteString("      path: './ruleset/flowtap-ai.yaml',\n")
	sb.WriteString("      interval: 300\n")
	sb.WriteString("    };\n")
	sb.WriteString("    config.rules = Array.isArray(config.rules) ? config.rules : [];\n")
	sb.WriteString("    config.rules = config.rules.filter(function(r) { return r !== 'RULE-SET,flowtap-ai,FlowTap-Guard'; });\n")
	sb.WriteString("    config.rules.unshift('RULE-SET,flowtap-ai,FlowTap-Guard');\n")
	sb.WriteString("  } catch (e) {}\n")
	sb.WriteString("  " + scriptMarkerEnd)
	return sb.String()
}

// BuildStandaloneScript 生成适用于任意 Mihomo / Clash Verge / FlClash 客户端的完整扩展脚本。
func BuildStandaloneScript(listenPort, dedicatedPort int, targetNode string) string {
	return "function main(config, profileName) {\n" +
		BuildVergeScriptBlock(listenPort, dedicatedPort, targetNode) +
		"\n  return config;\n}\n"
}

// ParseScriptLinkState 检查 Script.js 是否已写入 FlowTap 联动块，并提取绑定的节点名。
func ParseScriptLinkState(content string) (linked bool, node string) {
	start := strings.Index(content, scriptMarkerStart)
	end := strings.Index(content, scriptMarkerEnd)
	if start < 0 || end < 0 || start >= end {
		return false, ""
	}
	block := content[start:end]
	for line := range strings.SplitSeq(block, "\n") {
		trimmed := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trimmed, scriptNodePrefix); ok {
			return true, strings.TrimSpace(rest)
		}
	}
	return true, ""
}

// InjectVergeScript 将 FlowTap 联动块幂等写入现有 Script.js 内容中。
func InjectVergeScript(existing, block string) string {
	stripped := StripVergeScript(existing)
	if strings.TrimSpace(stripped) == "" {
		return "function main(config, profileName) {\n" + block + "\n  return config;\n}\n"
	}
	// 优先插入在最后一个 `return config` 之前，保留用户原有逻辑。
	if idx := strings.LastIndex(stripped, "return config"); idx >= 0 {
		lineStart := strings.LastIndex(stripped[:idx], "\n")
		if lineStart < 0 {
			lineStart = 0
		} else {
			lineStart++
		}
		return stripped[:lineStart] + block + "\n" + stripped[lineStart:]
	}
	if !strings.HasSuffix(stripped, "\n") {
		stripped += "\n"
	}
	return stripped + "\n" + block + "\n"
}

// StripVergeScript 无损移除 Script.js 中的 FlowTap 联动块。
func StripVergeScript(content string) string {
	start := strings.Index(content, scriptMarkerStart)
	end := strings.Index(content, scriptMarkerEnd)
	if start < 0 || end < 0 || start >= end {
		return content
	}
	// 向前吞掉同一行的前导空白
	lineStart := start
	for lineStart > 0 && (content[lineStart-1] == ' ' || content[lineStart-1] == '\t') {
		lineStart--
	}
	upper := end + len(scriptMarkerEnd)
	if upper < len(content) && content[upper] == '\r' {
		upper++
	}
	if upper < len(content) && content[upper] == '\n' {
		upper++
	}
	return content[:lineStart] + content[upper:]
}

// ApplyVergeLink 自动备份并幂等写入 Clash Verge 全局 Script.js，同时热更新运行中的 Mihomo 使其立即生效。
func ApplyVergeLink(ctx context.Context, cfgPath string, listenPort, dedicatedPort int, targetNode string) (hotReloaded bool, err error) {
	home, uid, gid := ResolveUserHomeFromConfig(cfgPath)
	if home == "" {
		return false, errors.New("未找到 Clash Verge 配置目录")
	}
	vergeDir := filepath.Join(home, vergeRelDir)
	if _, err := os.Stat(vergeDir); err != nil {
		return false, errors.New("未检测到 Clash Verge，请确认已安装并启动")
	}
	scriptPath := filepath.Join(vergeDir, "profiles", "Script.js")
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0o755); err != nil {
		return false, fmt.Errorf("创建 profiles 目录失败: %w", err)
	}

	var existing string
	if raw, readErr := os.ReadFile(scriptPath); readErr == nil {
		existing = string(raw)
		// 首次写入前保留无污染原始备份，便于一键完整恢复。
		bakPath := scriptPath + ".flowtap.bak"
		if _, bakErr := os.Stat(bakPath); errors.Is(bakErr, os.ErrNotExist) {
			_ = writeFilePreservingOwner(bakPath, raw, 0o644, uid, gid)
		}
	}

	block := BuildVergeScriptBlock(listenPort, dedicatedPort, targetNode)
	updated := InjectVergeScript(existing, block)
	if err := writeFilePreservingOwner(scriptPath, []byte(updated), 0o644, uid, gid); err != nil {
		return false, fmt.Errorf("写入 Clash Verge Script.js 失败: %w", err)
	}

	// 直接修补运行中的 runtime/config.yaml 并通过 Mihomo Unix Socket 热重载，用户无需手动去 Clash 点刷新。
	if uid >= 0 {
		if rErr := syncAndReloadVergeRuntime(ctx, uid, listenPort, dedicatedPort, targetNode, true); rErr == nil {
			hotReloaded = true
		}
	}
	return hotReloaded, nil
}

// RemoveVergeLink 撤销 Clash Verge 全局 Script.js 中的 FlowTap 联动块，并立即热重载 Mihomo。
func RemoveVergeLink(ctx context.Context, cfgPath string) (hotReloaded bool, err error) {
	home, uid, gid := ResolveUserHomeFromConfig(cfgPath)
	if home == "" {
		return false, errors.New("无法定位当前用户目录")
	}
	scriptPath := filepath.Join(home, vergeRelDir, "profiles", "Script.js")
	if raw, readErr := os.ReadFile(scriptPath); readErr == nil {
		stripped := StripVergeScript(string(raw))
		if err := writeFilePreservingOwner(scriptPath, []byte(stripped), 0o644, uid, gid); err != nil {
			return false, fmt.Errorf("恢复 Clash Verge Script.js 失败: %w", err)
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return false, readErr
	}

	if uid >= 0 {
		if rErr := syncAndReloadVergeRuntime(ctx, uid, 18900, defaultDedicated, "", false); rErr == nil {
			hotReloaded = true
		}
	}
	return hotReloaded, nil
}

// syncAndReloadVergeRuntime 直接更新 clash-verge-service 的运行时 config.yaml，并调用 Mihomo PUT /configs?force=true 立即生效。
// 写入前会先从运行中的 Mihomo 读取实时 tun.enable 与 mode，绝不覆盖用户当前开启的 TUN 或模式；
// 热重载后若专属端口 17890 不可达则立即自动回滚原配置，绝不把网络搞断。
func syncAndReloadVergeRuntime(ctx context.Context, uid, listenPort, dedicatedPort int, targetNode string, linkEnabled bool) error {
	if listenPort <= 0 {
		listenPort = 18900
	}
	if dedicatedPort <= 0 {
		dedicatedPort = defaultDedicated
	}
	runtimePath := fmt.Sprintf("/Library/Application Support/clash-verge-service/users/%d/runtime/config.yaml", uid)
	raw, err := os.ReadFile(runtimePath)
	if err != nil {
		return err
	}
	var root map[string]any
	if err := yaml.Unmarshal(raw, &root); err != nil || root == nil {
		return fmt.Errorf("解析 runtime config 失败: %w", err)
	}

	// 读取运行中 Mihomo 的实时状态（tun.enable / mode），防止覆盖用户通过界面开启的 TUN 模式。
	if liveMode, liveTunEnabled, ok := queryLiveMihomoState(ctx, uid); ok {
		if liveMode != "" {
			root["mode"] = liveMode
		}
		if tunMap, ok := root["tun"].(map[string]any); ok && tunMap != nil {
			tunMap["enable"] = liveTunEnabled
		}
	}

	// 首次改动前保留原始运行时备份
	bakPath := runtimePath + ".flowtap.bak"
	if _, bakErr := os.Stat(bakPath); errors.Is(bakErr, os.ErrNotExist) {
		_ = os.WriteFile(bakPath, raw, 0o600)
	}

	// 1. proxies 中增删 FlowTap-Guard
	proxies := filterMapSlice(root["proxies"], func(m map[string]any) bool {
		name, _ := m["name"].(string)
		return name != "FlowTap-Guard"
	})
	if linkEnabled {
		proxies = append(proxies, map[string]any{
			"name":   "FlowTap-Guard",
			"type":   "http",
			"server": "127.0.0.1",
			"port":   listenPort,
			"udp":    false,
		})
	}
	root["proxies"] = proxies

	// 2. listeners 中增删 flowtap-exit（保留既有或更新为选定节点）
	if linkEnabled && strings.TrimSpace(targetNode) != "" {
		listeners := filterMapSlice(root["listeners"], func(m map[string]any) bool {
			name, _ := m["name"].(string)
			p := toInt(m["port"])
			return name != "flowtap-exit" && p != dedicatedPort
		})
		listeners = append(listeners, map[string]any{
			"name":   "flowtap-exit",
			"type":   "mixed",
			"port":   dedicatedPort,
			"listen": "127.0.0.1",
			"proxy":  strings.TrimSpace(targetNode),
		})
		root["listeners"] = listeners
	} else if !linkEnabled {
		listeners := filterMapSlice(root["listeners"], func(m map[string]any) bool {
			name, _ := m["name"].(string)
			return name != "flowtap-exit"
		})
		if len(listeners) > 0 {
			root["listeners"] = listeners
		} else {
			delete(root, "listeners")
		}
	}

	// 3. rule-providers 中增删 flowtap-ai
	rp, _ := root["rule-providers"].(map[string]any)
	if linkEnabled {
		if rp == nil {
			rp = make(map[string]any)
		}
		rp["flowtap-ai"] = map[string]any{
			"type":     "http",
			"behavior": "classical",
			"url":      fmt.Sprintf("http://127.0.0.1:%d/clash-rules.yaml", listenPort),
			"path":     "./ruleset/flowtap-ai.yaml",
			"interval": 300,
		}
		root["rule-providers"] = rp
	} else if rp != nil {
		delete(rp, "flowtap-ai")
		if len(rp) == 0 {
			delete(root, "rule-providers")
		}
	}

	// 4. rules 顶部增删 RULE-SET,flowtap-ai,FlowTap-Guard
	rules := toStringSlice(root["rules"])
	filteredRules := make([]string, 0, len(rules)+1)
	for _, r := range rules {
		if strings.TrimSpace(r) == "RULE-SET,flowtap-ai,FlowTap-Guard" {
			continue
		}
		filteredRules = append(filteredRules, r)
	}
	if linkEnabled {
		filteredRules = append([]string{"RULE-SET,flowtap-ai,FlowTap-Guard"}, filteredRules...)
	}
	root["rules"] = filteredRules

	out, err := marshalYAML(root)
	if err != nil {
		return err
	}
	if err := os.WriteFile(runtimePath, out, 0o600); err != nil {
		return err
	}

	if err := reloadMihomoConfig(ctx, uid, runtimePath); err != nil {
		_ = os.WriteFile(runtimePath, raw, 0o600)
		return err
	}

	// 热重载后实测等待专属端口恢复监听；若 2 秒内不可达则自动回滚原配置，防止端口断连。
	if linkEnabled && !waitLoopbackPortReady(dedicatedPort, 2500*time.Millisecond) {
		_ = os.WriteFile(runtimePath, raw, 0o600)
		_ = reloadMihomoConfig(ctx, uid, runtimePath)
		return fmt.Errorf("Clash 热重载后监听口 127.0.0.1:%d 未就绪，已自动回滚", dedicatedPort)
	}
	return nil
}

func queryLiveMihomoState(ctx context.Context, uid int) (mode string, tunEnabled bool, ok bool) {
	socks := DiscoverUnixSockets(uid)
	for _, sock := range socks {
		client := newControllerHTTPClient(sock, 2*time.Second)
		reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://localhost/configs", nil)
		if err != nil {
			cancel()
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		_ = resp.Body.Close()
		cancel()
		if rErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		var parsed struct {
			Mode string `json:"mode"`
			Tun  struct {
				Enable bool `json:"enable"`
			} `json:"tun"`
		}
		if json.Unmarshal(body, &parsed) == nil {
			return parsed.Mode, parsed.Tun.Enable, true
		}
	}
	return "", false, false
}

func waitLoopbackPortReady(port int, timeout time.Duration) bool {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func reloadMihomoConfig(ctx context.Context, uid int, runtimePath string) error {
	socks := DiscoverUnixSockets(uid)
	if len(socks) == 0 {
		return errors.New("未找到运行中的 Mihomo Unix Socket")
	}
	payload, _ := json.Marshal(map[string]string{"path": runtimePath})
	var lastErr error
	for _, sock := range socks {
		client := newControllerHTTPClient(sock, 4*time.Second)
		reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, "http://localhost/configs?force=true", bytes.NewReader(payload))
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("mihomo reload HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if lastErr != nil {
		return lastErr
	}
	return errors.New("mihomo 热重载失败")
}

func filterMapSlice(v any, keep func(map[string]any) bool) []any {
	raw, ok := v.([]any)
	if !ok {
		return []any{}
	}
	out := make([]any, 0, len(raw))
	for _, item := range raw {
		if m, ok := item.(map[string]any); ok {
			if !keep(m) {
				continue
			}
		}
		out = append(out, item)
	}
	return out
}

func toInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	default:
		return 0
	}
}

func marshalYAML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		_ = enc.Close()
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func toStringSlice(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		if ss, ok2 := v.([]string); ok2 {
			return append([]string(nil), ss...)
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func writeFilePreservingOwner(path string, data []byte, perm os.FileMode, uid, gid int) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".flowtap-clash-*.tmp")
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
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if uid >= 0 && gid >= 0 && os.Geteuid() == 0 {
		_ = os.Chown(tmpPath, uid, gid)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
