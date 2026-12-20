package guard

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// applyMacSystemProxy configures macOS Auto Proxy Configuration (PAC) so ONLY
// guarded target domains route to FlowTap while company intranet & normal sites
// bypass FlowTap completely ("DIRECT").
// It also cleanly clears any legacy global HTTP/HTTPS/SOCKS proxy previously
// pointing to 127.0.0.1:<listenPort>, and never touches other proxy apps' settings.
func applyMacSystemProxy(enabled bool, listenPort int, pacURL string) (bool, error) {
	if listenPort <= 0 || listenPort > 65535 {
		return false, nil
	}
	services, err := listEnabledNetworkServices()
	if err != nil {
		return false, err
	}
	if len(services) == 0 {
		return false, nil
	}

	portStr := strconv.Itoa(listenPort)
	pacPrefix := fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", listenPort)
	var firstErr error
	anyEnabled := false

	for _, svc := range services {
		// Always clear any legacy global HTTP/HTTPS/SOCKS settings that point to FlowTap itself
		// so non-AI / intranet sites never needlessly traverse 127.0.0.1:<listenPort>.
		clearOwnGlobalProxies(svc, portStr)

		if enabled {
			targetURL := pacURL
			if targetURL == "" {
				targetURL = pacPrefix
			}
			if err := runNetworkSetup("-setautoproxyurl", svc, targetURL); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if err := runNetworkSetup("-setautoproxystate", svc, "on"); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			anyEnabled = true
		} else {
			if serviceAutoProxyMatches(svc, pacPrefix) {
				_ = runNetworkSetup("-setautoproxystate", svc, "off")
			}
		}
	}

	if enabled {
		return anyEnabled, firstErr
	}
	return false, firstErr
}

func clearOwnGlobalProxies(svc, portStr string) {
	if serviceProxyMatches(svc, "-getwebproxy", "127.0.0.1", portStr) {
		_ = runNetworkSetup("-setwebproxystate", svc, "off")
	}
	if serviceProxyMatches(svc, "-getsecurewebproxy", "127.0.0.1", portStr) {
		_ = runNetworkSetup("-setsecurewebproxystate", svc, "off")
	}
	if serviceProxyMatches(svc, "-getsocksfirewallproxy", "127.0.0.1", portStr) {
		_ = runNetworkSetup("-setsocksfirewallproxystate", svc, "off")
	}
}

func listEnabledNetworkServices() ([]string, error) {
	out, err := exec.Command("/usr/sbin/networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, fmt.Errorf("list network services: %w", err)
	}
	var services []string
	for i, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if i == 0 && strings.Contains(strings.ToLower(line), "asterisk") {
			continue
		}
		if strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services, nil
}

func serviceAutoProxyMatches(service, urlPrefix string) bool {
	out, err := exec.Command("/usr/sbin/networksetup", "-getautoproxyurl", service).Output()
	if err != nil {
		return false
	}
	var enabled, urlStr string
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "enabled":
			enabled = strings.ToLower(v)
		case "url":
			urlStr = v
		}
	}
	return enabled == "yes" && strings.HasPrefix(urlStr, urlPrefix)
}

func serviceProxyMatches(service, getterFlag, wantHost, wantPort string) bool {
	out, err := exec.Command("/usr/sbin/networksetup", getterFlag, service).Output()
	if err != nil {
		return false
	}
	var enabled, host, port string
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "enabled":
			enabled = strings.ToLower(v)
		case "server":
			host = v
		case "port":
			port = v
		}
	}
	return enabled == "yes" && host == wantHost && port == wantPort
}

// SystemProxyInspection 描述 macOS 当前真实系统代理与 FlowTap PAC 之间的状态或冲突。
type SystemProxyInspection struct {
	PACActive      bool
	ConflictReason string
}

// InspectMacSystemProxy 检查 macOS 实际网络代理状态，识别两类常见问题：
// 1. Clash 等软件关闭系统代理时顺手把活跃网卡（如 Wi-Fi）的 PAC 清空；
// 2. 手动 HTTP/HTTPS/SOCKS 全局代理仍处于开启状态，导致浏览器绕过 FlowTap PAC。
func InspectMacSystemProxy(listenPort int) SystemProxyInspection {
	if listenPort <= 0 || listenPort > 65535 {
		return SystemProxyInspection{}
	}
	out, err := exec.Command("/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return SystemProxyInspection{}
	}
	return parseScutilProxyInspection(string(out), listenPort)
}

func parseScutilProxyInspection(scutilOutput string, listenPort int) SystemProxyInspection {
	kv := make(map[string]string)
	depth := 0
	for line := range strings.SplitSeq(scutilOutput, "\n") {
		line = strings.TrimSpace(line)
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
		if depth != 1 {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}

	pacPrefix := fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", listenPort)
	pacEnabled := kv["ProxyAutoConfigEnable"] == "1"
	pacURL := kv["ProxyAutoConfigURLString"]
	ownPAC := pacEnabled && strings.HasPrefix(pacURL, pacPrefix)

	var manualAddr string
	if kv["HTTPSEnable"] == "1" && kv["HTTPSProxy"] != "" && kv["HTTPSPort"] != "" {
		manualAddr = kv["HTTPSProxy"] + ":" + kv["HTTPSPort"]
	} else if kv["HTTPEnable"] == "1" && kv["HTTPProxy"] != "" && kv["HTTPPort"] != "" {
		manualAddr = kv["HTTPProxy"] + ":" + kv["HTTPPort"]
	} else if kv["SOCKSEnable"] == "1" && kv["SOCKSProxy"] != "" && kv["SOCKSPort"] != "" {
		manualAddr = kv["SOCKSProxy"] + ":" + kv["SOCKSPort"]
	}

	if !ownPAC {
		if manualAddr != "" {
			return SystemProxyInspection{
				PACActive:      false,
				ConflictReason: fmt.Sprintf("活跃网卡的 FlowTap PAC 已被关闭，当前由 %s 接管系统代理", manualAddr),
			}
		}
		if pacEnabled && pacURL != "" {
			return SystemProxyInspection{
				PACActive:      false,
				ConflictReason: fmt.Sprintf("系统自动代理被其他 PAC 覆盖（%s）", pacURL),
			}
		}
		return SystemProxyInspection{
			PACActive:      false,
			ConflictReason: "活跃网卡（如 Wi-Fi）的自动代理 PAC 已被外部关闭或清空",
		}
	}

	if manualAddr != "" {
		return SystemProxyInspection{
			PACActive:      false,
			ConflictReason: fmt.Sprintf("手动系统代理（%s）与 FlowTap PAC 同时开启，浏览器会绕过防护出口", manualAddr),
		}
	}

	return SystemProxyInspection{PACActive: true}
}

func runNetworkSetup(args ...string) error {
	out, err := exec.Command("/usr/sbin/networksetup", args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("networksetup %s: %s", args[0], msg)
		}
		return fmt.Errorf("networksetup %s: %w", args[0], err)
	}
	return nil
}
