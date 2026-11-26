package guard

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// BuildSeatbeltProfile returns a macOS Seatbelt (SBPL) profile that enforces
// kernel-level zero-leak egress for the target process and its entire child tree:
//   - All outbound network (IPv4, IPv6, TCP, UDP/QUIC, raw) is DENIED by default.
//   - Local Unix domain sockets are allowed (Keychain, WindowServer, SSH agent, IPC)
//     EXCEPT /var/run/mDNSResponder so system DNS lookups cannot leak locally.
//   - Only TCP connections to localhost:<listenPort> (FlowTap Guard Gateway) are allowed.
func BuildSeatbeltProfile(listenPort int) string {
	return fmt.Sprintf(`(version 1)
(allow default)
(deny network-outbound)
(allow network-outbound (remote unix-socket))
(deny network-outbound (remote unix-socket (literal "/var/run/mDNSResponder")))
(deny network-outbound (remote unix-socket (literal "/private/var/run/mDNSResponder")))
(allow network-outbound (remote tcp "localhost:%d"))
`, listenPort)
}

// BuildGuardEnv overlays proxy environment variables onto baseEnv so any
// proxy-aware runtime (Node/Claude/Codex/Python/Go/curl/git/Electron) routes
// traffic through 127.0.0.1:<listenPort> while clearing NO_PROXY bypasses.
func BuildGuardEnv(baseEnv []string, listenPort int) []string {
	httpProxy := fmt.Sprintf("http://127.0.0.1:%d", listenPort)

	overrides := map[string]string{
		"HTTP_PROXY":           httpProxy,
		"HTTPS_PROXY":          httpProxy,
		"ALL_PROXY":            httpProxy,
		"http_proxy":           httpProxy,
		"https_proxy":          httpProxy,
		"all_proxy":            httpProxy,
		"NO_PROXY":             "",
		"no_proxy":             "",
		"NODE_USE_ENV_PROXY":   "1",
		"FLOWTAP_GUARD_ACTIVE": "1",
		"FLOWTAP_GUARD_PORT":   strconv.Itoa(listenPort),
	}

	dropKeys := make(map[string]struct{}, len(overrides))
	for k := range overrides {
		dropKeys[k] = struct{}{}
	}

	out := make([]string, 0, len(baseEnv)+len(overrides))
	for _, entry := range baseEnv {
		if idx := strings.IndexByte(entry, '='); idx > 0 {
			if _, drop := dropKeys[entry[:idx]]; drop {
				continue
			}
		}
		out = append(out, entry)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

// ExecLocked replaces the current process via syscall.Exec into /usr/bin/sandbox-exec
// so interactive CLIs (claude, codex, etc.) keep native TTY, signals, and exit codes.
func ExecLocked(listenPort int, skipCheck bool, cmdArgs []string) error {
	if len(cmdArgs) == 0 {
		return fmt.Errorf("请指定要运行的命令，例如：flowtap-lock claude")
	}
	if listenPort <= 0 || listenPort > 65535 {
		return fmt.Errorf("无效防护端口：%d", listenPort)
	}

	if !skipCheck {
		addr := fmt.Sprintf("127.0.0.1:%d", listenPort)
		conn, err := net.DialTimeout("tcp", addr, 400*time.Millisecond)
		if err != nil {
			return fmt.Errorf("FlowTap 防护网关 %s 未启动，请先在 FlowTap「代理防护」中配置上游端口并开启防护（或加 --no-check 强制在断网状态下运行）", addr)
		}
		_ = conn.Close()
	}

	sandboxBin := "/usr/bin/sandbox-exec"
	if _, err := os.Stat(sandboxBin); err != nil {
		return fmt.Errorf("未找到 %s：%w", sandboxBin, err)
	}

	targetBin, err := exec.LookPath(cmdArgs[0])
	if err != nil {
		return fmt.Errorf("找不到命令 %q：%w", cmdArgs[0], err)
	}

	profile := BuildSeatbeltProfile(listenPort)
	argv := make([]string, 0, 4+len(cmdArgs))
	argv = append(argv, sandboxBin, "-p", profile, targetBin)
	argv = append(argv, cmdArgs[1:]...)

	env := BuildGuardEnv(os.Environ(), listenPort)
	return syscall.Exec(sandboxBin, argv, env)
}
