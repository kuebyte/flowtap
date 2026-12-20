package tun

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kouxh/flowtap/core/internal/config"
)

const (
	DefaultResolverDir    = "/etc/resolver"
	managedResolverHeader = "# managed-by-flowtap"
)

// ExtractResolverDomains 从受保护 AI 服务名单提取可写入 macOS /etc/resolver 的后缀域名，
// 自动跳过前缀/中间通配符，并将已被父后缀覆盖的子域名去重折叠。
func ExtractResolverDomains(providers []config.AIProvider) []string {
	rawSet := make(map[string]struct{})
	for _, p := range providers {
		if !p.Enabled || !p.GuardEnabled {
			continue
		}
		for _, item := range p.Domains {
			d := normalizeDNSDomain(item)
			if d == "" {
				continue
			}
			if rest, ok := strings.CutPrefix(d, "*."); ok {
				if rest == "" || strings.Contains(rest, "*") {
					continue
				}
				d = rest
			} else if strings.Contains(d, "*") {
				// /etc/resolver 不支持前缀/中间通配符（如 *-aiplatform.googleapis.com），跳过以防误伤父域。
				continue
			}
			// 保护：拒绝单标签顶级域或过宽公共域
			if !strings.Contains(d, ".") || d == "googleapis.com" || d == "google.com" {
				continue
			}
			rawSet[d] = struct{}{}
		}
	}

	// 按域名长度升序排序，父域名先入集，自动折叠已被覆盖的子域名。
	candidates := make([]string, 0, len(rawSet))
	for d := range rawSet {
		candidates = append(candidates, d)
	}
	slices.SortFunc(candidates, func(a, b string) int {
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		return strings.Compare(a, b)
	})

	result := make([]string, 0, len(candidates))
	for _, d := range candidates {
		covered := false
		for _, parent := range result {
			if d == parent || strings.HasSuffix(d, "."+parent) {
				covered = true
				break
			}
		}
		if !covered {
			result = append(result, d)
		}
	}
	slices.Sort(result)
	return result
}

// SyncResolvers 将受保护 AI 域名同步到 resolverDir（默认 /etc/resolver），仅增删带 FlowTap 标记的文件。
func SyncResolvers(resolverDir string, dnsPort int, domains []string) error {
	if strings.TrimSpace(resolverDir) == "" {
		resolverDir = DefaultResolverDir
	}
	if err := os.MkdirAll(resolverDir, 0o755); err != nil {
		return fmt.Errorf("创建 %s 失败: %w", resolverDir, err)
	}

	want := make(map[string]struct{}, len(domains))
	content := fmt.Sprintf("%s\nnameserver 127.0.0.1\nport %d\ntimeout 2\n", managedResolverHeader, dnsPort)

	for _, dom := range domains {
		if dom == "" || strings.ContainsAny(dom, `/\`) {
			continue
		}
		want[dom] = struct{}{}
		path := filepath.Join(resolverDir, dom)
		// 保护用户手动创建的非 FlowTap resolver 文件，绝不覆盖。
		if existing, err := os.ReadFile(path); err == nil {
			if !isManagedResolver(existing) {
				continue
			}
			if string(existing) == content {
				continue
			}
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return fmt.Errorf("写入 %s 失败: %w", path, err)
		}
	}

	// 清理已不再受保护的旧 FlowTap resolver 文件。
	entries, err := os.ReadDir(resolverDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, keep := want[e.Name()]; keep {
			continue
		}
		p := filepath.Join(resolverDir, e.Name())
		if data, rErr := os.ReadFile(p); rErr == nil && isManagedResolver(data) {
			_ = os.Remove(p)
		}
	}
	return nil
}

// CleanupResolvers 精准清理 resolverDir 中所有由 FlowTap 创建的文件，退出不留任何残留。
func CleanupResolvers(resolverDir string) error {
	if strings.TrimSpace(resolverDir) == "" {
		resolverDir = DefaultResolverDir
	}
	entries, err := os.ReadDir(resolverDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(resolverDir, e.Name())
		if data, rErr := os.ReadFile(p); rErr == nil && isManagedResolver(data) {
			_ = os.Remove(p)
		}
	}
	return nil
}

func isManagedResolver(content []byte) bool {
	return strings.HasPrefix(string(content), managedResolverHeader)
}
