//go:build darwin

package proc

/*
#include <libproc.h>
#include <stdlib.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>
#include <errno.h>

static int get_proc_bsdinfo(pid_t pid, struct proc_bsdinfo *out) {
	return proc_pidinfo((int)pid, PROC_PIDTBSDINFO, 0, out, (int)sizeof(struct proc_bsdinfo));
}

static int get_proc_path(pid_t pid, char *buf, uint32_t bufsize) {
	return proc_pidpath((int)pid, buf, bufsize);
}

static int get_proc_args2(pid_t pid, char **out_buf, size_t *out_len) {
	int mib[3] = { CTL_KERN, KERN_PROCARGS2, (int)pid };
	size_t size = 0;

	if (sysctl(mib, 3, NULL, &size, NULL, 0) != 0 || size == 0) {
		// Fallback to KERN_ARGMAX if probing size fails with EINVAL.
		if (errno != EINVAL) {
			return -1;
		}
		int argmax = 0;
		size_t argmax_len = sizeof(argmax);
		int argmax_mib[2] = { CTL_KERN, KERN_ARGMAX };
		if (sysctl(argmax_mib, 2, &argmax, &argmax_len, NULL, 0) != 0 || argmax <= 0) {
			size = 65536;
		} else {
			size = (size_t)argmax;
		}
	} else {
		size += 1024;
	}

	const size_t max_alloc = 2 * 1024 * 1024;
	if (size > max_alloc) {
		size = max_alloc;
	}

	char *buf = (char *)malloc(size);
	if (buf == NULL) {
		return -1;
	}

	if (sysctl(mib, 3, buf, &size, NULL, 0) != 0) {
		free(buf);
		return -1;
	}

	*out_buf = buf;
	*out_len = size;
	return 0;
}
*/
import "C"

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"unsafe"
)

const (
	defaultCacheTTL  = 30 * time.Second
	deadCacheMaxTTL  = 5 * time.Second
	maxAncestorDepth = 6
	maxCmdLineLen    = 512
	maxCacheEntries  = 4096
)

// Ancestor describes a parent or ancestor process in the process lineage.
type Ancestor struct {
	PID         int32
	Name        string
	Path        string
	CommandLine string
}

// Info holds resolved process metadata and its ancestor chain.
type Info struct {
	PID         int32
	PPID        int32
	Name        string
	Path        string
	CommandLine string
	Ancestors   []Ancestor // parent -> grandparent (up to depth 6, cycle-safe)
}

type rawProc struct {
	ppid        int32
	name        string
	path        string
	commandLine string
	found       bool
}

type cacheEntry struct {
	raw       rawProc
	expiresAt time.Time
}

// Resolver resolves macOS process metadata by PID with a TTL cache.
type Resolver struct {
	ttl   time.Duration
	mu    sync.RWMutex
	cache map[int32]cacheEntry
}

// NewResolver creates a Resolver with the given cache TTL (defaults to 30s if <= 0).
func NewResolver(ttl time.Duration) *Resolver {
	if ttl <= 0 {
		ttl = defaultCacheTTL
	}
	return &Resolver{
		ttl:   ttl,
		cache: make(map[int32]cacheEntry, 256),
	}
}

// Resolve returns process metadata for pid; fallbackComm is used if the process already exited.
func (r *Resolver) Resolve(pid int32, fallbackComm string) Info {
	fallbackComm = strings.TrimSpace(fallbackComm)
	if pid <= 0 {
		return Info{
			PID:  pid,
			Name: fallbackComm,
		}
	}

	self := r.getRaw(pid)
	name := self.name
	if name == "" {
		name = fallbackComm
	}

	info := Info{
		PID:         pid,
		PPID:        self.ppid,
		Name:        name,
		Path:        self.path,
		CommandLine: self.commandLine,
	}

	if self.ppid <= 0 {
		return info
	}

	visited := make(map[int32]struct{}, maxAncestorDepth+1)
	visited[pid] = struct{}{}
	cur := self.ppid

	for depth := 0; depth < maxAncestorDepth && cur > 0; depth++ {
		if _, seen := visited[cur]; seen {
			break
		}
		visited[cur] = struct{}{}

		anc := r.getRaw(cur)
		if !anc.found {
			break
		}

		info.Ancestors = append(info.Ancestors, Ancestor{
			PID:         cur,
			Name:        anc.name,
			Path:        anc.path,
			CommandLine: anc.commandLine,
		})

		cur = anc.ppid
	}

	return info
}

func (r *Resolver) getRaw(pid int32) rawProc {
	now := time.Now()

	r.mu.RLock()
	entry, ok := r.cache[pid]
	r.mu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		return entry.raw
	}

	raw := queryProc(pid)

	entryTTL := r.ttl
	if !raw.found && entryTTL > deadCacheMaxTTL {
		entryTTL = deadCacheMaxTTL
	}

	r.mu.Lock()
	if len(r.cache) >= maxCacheEntries {
		for k, v := range r.cache {
			if !now.Before(v.expiresAt) {
				delete(r.cache, k)
			}
		}
		// If still full after pruning expired entries, clear oldest arbitrary excess.
		if len(r.cache) >= maxCacheEntries {
			for k := range r.cache {
				delete(r.cache, k)
				if len(r.cache) < maxCacheEntries/2 {
					break
				}
			}
		}
	}
	r.cache[pid] = cacheEntry{
		raw:       raw,
		expiresAt: now.Add(entryTTL),
	}
	r.mu.Unlock()

	return raw
}

func queryProc(pid int32) rawProc {
	var raw rawProc

	// 1. Executable path via proc_pidpath.
	var pathBuf [C.PROC_PIDPATHINFO_MAXSIZE]C.char
	if n := C.get_proc_path(C.pid_t(pid), &pathBuf[0], C.uint32_t(len(pathBuf))); n > 0 {
		if int(n) > len(pathBuf) {
			n = C.int(len(pathBuf))
		}
		raw.path = cBytesToString(C.GoBytes(unsafe.Pointer(&pathBuf[0]), n))
		raw.found = true
	}

	// 2. BSD info (PPID, comm, name) via proc_pidinfo(PROC_PIDTBSDINFO).
	var bsd C.struct_proc_bsdinfo
	var bsdName, bsdComm string
	if ret := C.get_proc_bsdinfo(C.pid_t(pid), &bsd); ret > 0 {
		raw.ppid = int32(bsd.pbi_ppid)
		bsdName = cCharSliceToString(bsd.pbi_name[:])
		bsdComm = cCharSliceToString(bsd.pbi_comm[:])
		raw.found = true
	}

	// 3. Full command line via sysctl(CTL_KERN, KERN_PROCARGS2, pid).
	var cBuf *C.char
	var cLen C.size_t
	if C.get_proc_args2(C.pid_t(pid), &cBuf, &cLen) == 0 && cBuf != nil {
		defer C.free(unsafe.Pointer(cBuf))
		if cLen > 0 {
			goBuf := C.GoBytes(unsafe.Pointer(cBuf), C.int(cLen))
			execPath, cmdLine := parseProcArgs2(goBuf, maxCmdLineLen)
			if raw.path == "" && execPath != "" {
				raw.path = execPath
			}
			raw.commandLine = cmdLine
			raw.found = true
		}
	}

	// Choose the cleanest untruncated process name.
	raw.name = chooseProcName(bsdName, bsdComm, raw.path)
	return raw
}

func chooseProcName(bsdName, bsdComm, procPath string) string {
	base := ""
	if procPath != "" {
		base = filepath.Base(procPath)
		if base == "." || base == "/" {
			base = ""
		}
	}
	if bsdName != "" {
		// pbi_name is capped at 2*MAXCOMLEN-1 (31 chars); prefer basename if truncated.
		if base != "" && len(bsdName) >= 31 && strings.HasPrefix(base, bsdName) {
			return base
		}
		return bsdName
	}
	if bsdComm != "" {
		// pbi_comm is capped at MAXCOMLEN-1 (15 chars); prefer basename if truncated.
		if base != "" && len(bsdComm) >= 15 && strings.HasPrefix(base, bsdComm) {
			return base
		}
		return bsdComm
	}
	return base
}

// parseProcArgs2 decodes a Darwin KERN_PROCARGS2 buffer:
//
//	[int32 argc][exec_path\0][\0...][argv[0]\0]...[argv[argc-1]\0][envp...]
func parseProcArgs2(buf []byte, maxLen int) (execPath string, cmdLine string) {
	if len(buf) < 4 {
		return "", ""
	}
	argc := int(int32(binary.LittleEndian.Uint32(buf[:4])))
	pos := 4

	// Read NUL-terminated exec_path.
	nulIdx := bytes.IndexByte(buf[pos:], 0)
	if nulIdx < 0 {
		return "", ""
	}
	execPath = string(buf[pos : pos+nulIdx])
	pos += nulIdx + 1

	if argc <= 0 {
		return execPath, ""
	}
	if argc > 4096 {
		argc = 4096
	}

	// Skip NUL alignment padding between exec_path and argv[0].
	for pos < len(buf) && buf[pos] == 0 {
		pos++
	}
	if pos >= len(buf) {
		return execPath, ""
	}

	var b strings.Builder
	for i := 0; i < argc && pos < len(buf); i++ {
		end := bytes.IndexByte(buf[pos:], 0)
		var arg []byte
		if end < 0 {
			arg = buf[pos:]
			pos = len(buf)
		} else {
			arg = buf[pos : pos+end]
			pos += end + 1
		}
		if i > 0 {
			b.WriteByte(' ')
		}
		b.Write(arg)
		if maxLen > 0 && b.Len() > maxLen {
			break
		}
	}

	cmdLine = b.String()
	if maxLen > 0 && len(cmdLine) > maxLen {
		cmdLine = truncateUTF8(cmdLine, maxLen)
	}
	return execPath, cmdLine
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func cCharSliceToString(arr []C.char) string {
	buf := make([]byte, 0, len(arr))
	for _, ch := range arr {
		if ch == 0 {
			break
		}
		buf = append(buf, byte(ch))
	}
	return string(buf)
}

func cBytesToString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}
