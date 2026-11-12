//go:build darwin

package proc

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"time"
)

func TestResolveCurrentProcess(t *testing.T) {
	r := NewResolver(30 * time.Second)
	pid := int32(os.Getpid())

	info := r.Resolve(pid, "")
	if info.PID != pid {
		t.Fatalf("expected PID %d, got %d", pid, info.PID)
	}
	if info.PPID <= 0 {
		t.Fatalf("expected PPID > 0, got %d", info.PPID)
	}
	if info.Name == "" {
		t.Fatalf("expected non-empty Name")
	}
	if info.Path == "" {
		t.Fatalf("expected non-empty Path")
	}
	if info.CommandLine == "" {
		t.Fatalf("expected non-empty CommandLine")
	}
	if len(info.Ancestors) == 0 {
		t.Fatalf("expected non-empty Ancestors for PID %d (PPID %d)", pid, info.PPID)
	}
	if len(info.Ancestors) > maxAncestorDepth {
		t.Fatalf("expected at most %d ancestors, got %d", maxAncestorDepth, len(info.Ancestors))
	}

	seen := map[int32]bool{pid: true}
	for i, anc := range info.Ancestors {
		if anc.PID <= 0 {
			t.Fatalf("ancestor[%d] has invalid PID %d", i, anc.PID)
		}
		if seen[anc.PID] {
			t.Fatalf("cycle detected in ancestors at index %d (PID %d)", i, anc.PID)
		}
		seen[anc.PID] = true
		if i == 0 && anc.PID != info.PPID {
			t.Fatalf("expected first ancestor PID %d to match PPID %d", anc.PID, info.PPID)
		}
		if anc.Name == "" && anc.Path == "" {
			t.Fatalf("ancestor[%d] (PID %d) has empty Name and Path", i, anc.PID)
		}
	}

	// Second call should hit cache and return identical metadata.
	cached := r.Resolve(pid, "ignored-fallback")
	if cached.Path != info.Path || cached.CommandLine != info.CommandLine || cached.PPID != info.PPID {
		t.Fatalf("cached result mismatch: got %+v, want %+v", cached, info)
	}
}

func TestResolveFallbackForNonExistentPID(t *testing.T) {
	r := NewResolver(5 * time.Second)

	// Invalid PID <= 0
	zeroInfo := r.Resolve(0, "kernel_task")
	if zeroInfo.PID != 0 || zeroInfo.Name != "kernel_task" {
		t.Fatalf("unexpected info for pid 0: %+v", zeroInfo)
	}

	// Non-existent high PID should use fallbackComm cleanly.
	deadPID := int32(9999999)
	deadInfo := r.Resolve(deadPID, "shortlived")
	if deadInfo.PID != deadPID || deadInfo.Name != "shortlived" {
		t.Fatalf("expected fallback comm for dead pid, got %+v", deadInfo)
	}
}

func TestParseProcArgs2(t *testing.T) {
	// Build a synthetic KERN_PROCARGS2 buffer:
	// argc=3, exec_path="/usr/bin/curl", 3 extra NUL padding bytes,
	// argv=["curl", "-s", "https://example.com"], followed by envp=["HOME=/tmp"].
	buf := make([]byte, 4)
	binary.LittleEndian.PutUint32(buf, 3)
	buf = append(buf, []byte("/usr/bin/curl\x00\x00\x00\x00")...)
	buf = append(buf, []byte("curl\x00-s\x00https://example.com\x00")...)
	buf = append(buf, []byte("HOME=/tmp\x00")...)

	execPath, cmdLine := parseProcArgs2(buf, maxCmdLineLen)
	if execPath != "/usr/bin/curl" {
		t.Fatalf("unexpected execPath: %q", execPath)
	}
	want := "curl -s https://example.com"
	if cmdLine != want {
		t.Fatalf("got cmdLine %q, want %q", cmdLine, want)
	}

	// Verify truncation cap.
	longArg := strings.Repeat("a", 600)
	longBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(longBuf, 2)
	longBuf = append(longBuf, []byte("/bin/echo\x00\x00")...)
	longBuf = append(longBuf, []byte("echo\x00")...)
	longBuf = append(longBuf, []byte(longArg+"\x00")...)

	_, truncCmd := parseProcArgs2(longBuf, 512)
	if len(truncCmd) > 512 {
		t.Fatalf("expected cmdLine <= 512 bytes, got %d", len(truncCmd))
	}

	// Verify malformed/short buffers do not panic.
	for _, bad := range [][]byte{nil, {}, {1, 2}, {0, 0, 0, 0}, {1, 0, 0, 0, 'a', 'b'}} {
		_, _ = parseProcArgs2(bad, 512)
	}
}
