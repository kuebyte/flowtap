package geoip

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenEmptyAndMissingFallback(t *testing.T) {
	db, err := Open("")
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Open(\"\") err = %v, want os.ErrNotExist", err)
	}
	if db == nil {
		t.Fatal("expected non-nil fallback DB on empty path")
	}
	if db.HasDatabase() {
		t.Fatal("expected HasDatabase() == false")
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close on fallback DB failed: %v", err)
	}

	missing := filepath.Join(t.TempDir(), "missing.mmdb")
	db2, err := Open(missing)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Open(missing) err = %v, want os.ErrNotExist", err)
	}
	if db2 == nil || db2.HasDatabase() {
		t.Fatalf("expected non-nil fallback DB with HasDatabase()==false")
	}

	// Public IP without database returns empty result cleanly without panic.
	res := db2.Lookup(netip.MustParseAddr("1.1.1.1"))
	if res.CountryCode != "" || res.City != "" {
		t.Fatalf("expected empty Result for public IP without DB, got %+v", res)
	}

	// Nil DB receiver must also behave safely.
	var nilDB *DB
	if nilDB.HasDatabase() {
		t.Fatal("expected nilDB.HasDatabase() == false")
	}
	if got := nilDB.Lookup(netip.MustParseAddr("127.0.0.1")); got.CountryCode != "LOCAL" {
		t.Fatalf("nilDB.Lookup(127.0.0.1) = %+v, want LOCAL", got)
	}
	if err := nilDB.Close(); err != nil {
		t.Fatalf("nilDB.Close() = %v, want nil", err)
	}
}

func TestLookupReservedRanges(t *testing.T) {
	db, _ := Open("")

	tests := []struct {
		ip   string
		want string
	}{
		// Loopback / LOCAL
		{"127.0.0.1", "LOCAL"},
		{"127.255.255.254", "LOCAL"},
		{"::1", "LOCAL"},
		{"::ffff:127.0.0.1", "LOCAL"},
		{"0.0.0.0", "LOCAL"},

		// Fake-IP (198.18.0.0/15)
		{"198.18.0.1", "FAKEIP"},
		{"198.19.255.254", "FAKEIP"},
		{"::ffff:198.18.1.42", "FAKEIP"},

		// RFC1918 / ULA / LinkLocal -> LAN
		{"10.0.0.1", "LAN"},
		{"172.16.0.1", "LAN"},
		{"172.31.255.254", "LAN"},
		{"192.168.1.1", "LAN"},
		{"::ffff:192.168.0.10", "LAN"},
		{"fc00::1", "LAN"},
		{"fd12:3456:789a::1", "LAN"},
		{"169.254.1.1", "LAN"},
		{"fe80::1", "LAN"},

		// Public IPs without MMDB -> ""
		{"8.8.8.8", ""},
		{"160.79.104.10", ""},
		{"198.20.0.1", ""},
		{"2606:4700:4700::1111", ""},
	}

	for _, tc := range tests {
		addr := netip.MustParseAddr(tc.ip)
		got := db.Lookup(addr)
		if got.CountryCode != tc.want {
			t.Errorf("Lookup(%s) = %q, want %q", tc.ip, got.CountryCode, tc.want)
		}
	}

	// Invalid netip.Addr
	if got := db.Lookup(netip.Addr{}); got.CountryCode != "" {
		t.Errorf("Lookup(invalid) = %+v, want empty", got)
	}
}

func TestDownloadDBIPLiteFallbackToPreviousMonth(t *testing.T) {
	payload := []byte("synthetic-mmdb-binary-content-for-atomic-write-test")
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	if _, err := zw.Write(payload); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	gzBytes := gzBuf.Bytes()

	var requested []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = append(requested, r.URL.Path)
		switch r.URL.Path {
		case "/dbip-country-lite-2026-03.mmdb.gz":
			http.NotFound(w, r)
		case "/dbip-country-lite-2026-02.mmdb.gz":
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(gzBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Use March 31 to also exercise the month-boundary calculation (2026-03 -> 2026-02).
	now := time.Date(2026, 3, 31, 12, 0, 0, 0, time.UTC)
	dest := filepath.Join(t.TempDir(), "geo", "dbip-country-lite.mmdb")

	if err := downloadDBIPLite(context.Background(), srv.Client(), srv.URL, now, dest); err != nil {
		t.Fatalf("downloadDBIPLite failed: %v", err)
	}

	if len(requested) != 2 ||
		requested[0] != "/dbip-country-lite-2026-03.mmdb.gz" ||
		requested[1] != "/dbip-country-lite-2026-02.mmdb.gz" {
		t.Fatalf("unexpected request sequence: %v", requested)
	}

	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("ReadFile(dest): %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("decompressed content mismatch: got %q, want %q", got, payload)
	}

	// Ensure no temp files left behind.
	entries, err := os.ReadDir(filepath.Dir(dest))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "dbip-country-lite.mmdb" {
		t.Fatalf("unexpected files after atomic write: %v", entries)
	}
}
