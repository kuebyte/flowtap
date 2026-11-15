package geoip

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

const dbipLiteBaseURL = "https://download.db-ip.com/free"

var fakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")

type Result struct {
	CountryCode string // ISO-2 uppercase e.g. "US", "CN", or "LOCAL", "LAN", "FAKEIP", ""
	City        string
}

type DB struct {
	mu     sync.RWMutex
	reader *maxminddb.Reader
}

type mmdbRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	RegisteredCountry struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"registered_country"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
}

// Open opens an .mmdb file (DB-IP Country Lite or MaxMind GeoLite2-Country/City).
// If path is empty or file does not exist, returns a valid fallback DB (nil reader)
// with error=os.ErrNotExist so callers can still classify reserved ranges cleanly.
func Open(path string) (*DB, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return &DB{}, os.ErrNotExist
	}
	path = expandHome(path)

	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &DB{}, os.ErrNotExist
		}
		return &DB{}, fmt.Errorf("stat geoip db %q: %w", path, err)
	}

	r, err := maxminddb.Open(path)
	if err != nil {
		return &DB{}, fmt.Errorf("open geoip db %q: %w", path, err)
	}
	return &DB{reader: r}, nil
}

func (d *DB) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.reader == nil {
		return nil
	}
	err := d.reader.Close()
	d.reader = nil
	return err
}

func (d *DB) HasDatabase() bool {
	if d == nil {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.reader != nil
}

func (d *DB) Lookup(ip netip.Addr) Result {
	if !ip.IsValid() {
		return Result{}
	}
	ip = ip.Unmap()

	// Classify reserved ranges before querying MMDB.
	if ip.IsLoopback() || ip.IsUnspecified() {
		return Result{CountryCode: "LOCAL"}
	}
	if fakeIPPrefix.Contains(ip) {
		return Result{CountryCode: "FAKEIP"}
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return Result{CountryCode: "LAN"}
	}

	if d == nil {
		return Result{}
	}

	d.mu.RLock()
	r := d.reader
	if r == nil {
		d.mu.RUnlock()
		return Result{}
	}

	var rec mmdbRecord
	err := r.Lookup(net.IP(ip.AsSlice()), &rec)
	d.mu.RUnlock()
	if err != nil {
		return Result{}
	}

	cc := strings.TrimSpace(rec.Country.ISOCode)
	if cc == "" {
		cc = strings.TrimSpace(rec.RegisteredCountry.ISOCode)
	}
	cc = strings.ToUpper(cc)

	city := ""
	if rec.City.Names != nil {
		city = strings.TrimSpace(rec.City.Names["en"])
	}
	return Result{
		CountryCode: cc,
		City:        city,
	}
}

// DownloadDBIPLite downloads the free DB-IP Country Lite .mmdb.gz
// (trying current UTC month, then previous month) and decompresses atomically to destPath.
func DownloadDBIPLite(ctx context.Context, destPath string) error {
	client := &http.Client{Timeout: 60 * time.Second}
	return downloadDBIPLite(ctx, client, dbipLiteBaseURL, time.Now().UTC(), destPath)
}

func downloadDBIPLite(ctx context.Context, client *http.Client, baseURL string, now time.Time, destPath string) error {
	destPath = expandHome(strings.TrimSpace(destPath))
	if destPath == "" {
		return errors.New("destination path is empty")
	}

	utc := now.UTC()
	firstOfMonth := time.Date(utc.Year(), utc.Month(), 1, 0, 0, 0, 0, time.UTC)
	months := []string{
		firstOfMonth.Format("2006-01"),
		firstOfMonth.AddDate(0, -1, 0).Format("2006-01"),
	}

	baseURL = strings.TrimRight(baseURL, "/")
	var lastErr error
	for _, ym := range months {
		url := fmt.Sprintf("%s/dbip-country-lite-%s.mmdb.gz", baseURL, ym)
		err := downloadAndDecompress(ctx, client, url, destPath)
		if err == nil {
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return fmt.Errorf("download DB-IP Country Lite failed: %w", lastErr)
}

func downloadAndDecompress(ctx context.Context, client *http.Client, url, destPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("build request for %s: %w", url, err)
	}
	req.Header.Set("User-Agent", "flowtapd/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: unexpected HTTP status %d", url, resp.StatusCode)
	}

	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return fmt.Errorf("open gzip stream from %s: %w", url, err)
	}
	defer gz.Close()

	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create geoip directory %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".dbip-*.mmdb.tmp")
	if err != nil {
		return fmt.Errorf("create temp geoip file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	n, err := io.Copy(tmp, gz)
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("decompress %s: %w", url, err)
	}
	if n == 0 {
		_ = tmp.Close()
		return fmt.Errorf("decompressed geoip file from %s is empty", url)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp geoip file: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp geoip file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp geoip file: %w", err)
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		return fmt.Errorf("rename geoip file into place: %w", err)
	}
	cleanup = false
	return nil
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return p
		}
		if p == "~" {
			return home
		}
		return filepath.Join(home, p[2:])
	}
	return p
}
