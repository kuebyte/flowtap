package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/kouxh/flowtap/core/internal/audit"
	"github.com/kouxh/flowtap/core/internal/capture"
	"github.com/kouxh/flowtap/core/internal/config"
	"github.com/kouxh/flowtap/core/internal/geoip"
	"github.com/kouxh/flowtap/core/internal/guard"
	"github.com/kouxh/flowtap/core/internal/ipc"
	"github.com/kouxh/flowtap/core/internal/probe"
	"github.com/kouxh/flowtap/core/internal/proc"
	"github.com/kouxh/flowtap/core/internal/rules"
	"github.com/kouxh/flowtap/core/internal/sniffer"
)

const version = "0.2.0-phase2"

func main() {
	// Support invoking via symlink `flowtap-lock <cmd> [args...]` directly!
	if filepath.Base(os.Args[0]) == "flowtap-lock" {
		runLock(os.Args[1:])
		return
	}

	log.SetFlags(log.Ltime | log.Lmsgprefix)
	log.SetPrefix("[flowtapd] ")

	if len(os.Args) < 2 {
		runDaemon(os.Args[1:])
		return
	}

	switch os.Args[1] {
	case "run":
		runDaemon(os.Args[2:])
	case "lock":
		runLock(os.Args[2:])
	case "probe":
		runProbe(os.Args[2:])
	case "geoip-update":
		runGeoIPUpdate(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println("flowtapd", version)
	default:
		fmt.Fprintf(os.Stderr, "Usage: flowtapd <run|lock|probe|geoip-update|version> [flags]\n")
		os.Exit(2)
	}
}

type daemonApp struct {
	cfgPath      string
	cfgMu        sync.RWMutex
	cfg          config.Config
	auditEngine  *audit.Engine
	rulesEngine  *rules.Engine
	probeMgr     *probe.Manager
	guardGateway *guard.Gateway
	geoDB        *geoip.DB
	cancelFn     context.CancelFunc
	captureErrMu sync.RWMutex
	captureErr   string
}

func (d *daemonApp) setCaptureErr(errMsg string) {
	d.captureErrMu.Lock()
	d.captureErr = errMsg
	d.captureErrMu.Unlock()
}

func (d *daemonApp) statusPayload() ipc.StatusPayload {
	d.captureErrMu.RLock()
	capErr := d.captureErr
	d.captureErrMu.RUnlock()

	var guardSt guard.Status
	if d.guardGateway != nil {
		guardSt = d.guardGateway.Status()
	}

	return ipc.StatusPayload{
		Monitoring:   d.auditEngine.IsMonitoring(),
		GeoIPReady:   d.geoDB != nil && d.geoDB.HasDatabase(),
		CaptureError: capErr,
		Probe:        d.probeMgr.Snapshot(),
		Guard:        guardSt,
	}
}

func (d *daemonApp) Snapshot() (ipc.StatusPayload, []audit.FlowRecord, []config.AIProvider, []config.DomainRule) {
	providers, ignored := d.rulesEngine.SnapshotProviders()
	return d.statusPayload(), d.auditEngine.SnapshotFlows(), providers, ignored
}

func (d *daemonApp) SetMonitoring(enabled bool) {
	d.auditEngine.SetMonitoring(enabled)
}

func (d *daemonApp) ProbeNow(ctx context.Context) ipc.StatusPayload {
	snap := d.probeMgr.ProbeNow(ctx)
	d.auditEngine.BackfillPendingExits(snap)
	return d.statusPayload()
}

func (d *daemonApp) UpdateProviders(providers []config.AIProvider, ignoredDomains []config.DomainRule) error {
	cleanProvs := config.NormalizeProviders(providers)
	d.auditEngine.UpdateProviders(cleanProvs, ignoredDomains)
	if d.guardGateway != nil {
		d.guardGateway.NotifyProvidersUpdated()
	}
	d.cfgMu.Lock()
	d.cfg.Providers = cleanProvs
	d.cfg.IgnoredDomains = ignoredDomains
	cfgCopy := d.cfg
	d.cfgMu.Unlock()

	if d.cfgPath != "" {
		return config.Save(d.cfgPath, cfgCopy)
	}
	return nil
}

func (d *daemonApp) UpdateGuard(guardCfg config.GuardConfig) error {
	config.NormalizeGuardConfig(&guardCfg)
	if d.probeMgr != nil {
		d.probeMgr.SetIgnoredProxyPort(uint16(guardCfg.ListenPort))
	}
	if err := d.guardGateway.ApplyConfig(guardCfg); err != nil {
		return err
	}
	d.cfgMu.Lock()
	d.cfg.Guard = guardCfg
	cfgCopy := d.cfg
	d.cfgMu.Unlock()

	log.Printf("guard config updated: enabled=%v listen=127.0.0.1:%d upstream=%q fallback=%q countries=%v sysProxy=%v onlyAllowed=%v",
		guardCfg.Enabled, guardCfg.ListenPort, guardCfg.UpstreamAddr, guardCfg.FallbackProxy, guardCfg.AllowedCountries, guardCfg.SystemProxy, guardCfg.OnlyAllowedHosts)

	if d.cfgPath != "" {
		return config.Save(d.cfgPath, cfgCopy)
	}
	return nil
}

func (d *daemonApp) ProbeGuard(ctx context.Context) ipc.StatusPayload {
	if d.guardGateway != nil {
		d.guardGateway.ProbeUpstream(ctx)
		if p := d.guardGateway.ListenPort(); p > 0 {
			d.auditEngine.BackfillGuardExits(p, d.guardGateway.ExitForProvider)
		}
	}
	return d.statusPayload()
}

func (d *daemonApp) ClearFlows() {
	d.auditEngine.ClearFlows()
}

func (d *daemonApp) RequestRestart() {
	log.Println("restart requested via IPC; exiting cleanly for launchd respawn")
	time.Sleep(50 * time.Millisecond)
	if d.cancelFn != nil {
		d.cancelFn()
	}
}

func runDaemon(args []string) {
	// Ignore SIGHUP so detached launch from GUI osascript / terminal survives shell exit.
	signal.Ignore(syscall.SIGHUP)

	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath(), "path to config.yaml")
	sockFlag := fs.String("socket", "", "override Unix socket path")
	ifaceFlag := fs.String("interface", "", "override pktap interface spec (default pktap,all)")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("load config %s: %v", *cfgPath, err)
	}
	if *sockFlag != "" {
		cfg.SocketPath = *sockFlag
	}
	if *ifaceFlag != "" {
		cfg.InterfaceSpec = *ifaceFlag
	}
	// Persist initial default config on first launch so user can inspect/edit it
	if _, statErr := os.Stat(*cfgPath); errors.Is(statErr, os.ErrNotExist) {
		_ = config.Save(*cfgPath, cfg)
	}

	geoPath := cfg.GeoIPPath
	if _, err := os.Stat(geoPath); errors.Is(err, os.ErrNotExist) {
		if exe, exeErr := os.Executable(); exeErr == nil {
			bundledGeo := filepath.Join(filepath.Dir(exe), "..", "Resources", "geoip.mmdb")
			if _, bErr := os.Stat(bundledGeo); bErr == nil {
				geoPath = bundledGeo
			}
		}
	}
	geoDB, geoErr := geoip.Open(geoPath)
	if geoErr != nil {
		log.Printf("GeoIP database not loaded (%v) — run 'flowtapd geoip-update' to download free DB-IP Lite", geoErr)
	} else {
		defer geoDB.Close()
		log.Printf("GeoIP database loaded: %s", geoPath)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	procResolver := proc.NewResolver(30 * time.Second)
	dnsCache := sniffer.NewDNSCache(4096, 5*time.Minute)
	rulesEngine := rules.NewProviderEngine(cfg.Providers, cfg.IgnoredDomains)
	probeMgr := probe.NewManager(cfg.LocalProxyAddr, cfg.ClashAPIAddr, cfg.ClashAPISecret)
	probeMgr.SetIgnoredProxyPort(uint16(cfg.Guard.ListenPort))

	app := &daemonApp{
		cfgPath:     *cfgPath,
		cfg:         cfg,
		rulesEngine: rulesEngine,
		probeMgr:    probeMgr,
		geoDB:       geoDB,
		cancelFn:    stop,
	}

	var ipcSrv *ipc.Server
	var auditEngine *audit.Engine
	var guardGateway *guard.Gateway

	guardGateway = guard.NewGateway(cfg.Guard, rulesEngine, func(st guard.Status) {
		if auditEngine != nil && st.Listening {
			if p := guardGateway.ListenPort(); p > 0 {
				if auditEngine.BackfillGuardExits(p, guardGateway.ExitForProvider) && ipcSrv != nil {
					ipcSrv.BroadcastSnapshot()
					return
				}
			}
		}
		if ipcSrv != nil {
			ipcSrv.BroadcastStatus(app.statusPayload())
		}
	})
	if geoDB != nil {
		guardGateway.SetCountryLookup(func(ip string) string {
			addr, err := netip.ParseAddr(ip)
			if err != nil {
				return ""
			}
			return geoDB.Lookup(addr).CountryCode
		})
	}
	app.guardGateway = guardGateway

	auditEngine = audit.NewEngine(
		procResolver,
		dnsCache,
		rulesEngine,
		geoDB,
		probeMgr,
		cfg.LocalProxyAddr,
		func(flow audit.FlowRecord) {
			if ipcSrv != nil {
				ipcSrv.BroadcastFlow(flow)
			}
		},
	)
	auditEngine.SetGuardExitProvider(guardGateway.ListenPort, guardGateway.ExitForProvider)
	app.auditEngine = auditEngine

	if err := guardGateway.Start(ctx); err != nil {
		log.Printf("guard gateway start warning: %v", err)
	} else if cfg.Guard.Enabled {
		log.Printf("guard gateway listening on 127.0.0.1:%d -> upstream %q", cfg.Guard.ListenPort, cfg.Guard.UpstreamAddr)
	}

	ipcSrv = ipc.NewServer(cfg.SocketPath, app)
	if err := ipcSrv.Start(ctx); err != nil {
		log.Fatalf("start IPC server at %s: %v", cfg.SocketPath, err)
	}
	defer ipcSrv.Close()
	log.Printf("IPC listening on unix://%s", cfg.SocketPath)

	// Start background egress IP probing + Clash /connections sync
	interval := time.Duration(cfg.ProbeIntervalSeconds) * time.Second
	if interval < 15*time.Second {
		interval = 60 * time.Second
	}
	probeMgr.StartBackground(ctx, interval, func(snap probe.Snapshot) {
		log.Printf("probe updated: tun=%s(%s %dms) proxy=%s(%s) direct=%s(%s) sysProxy=%v clash=%v",
			snap.TUNExit.IP, snap.TUNExit.CountryCode, snap.TUNExit.LatencyMs,
			snap.ProxyExit.IP, snap.ProxyExit.CountryCode,
			snap.DirectExit.IP, snap.DirectExit.CountryCode,
			snap.SystemProxyEnabled, snap.ClashActive)
		if auditEngine.BackfillPendingExits(snap) {
			ipcSrv.BroadcastSnapshot()
		} else {
			ipcSrv.BroadcastStatus(app.statusPayload())
		}
	})

	// Start macOS pktap read-only capture (requires root/sudo)
	cap, err := capture.NewPKTAPCapturer(cfg.InterfaceSpec)
	if err != nil {
		msg := fmt.Sprintf("pktap 启动失败（需要 root 权限）: %v", err)
		log.Println(msg)
		app.setCaptureErr(msg)
		ipcSrv.BroadcastStatus(app.statusPayload())
		<-ctx.Done()
		return
	}
	defer cap.Close()
	log.Printf("pktap read-only capture active on %q", cfg.InterfaceSpec)

	if err := cap.Run(ctx, auditEngine.HandlePacket); err != nil && ctx.Err() == nil {
		msg := fmt.Sprintf("pktap capture stopped: %v", err)
		log.Println(msg)
		app.setCaptureErr(msg)
		ipcSrv.BroadcastStatus(app.statusPayload())
	}
	log.Println("flowtapd stopped cleanly")
}

func runLock(args []string) {
	fs := flag.NewFlagSet("flowtap-lock", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath(), "path to config.yaml")
	portFlag := fs.Int("port", 0, "FlowTap Guard Gateway local port (defaults to config guard.listen_port)")
	noCheck := fs.Bool("no-check", false, "skip checking whether Guard Gateway is listening before exec")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: flowtap-lock [-port 18900] [-no-check] <command> [args...]\n")
		fmt.Fprintf(os.Stderr, "Example: flowtap-lock claude\n")
	}
	_ = fs.Parse(args)

	cmdArgs := fs.Args()
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}
	if len(cmdArgs) == 0 {
		fs.Usage()
		os.Exit(2)
	}

	port := *portFlag
	if port <= 0 {
		cfg, err := config.Load(*cfgPath)
		if err == nil && cfg.Guard.ListenPort > 0 {
			port = cfg.Guard.ListenPort
		} else {
			port = config.DefaultGuardListenPort
		}
	}

	if err := guard.ExecLocked(port, *noCheck, cmdArgs); err != nil {
		fmt.Fprintf(os.Stderr, "[flowtap-lock] %v\n", err)
		os.Exit(1)
	}
}

func runProbe(args []string) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	proxyAddr := fs.String("proxy", "", "local proxy address (auto-detect if empty)")
	clashAddr := fs.String("clash-api", "", "Clash controller URL (auto-detect if empty)")
	clashSecret := fs.String("clash-secret", "", "Clash API secret")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	mgr := probe.NewManager(*proxyAddr, *clashAddr, *clashSecret)
	snap := mgr.ProbeNow(ctx)
	out, _ := json.MarshalIndent(snap, "", "  ")
	fmt.Println(string(out))
}

func runGeoIPUpdate(args []string) {
	fs := flag.NewFlagSet("geoip-update", flag.ExitOnError)
	outPath := fs.String("output", config.Default().GeoIPPath, "destination .mmdb path")
	_ = fs.Parse(args)

	dest := *outPath
	if !filepath.IsAbs(dest) {
		if abs, err := filepath.Abs(dest); err == nil {
			dest = abs
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	log.Printf("downloading DB-IP Country Lite to %s ...", dest)
	if err := geoip.DownloadDBIPLite(ctx, dest); err != nil {
		log.Fatalf("download failed: %v", err)
	}
	log.Printf("GeoIP database updated: %s", dest)
}
