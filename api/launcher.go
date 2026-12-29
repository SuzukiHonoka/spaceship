package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/dns"
	"github.com/SuzukiHonoka/spaceship/v2/internal/http"
	"github.com/SuzukiHonoka/spaceship/v2/internal/redirect"
	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/socks"
	"github.com/SuzukiHonoka/spaceship/v2/internal/tproxy"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/server"
	"github.com/SuzukiHonoka/spaceship/v2/internal/tun"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/config"
	clientcfg "github.com/SuzukiHonoka/spaceship/v2/pkg/config/client"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/logger"
	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"
)

type Launcher struct {
	sigStop             chan struct{}
	skipInternalLogging bool
	stopOnce            sync.Once

	// runCtx is set for the lifetime of a running client. ServeTUN uses it so
	// an attached device stops when the client context is canceled.
	tunMu        sync.Mutex
	runCtx       context.Context
	blockIPv6DNS bool
	tunEmbedded  bool
	tunSess      *tunSession
	// dnsSplit is the resolver shared by listen_dns and every TUN, including
	// one attached later with ServeTUN. Nil keeps tunnel-only DNS.
	dnsSplit *dns.SplitExchanger
	// fakeHosts are tunnel endpoints that must not receive a virtual address.
	fakeHosts []string
	// listenSplit is the listen_dns resolver; FlushDNS clears its cache too.
	listenSplit *dns.SplitExchanger
	// fakePool is the config-time TUN's FakeIP pool, nil without FakeIP.
	fakePool *dns.Pool

	forceExitTimeout time.Duration
	forceExitMu      sync.Mutex
	forceExitTimer   *time.Timer
	forceExitArmed   bool
	// forceExitHook, when set, replaces os.Exit in tests so disarm races can
	// be asserted without killing the test binary.
	forceExitHook func()

	ready          atomic.Bool
	lifecycleMu    sync.Mutex
	onReady        func()
	onStopping     func()
	livenessProbes []func() bool
}

func NewLauncher() *Launcher {
	return &Launcher{
		sigStop: make(chan struct{}),
	}
}

func (l *Launcher) SkipInternalLogging() {
	l.skipInternalLogging = true
}

// SetOnReady registers a callback invoked once all configured listeners for a
// launch are bound and serving.
func (l *Launcher) SetOnReady(fn func()) {
	l.lifecycleMu.Lock()
	l.onReady = fn
	l.lifecycleMu.Unlock()
}

// SetOnStopping registers a callback invoked when a stop signal arrives.
func (l *Launcher) SetOnStopping(fn func()) {
	l.lifecycleMu.Lock()
	l.onStopping = fn
	l.lifecycleMu.Unlock()
}

// Ready reports whether all configured listeners are currently bound and up.
func (l *Launcher) Ready() bool {
	return l != nil && l.ready.Load()
}

func (l *Launcher) markReady(probes []func() bool) {
	l.lifecycleMu.Lock()
	l.livenessProbes = append([]func() bool(nil), probes...)
	fn := l.onReady
	l.ready.Store(true)
	l.lifecycleMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (l *Launcher) markStopping() {
	l.ready.Store(false)
	l.lifecycleMu.Lock()
	fn := l.onStopping
	l.lifecycleMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (l *Launcher) clearReady() {
	l.ready.Store(false)
	l.lifecycleMu.Lock()
	l.livenessProbes = nil
	l.lifecycleMu.Unlock()
}

// CheckLiveness performs a local-only health check (never touching the remote
// tunnel) suitable for a systemd runtime watchdog. It verifies that the
// launcher's locks and registered listener state locks are not deadlocked.
func (l *Launcher) CheckLiveness(ctx context.Context) error {
	if l == nil {
		return errors.New("launcher is nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		l.tunMu.Lock()
		_ = l.runCtx
		l.tunMu.Unlock()

		l.lifecycleMu.Lock()
		probes := append([]func() bool(nil), l.livenessProbes...)
		isReady := l.ready.Load()
		l.lifecycleMu.Unlock()

		if !isReady {
			done <- errors.New("listeners not ready")
			return
		}
		for _, probe := range probes {
			if probe != nil && !probe() {
				done <- errors.New("listener liveness probe reported unhealthy")
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *Launcher) launchServer(ctx context.Context, cfg *config.MixedConfig) error {
	log.Println("server starting")

	errGroup, ctx := errgroup.WithContext(ctx)

	// create server
	serverOptions := []server.Option{
		server.WithDNSExchangeLimits(cfg.DNSExchange),
		server.WithProxySessionLimits(cfg.ProxySessions),
	}
	if cfg.Fallback != nil {
		serverOptions = append(serverOptions, server.WithFallback(cfg.Fallback))
	}
	if err := finishRuleSetDownloads(ctx); err != nil {
		return err
	}

	s, err := server.NewServer(
		ctx,
		cfg.Users,
		cfg.SSL,
		cfg.DNS,
		serverOptions...,
	)
	if err != nil {
		return fmt.Errorf("create server failed: %w", err)
	}

	rpcLn, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("serve rpc failed: listen at %s error %w", cfg.Listen, err)
	}

	var (
		qs interface {
			Serve(context.Context, net.PacketConn) error
		}
		quicPC net.PacketConn
	)
	if q := cfg.Server.QUIC; q != nil && q.Enabled {
		quicSrv, err := newQUICServer(s, cfg)
		if err != nil {
			_ = rpcLn.Close()
			return fmt.Errorf("create quic server failed: %w", err)
		}
		pc, err := net.ListenPacket("udp", q.Listen)
		if err != nil {
			_ = rpcLn.Close()
			return fmt.Errorf("serve quic failed: quic: listen %s: %w", q.Listen, err)
		}
		qs = quicSrv
		quicPC = pc
	}

	errGroup.Go(func() error {
		if err := s.Serve(rpcLn); err != nil {
			return fmt.Errorf("serve rpc failed: %w", err)
		}
		return nil
	})
	if qs != nil && quicPC != nil {
		errGroup.Go(func() error {
			if err := qs.Serve(ctx, quicPC); err != nil {
				return fmt.Errorf("serve quic failed: %w", err)
			}
			return nil
		})
	}
	errGroup.Go(func() error {
		return l.listenSignal(ctx)
	})

	l.markReady(nil)
	defer l.clearReady()

	err = errGroup.Wait()
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, ErrSignalArrived) {
		return fmt.Errorf("server process error: %w", err)
	}
	return nil
}

func (l *Launcher) launchClient(ctx context.Context, cfg *config.MixedConfig) error {
	log.Println("client starting")

	// Legacy server_addr still requires a top-level uuid. A config that only
	// names outbounds carries a uuid on each outbound instead.
	if cfg.UUID != "" || cfg.ServerAddr != "" || len(cfg.Outbounds) == 0 {
		if _, err := uuid.Parse(cfg.UUID); err != nil {
			return err
		}
	}
	for tag, spec := range cfg.Outbounds {
		if spec == nil {
			continue
		}
		if _, err := uuid.Parse(spec.UUID); err != nil {
			return fmt.Errorf("outbound %q: %w", tag, err)
		}
	}
	if cfg.ListenRedirect != "" && !redirect.Supported() {
		return redirect.ErrUnsupported
	}
	if cfg.ListenTPROXY != "" && !tproxy.Supported() {
		return tproxy.ErrUnsupported
	}
	if cfg.TUN != nil && !tun.Supported() {
		return tun.ErrUnsupported
	}
	// Apply installed the bypass mark; confirm this process can actually set it
	// before any frontend starts. Checking here rather than in Apply keeps
	// config validation privilege-free while still turning a missing
	// CAP_NET_ADMIN into one startup error instead of an EPERM on every dial.
	// Apply already dropped a defaulted mark this process cannot set, so a
	// non-zero mark still installed is a stated requirement: Linux TUN's, an
	// explicit Android TUN mark, or an explicit redirect.bypass_mark. A zero
	// mark is success. Android VpnService TUN uses that to leave SO_MARK off.
	if mark := transport.BypassMark(); mark != 0 {
		if err := transport.VerifyBypassMark(); err != nil {
			return fmt.Errorf("apply outbound socket mark %#x: %w", mark, err)
		}
	}

	// destroy any left connections. Stop probes before the pools: a tick
	// in flight can still finish, but the next one must not outlive Stop.
	defer client.Destroy()
	defer router.SetOutboundGroups(nil)

	// initialize pool. Legacy server_addr stays the "proxy" tag and keeps
	// reading SetUUID on each RPC. Named outbounds capture the uuid from
	// this config. Destroy closes every pool.
	if len(cfg.Outbounds) > 0 || cfg.Transport == clientcfg.TransportQUIC {
		specs := make(map[string]client.OutboundSpec, len(cfg.Outbounds)+1)
		if cfg.ServerAddr != "" {
			specs[client.ProxyPool] = client.OutboundSpec{
				ServerAddr:     cfg.ServerAddr,
				Host:           cfg.Host,
				UUID:           cfg.UUID,
				TLS:            cfg.EnableTLS,
				TLSFingerprint: cfg.TLSFingerprint,
				Mux:            cfg.Mux,
				CAs:            cfg.CAs,
				Policy:         client.GetPoolPolicy(),
				Transport:      cfg.Transport,
				QUIC:           quicOptions(cfg.Client.QUIC),
			}
		}
		for tag, spec := range cfg.Outbounds {
			if spec == nil {
				continue
			}
			policy := client.GetPoolPolicy()
			if spec.Pool != nil {
				policy = client.PoolPolicy{
					DisableDegradationDetection: spec.Pool.DisableDegradationDetection,
					MaxConnAge:                  time.Duration(spec.Pool.MaxConnAge) * time.Second,
					MaxConnBytes:                uint64(max(0, spec.Pool.MaxConnBytesMiB)) * 1024 * 1024, // #nosec G115 -- validated in [0, maxPoolConnBytesMiB]
					DrainTimeout:                time.Duration(spec.Pool.DrainTimeout) * time.Second,
				}
			}
			specs[tag] = client.OutboundSpec{
				ServerAddr:     spec.ServerAddr,
				Host:           spec.Host,
				UUID:           spec.UUID,
				TLS:            spec.EnableTLS,
				TLSFingerprint: spec.TLSFingerprint,
				Mux:            spec.Mux,
				CAs:            cfg.CAs,
				Policy:         policy,
				Transport:      spec.Transport,
				QUIC:           quicOptions(spec.QUIC),
			}
		}
		if err := client.InitOutbounds(specs); err != nil {
			return fmt.Errorf("init client failed: %w", err)
		}
	} else if err := client.Init(cfg.ServerAddr, cfg.Host, cfg.EnableTLS, cfg.Mux, cfg.CAs, cfg.TLSFingerprint); err != nil {
		return fmt.Errorf("init client failed: %w", err)
	}
	// Pools exist now, so a rule set that waited during Apply can download.
	if err := finishRuleSetDownloads(ctx); err != nil {
		return err
	}

	// setup auth if set
	var basicAuth map[string]string
	if len(cfg.BasicAuth) > 0 {
		basicAuth = make(map[string]string, len(cfg.BasicAuth))
		for _, s := range cfg.BasicAuth {
			user, password, ok := strings.Cut(s, ":")
			if !ok {
				return errors.New("basic auth format error")
			}
			basicAuth[user] = password
		}
		log.Printf("basic auth enabled, users count: %d", len(basicAuth))
	}

	errGroup, ctx := errgroup.WithContext(ctx)
	// listen_dns may fall back to DnsResolve. tun.dns_hijack must not: an
	// older server stays SERVFAIL so the wire message, including EDNS, is
	// not silently replaced. Both share one direct resolver so max_in_flight
	// is a single cap. Built before beginRun so ServeTUN cannot see a live
	// client with a nil resolver.
	var listenSplit, tunSplit *dns.SplitExchanger
	if cfg.DNSSplit != nil && cfg.DNSSplit.Enabled {
		timeout := time.Duration(cfg.DNSSplit.TimeoutSeconds) * time.Second
		direct, err := dns.NewDirectExchanger(cfg.DNSSplit.DirectServer, timeout, cfg.DNSSplit.MaxInFlight)
		if err != nil {
			return fmt.Errorf("configure split dns: %w", err)
		}
		base := dns.SplitConfig{
			Direct:     direct,
			BlockRcode: cfg.DNSSplit.BlockRcode,
			CacheSize:  cfg.DNSSplit.CacheSize,
		}
		listenSplit, err = dns.NewSplitExchanger(base)
		if err != nil {
			return fmt.Errorf("configure split dns: %w", err)
		}
		tunCfg := base
		tunCfg.Proxy = dns.NewRPCExchanger()
		tunSplit, err = dns.NewSplitExchanger(tunCfg)
		if err != nil {
			return fmt.Errorf("configure split dns: %w", err)
		}
	}
	// Publish the client before opening TUN. A dynamic attachment has to fail
	// while this launch already owns one, including if that open fails later.
	l.tunMu.Lock()
	l.fakeHosts = fakeIPServerHosts(cfg)
	l.listenSplit = listenSplit
	l.tunMu.Unlock()
	l.beginRun(ctx, cfg.BlockIPv6DNS, cfg.TUN != nil, tunSplit)
	defer l.clearRunState()

	// Bind all configured frontend listeners synchronously before starting any
	// serve loops so a later bind error cleans up cleanly and readiness
	// notifications (systemd READY=1, /api/ready) fire only once every socket
	// is actually bound.
	var (
		pendingClosers []io.Closer
		startFns       []func() error
		livenessProbes []func() bool
	)
	closePending := func() {
		for i := len(pendingClosers) - 1; i >= 0; i-- {
			_ = pendingClosers[i].Close()
		}
		pendingClosers = nil
	}
	defer func() { closePending() }()

	// Create the Linux gVisor TUN frontend before starting the other listeners so
	// a device/configuration failure is atomic from the operator's perspective.
	if cfg.TUN != nil {
		tunConfig, err := tun.FromClientConfig(cfg.TUN, cfg.BlockIPv6DNS)
		if err != nil {
			return fmt.Errorf("configure tun: %w", err)
		}
		tunService, err := tun.New(ctx, tunConfig)
		if err != nil {
			return fmt.Errorf("create tun: %w", err)
		}
		pool, err := installFakeIP(tunService, tunConfig, tunSplit, tunSplit != nil, fakeIPServerHosts(cfg))
		if err != nil {
			_ = tunService.Close()
			return fmt.Errorf("configure fake-ip: %w", err)
		}
		l.tunMu.Lock()
		l.fakePool = pool
		l.tunMu.Unlock()
		defer utils.Close(tunService)

		startFns = append(startFns, func() error {
			if err := tunService.Run(); err != nil {
				return fmt.Errorf("serve tun: %w", err)
			}
			return nil
		})
	}

	// create socks server
	if cfg.ListenSocks != "" {
		socksCfg := &socks.Config{Credentials: basicAuth}
		if cfg.SOCKS != nil {
			socksCfg.MaxConnections = cfg.SOCKS.MaxConnections
			socksCfg.HandshakeTimeout = time.Duration(cfg.SOCKS.HandshakeTimeout) * time.Second
		}
		s := socks.New(ctx, socksCfg)
		ln, err := net.Listen("tcp", cfg.ListenSocks)
		if err != nil {
			return fmt.Errorf("serve socks failed: failed to listen addr [tcp] %s: %w", cfg.ListenSocks, err)
		}
		pendingClosers = append(pendingClosers, ln)

		startFns = append(startFns, func() error {
			if err := s.ServeListener(ln); err != nil {
				return fmt.Errorf("serve socks failed: %w", err)
			}
			return nil
		})
	}

	// create socks server for unix socket
	if cfg.ListenSocksUnix != "" {
		unixAddr := cfg.ListenSocksUnix
		// support Linux abstract namespace (Linux/Android only; Windows
		// filesystem paths like C:\... do not start with '/').
		if (runtime.GOOS == "linux" || runtime.GOOS == "android") && unixAddr[0] != '/' && unixAddr[0] != '\x00' {
			unixAddr = "\x00" + unixAddr
		}
		socksCfg := &socks.Config{Credentials: basicAuth}
		if cfg.SOCKS != nil {
			socksCfg.MaxConnections = cfg.SOCKS.MaxConnections
			socksCfg.HandshakeTimeout = time.Duration(cfg.SOCKS.HandshakeTimeout) * time.Second
		}
		s := socks.New(ctx, socksCfg)
		ln, err := net.Listen("unix", unixAddr)
		if err != nil {
			return fmt.Errorf("serve unix socks failed: failed to listen addr [unix] %s: %w", unixAddr, err)
		}
		pendingClosers = append(pendingClosers, ln)

		startFns = append(startFns, func() error {
			if err := s.ServeListener(ln); err != nil {
				return fmt.Errorf("serve unix socks failed: %w", err)
			}
			return nil
		})
	}

	// create http server
	if cfg.ListenHttp != "" {
		httpCfg := &http.Config{Credentials: basicAuth}
		h := http.New(ctx, httpCfg)
		ln, err := net.Listen("tcp", cfg.ListenHttp)
		if err != nil {
			return fmt.Errorf("serve http failed: %w", err)
		}
		pendingClosers = append(pendingClosers, ln)

		startFns = append(startFns, func() error {
			if err := h.Serve(ln); err != nil {
				return fmt.Errorf("serve http failed: %w", err)
			}
			return nil
		})
	}

	// create Linux TCP transparent redirect server
	if cfg.ListenRedirect != "" {
		redirectCfg := new(redirect.Config)
		if cfg.Redirect != nil {
			redirectCfg.MaxConnections = cfg.Redirect.MaxConnections
		}
		s, err := redirect.New(ctx, redirectCfg)
		if err != nil {
			return fmt.Errorf("configure redirect: %w", err)
		}
		ln, err := net.Listen("tcp", cfg.ListenRedirect)
		if err != nil {
			return fmt.Errorf("serve redirect failed: listen on %s: %w", cfg.ListenRedirect, err)
		}
		pendingClosers = append(pendingClosers, ln)

		startFns = append(startFns, func() error {
			if err := s.Serve(ln); err != nil {
				return fmt.Errorf("serve redirect failed: %w", err)
			}
			return nil
		})
	}

	// create Linux TCP+UDP transparent TPROXY server
	if cfg.ListenTPROXY != "" {
		tproxyCfg, err := tproxy.FromClientConfig(cfg.TPROXY)
		if err != nil {
			return fmt.Errorf("configure tproxy: %w", err)
		}
		s, err := tproxy.New(ctx, &tproxyCfg)
		if err != nil {
			return fmt.Errorf("configure tproxy: %w", err)
		}
		tcpLn, udpConn, err := s.Listen(cfg.ListenTPROXY)
		if err != nil {
			return fmt.Errorf("serve tproxy failed: %w", err)
		}
		if tcpLn != nil {
			pendingClosers = append(pendingClosers, tcpLn)
		}
		if udpConn != nil {
			pendingClosers = append(pendingClosers, udpConn)
		}
		livenessProbes = append(livenessProbes, s.Alive)

		startFns = append(startFns, func() error {
			if err := s.Serve(tcpLn, udpConn); err != nil {
				return fmt.Errorf("serve tproxy failed: %w", err)
			}
			return nil
		})
	}

	// create dns server
	if cfg.ListenDns != "" {
		dnsSrv, err := dns.NewServer(cfg.ListenDns, cfg.BlockIPv6DNS)
		if err != nil {
			return fmt.Errorf("create dns server failed: %w", err)
		}
		if listenSplit != nil {
			dnsSrv.SetExchanger(listenSplit)
		}
		bound, err := dnsSrv.Listen()
		if err != nil {
			return fmt.Errorf("serve dns failed: %w", err)
		}
		pendingClosers = append(pendingClosers, bound)

		startFns = append(startFns, func() error {
			if err := dnsSrv.Serve(ctx, bound); err != nil {
				return fmt.Errorf("serve dns failed: %w", err)
			}
			return nil
		})
	}

	// Hand listener ownership over to the serve goroutines before marking ready.
	pendingClosers = nil
	for _, fn := range startFns {
		errGroup.Go(fn)
	}

	// listen interrupts
	errGroup.Go(func() error {
		return l.listenSignal(ctx)
	})

	l.markReady(livenessProbes)
	defer l.clearReady()

	// blocks main
	err := errGroup.Wait()
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, ErrSignalArrived) {
		return fmt.Errorf("inbound process error: %w", err)
	}
	return nil
}

// finishRuleSetDownloads retries tunnel-backed sets that Apply could not
// fetch. A set that still has no bytes must not be served.
func finishRuleSetDownloads(ctx context.Context) error {
	if err := router.LoadPendingRuleSets(ctx); err != nil {
		log.Printf("rule set download: %v", err)
	}
	if router.RuleSetsPending() {
		return errors.New("rule set download failed and no cache is available")
	}
	return nil
}

func (l *Launcher) Launch(cfg *config.MixedConfig) error {
	if l.skipInternalLogging {
		// override configured mode
		cfg.LogMode = logger.ModeSkip
	}

	// apply config
	if err := cfg.Apply(); err != nil {
		return err
	}

	// main context
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go router.RunRuleSetRefresh(ctx)

	// A watchdog armed by the stop signal must not outlive this call: an
	// embedder keeps running after Launch returns.
	defer l.disarmForceExit()

	// switch role
	switch cfg.Role {
	case config.RoleServer:
		return l.launchServer(ctx, cfg)
	case config.RoleClient:
		return l.launchClient(ctx, cfg)
	default:
		return fmt.Errorf("unrecognized role: %s", cfg.Role)
	}
}
