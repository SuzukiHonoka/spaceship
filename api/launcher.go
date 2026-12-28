package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"runtime"
	"strings"
	"sync"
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
}

func NewLauncher() *Launcher {
	return &Launcher{
		sigStop: make(chan struct{}),
	}
}

func (l *Launcher) SkipInternalLogging() {
	l.skipInternalLogging = true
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

	errGroup.Go(func() error {
		if err := s.ListenAndServe(cfg.Listen); err != nil {
			return fmt.Errorf("serve rpc failed: %w", err)
		}
		return nil
	})
	if q := cfg.Server.QUIC; q != nil && q.Enabled {
		qs, err := newQUICServer(s, cfg)
		if err != nil {
			return fmt.Errorf("create quic server failed: %w", err)
		}
		errGroup.Go(func() error {
			if err := qs.ListenAndServe(ctx, q.Listen); err != nil {
				return fmt.Errorf("serve quic failed: %w", err)
			}
			return nil
		})
	}
	errGroup.Go(func() error {
		return l.listenSignal(ctx)
	})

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
			return fmt.Errorf("configure fake-ip: %w", err)
		}
		l.tunMu.Lock()
		l.fakePool = pool
		l.tunMu.Unlock()
		defer utils.Close(tunService)

		errGroup.Go(func() error {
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

		errGroup.Go(func() error {
			if err := s.ListenAndServe("tcp", cfg.ListenSocks); err != nil {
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

		errGroup.Go(func() error {
			if err := s.ListenAndServe("unix", unixAddr); err != nil {
				return fmt.Errorf("serve unix socks failed: %w", err)
			}
			return nil
		})
	}

	// create http server
	if cfg.ListenHttp != "" {
		httpCfg := &http.Config{Credentials: basicAuth}
		h := http.New(ctx, httpCfg)

		errGroup.Go(func() error {
			if err := h.ListenAndServe("tcp", cfg.ListenHttp); err != nil {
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

		errGroup.Go(func() error {
			if err := s.ListenAndServe(cfg.ListenRedirect); err != nil {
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

		errGroup.Go(func() error {
			if err := s.ListenAndServe(cfg.ListenTPROXY); err != nil {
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

		errGroup.Go(func() error {
			if err := dnsSrv.Start(ctx); err != nil {
				return fmt.Errorf("serve dns failed: %w", err)
			}
			return nil
		})
	}

	// listen interrupts
	errGroup.Go(func() error {
		return l.listenSignal(ctx)
	})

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
