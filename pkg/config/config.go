package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/redirect"
	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/socks"
	"github.com/SuzukiHonoka/spaceship/v2/internal/tproxy"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/forward"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	rpcClient "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	"github.com/SuzukiHonoka/spaceship/v2/internal/tun"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/config/client"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/config/server"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/dns"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/logger"
	"golang.org/x/net/proxy"
)

// MixedConfig is a server/client mixed config, along with general config.
type MixedConfig struct {
	// Role is an identifier for distinguish the role in spaceship since the server/client are not seperated.
	// supported roles: "server", "client"
	Role `json:"role"`
	// DNS is used for set up the custom dns as an upstream of global resolver.
	DNS *dns.DNS `json:"dns,omitempty"`
	// CAs is used for append the custom CA to the system cert pool.
	CAs []string `json:"cas,omitempty"`
	// LogMode is used for set up specific log mod, defaults to stdout.
	LogMode logger.Mode `json:"log,omitempty"`

	*client.Client
	*server.Server

	decodedFromJSON bool
	idleTimeoutSet  bool
	// redirectMarkRequired records that the outbound mark was configured
	// explicitly rather than defaulted, so startup treats an unusable mark as a
	// failure instead of degrading to unmarked egress.
	redirectMarkRequired bool
	// tproxyMarkRequired records that tproxy.bypass_mark was configured
	// explicitly to a non-zero value rather than defaulted.
	tproxyMarkRequired bool
	// tunMarkRequired records that this TUN configuration needs the outbound
	// mark. Linux TUN always does. Android TUN does only for an explicit
	// non-zero mark.
	tunMarkRequired bool
}

// BypassMarkRequired reports whether the applied configuration treats the
// outbound socket mark as a hard requirement. Linux TUN always does, because
// policy routing would otherwise recapture its egress. Android TUN requires
// the mark only when it is explicitly non-zero. An explicitly configured
// redirect or tproxy mark is also a stated requirement; a mark that was merely
// defaulted may be dropped with a warning instead.
func (c *MixedConfig) BypassMarkRequired() bool {
	if c == nil {
		return false
	}
	return c.redirectMarkRequired || c.tproxyMarkRequired || c.tunMarkRequired
}

const (
	maxIdleTimeoutSeconds = int64(1<<63-1) / int64(time.Second)
	maxPoolConnBytesMiB   = int64(1<<63-1) / (1024 * 1024)
)

func validateRuleSetOutbounds(specs []router.RuleSetSpec, serverAddr string, out *client.NormalizedOutbounds) error {
	allowed := map[string]struct{}{string(router.EgressDirect): {}}
	if serverAddr != "" {
		allowed[string(router.EgressProxy)] = struct{}{}
	}
	if out != nil {
		for tag := range out.Outbounds {
			allowed[tag] = struct{}{}
		}
		for tag := range out.Groups {
			allowed[tag] = struct{}{}
		}
	}
	for _, spec := range specs {
		tag := spec.DownloadOutbound
		if tag == "" {
			continue
		}
		if _, ok := allowed[tag]; !ok {
			return fmt.Errorf("rule set %q download_outbound %q is not declared", spec.Name, tag)
		}
	}
	return nil
}

func validatePoolLimits(prefix string, p *client.Pool) error {
	if p == nil {
		return nil
	}
	if p.MaxConnAge < 0 || int64(p.MaxConnAge) > maxIdleTimeoutSeconds {
		return fmt.Errorf("%smax_conn_age is out of range: %d", prefix, p.MaxConnAge)
	}
	if p.MaxConnBytesMiB < 0 || int64(p.MaxConnBytesMiB) > maxPoolConnBytesMiB {
		return fmt.Errorf("%smax_conn_bytes_mib is out of range: %d", prefix, p.MaxConnBytesMiB)
	}
	if p.DrainTimeout < 0 || int64(p.DrainTimeout) > maxIdleTimeoutSeconds {
		return fmt.Errorf("%sdrain_timeout is out of range: %d", prefix, p.DrainTimeout)
	}
	return nil
}

// Apply mutates process-wide policy. Serialize writers, including rollback.
var applyMu sync.Mutex

func newMixedConfig() *MixedConfig {
	return &MixedConfig{
		Client: &client.Client{},
		Server: &server.Server{},
	}
}

func (c *MixedConfig) ensureEmbeddedConfigs() {
	if c.Client == nil {
		c.Client = &client.Client{}
	}
	if c.Server == nil {
		c.Server = &server.Server{}
	}
}

// UnmarshalJSON records whether idle_timeout was explicitly provided while
// preserving Client.IdleTimeout as an int for Go API compatibility.
func (c *MixedConfig) UnmarshalJSON(data []byte) error {
	type mixedConfigJSON MixedConfig
	defaults := newMixedConfig()
	*c = *defaults
	if err := json.Unmarshal(data, (*mixedConfigJSON)(c)); err != nil {
		return err
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	// Client and Server both name their section "quic". encoding/json drops
	// a key that two embedded structs share, so decode it for the role.
	if raw, ok := fields["quic"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		if err := c.decodeQUIC(raw); err != nil {
			return err
		}
	}
	raw, present := fields["idle_timeout"]
	c.decodedFromJSON = true
	c.idleTimeoutSet = present && !bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
	return nil
}

func (c *MixedConfig) decodeQUIC(raw json.RawMessage) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	switch c.Role {
	case RoleServer:
		var q server.QUIC
		if err := dec.Decode(&q); err != nil {
			return fmt.Errorf("quic (server): %w", err)
		}
		c.Server.QUIC = &q
	case RoleClient:
		var q client.QUIC
		if err := dec.Decode(&q); err != nil {
			return fmt.Errorf("quic (client): %w", err)
		}
		c.Client.QUIC = &q
	default:
		return fmt.Errorf("quic requires role %q or %q", RoleServer, RoleClient)
	}
	return nil
}

// NewFromConfigFile loads the config from the file in the specific path.
func NewFromConfigFile(path string) (*MixedConfig, error) {
	// Clean the path to remove any directory traversal attempts
	cleanPath := filepath.Clean(path)

	// Read the config file
	f, err := os.Open(cleanPath)
	if err != nil {
		return nil, err
	}
	defer utils.Close(f)

	config := newMixedConfig()
	if err = json.NewDecoder(f).Decode(config); err != nil {
		return nil, err
	}
	return config, nil
}

// NewFromString loads the config from raw config string in JSON format (stick to the config structure).
func NewFromString(c string) (*MixedConfig, error) {
	config := newMixedConfig()
	if err := json.Unmarshal([]byte(c), config); err != nil {
		return nil, err
	}
	return config, nil
}

// Apply applies the MixedConfig
func (c *MixedConfig) Apply() error {
	applyMu.Lock()
	defer applyMu.Unlock()
	c.ensureEmbeddedConfigs()
	if c.SOCKS != nil {
		if c.SOCKS.MaxConnections < 0 || c.SOCKS.MaxConnections > 1<<16 {
			return errors.New("socks.max_connections must be between 0 and 65536")
		}
		if c.SOCKS.HandshakeTimeout < 0 || int64(c.SOCKS.HandshakeTimeout) > maxIdleTimeoutSeconds {
			return errors.New("socks.handshake_timeout is out of range")
		}
	}

	// role check
	if c.Role != RoleClient && c.Role != RoleServer {
		return fmt.Errorf("invalid role: %s", c.Role)
	}
	// Validate before any process-wide update. A bad dns_split or fallback must
	// leave both the previous process policy and this config value untouched.
	var normalizedDNSSplit *client.DNSSplit
	if c.DNSSplit != nil {
		if c.Role != RoleClient {
			return errors.New("dns_split is only valid for the client role")
		}
		normalized, err := client.NormalizeDNSSplit(c.DNSSplit)
		if err != nil {
			return err
		}
		normalizedDNSSplit = normalized
	}
	var normalizedFallback *server.Fallback
	var normalizedOutbounds *client.NormalizedOutbounds
	if c.Fallback != nil {
		if c.Role != RoleServer {
			return errors.New("fallback is only valid for the server role")
		}
		if c.SSL == nil {
			return errors.New("fallback requires ssl")
		}
		normalized, err := server.NormalizeFallback(c.Fallback)
		if err != nil {
			return err
		}
		normalizedFallback = normalized
	}
	if c.Role != RoleClient && (len(c.Outbounds) > 0 || len(c.OutboundGroups) > 0 || c.DefaultOutbound != "") {
		return errors.New("outbounds are only valid for the client role")
	}
	if c.Role == RoleClient {
		destinations := make([]string, 0, len(c.Routes))
		for _, route := range c.Routes {
			if route == nil {
				continue
			}
			destinations = append(destinations, string(route.Destination))
		}
		normalized, err := client.NormalizeOutbounds(c.Outbounds, c.OutboundGroups, c.DefaultOutbound, c.ServerAddr, destinations)
		if err != nil {
			return err
		}
		if normalized != nil {
			for tag, spec := range normalized.Outbounds {
				if spec.TLSFingerprint != "" {
					if err := rpcClient.ValidateTLSFingerprint(spec.TLSFingerprint); err != nil {
						return fmt.Errorf("outbound %q: %w", tag, err)
					}
				}
				if err := validatePoolLimits(fmt.Sprintf("outbound %q pool.", tag), spec.Pool); err != nil {
					return err
				}
			}
			normalizedOutbounds = normalized
		}
	}
	transportPlan, err := c.normalizeTransports(normalizedOutbounds)
	if err != nil {
		return err
	}
	if c.FlowTracker != nil && c.Role != RoleClient {
		return errors.New("flow_tracker is only valid for the client role")
	}
	flowTracker, err := client.NormalizeFlowTracker(c.FlowTracker)
	if err != nil {
		return err
	}

	var normalizedDNSExchange *server.DNSExchange
	if c.DNSExchange != nil {
		if c.Role != RoleServer {
			return errors.New("dns_exchange is only valid for the server role")
		}
		normalized, err := server.NormalizeDNSExchange(c.DNSExchange)
		if err != nil {
			return err
		}
		normalizedDNSExchange = &normalized
	}

	var normalizedProxySessions *server.ProxySessions
	if c.ProxySessions != nil {
		if c.Role != RoleServer {
			return errors.New("proxy_sessions is only valid for the server role")
		}
		normalized, err := server.NormalizeProxySessions(c.ProxySessions)
		if err != nil {
			return err
		}
		normalizedProxySessions = &normalized
	}

	var tunConfig *tun.Config
	effectiveMux := c.Mux
	tunDNSHijackDisabled := false
	if c.TUN != nil {
		if c.Role != RoleClient {
			return errors.New("tun is only valid for the client role")
		}
		if !tun.Supported() {
			return tun.ErrUnsupported
		}
		normalized, err := tun.FromClientConfig(c.TUN, c.BlockIPv6DNS)
		if err != nil {
			return err
		}
		tunConfig = &normalized
		tunDNSHijackDisabled = !normalized.DNS.Enabled
		requiredMux, err := tun.RequiredRPCPoolSize(normalized, rpc.MaxConcurrentStreams)
		if err != nil {
			return err
		}
		// A QUIC outbound keeps one connection that multiplexes every
		// session as a stream, so the gRPC pool size does not apply to it.
		switch {
		case c.Transport == client.TransportQUIC:
		case effectiveMux == 0:
			effectiveMux = requiredMux
		case effectiveMux < requiredMux:
			return fmt.Errorf(
				"mux %d is too small for tun capacity; need at least %d",
				effectiveMux,
				requiredMux,
			)
		}
		if normalizedOutbounds != nil {
			for tag, spec := range normalizedOutbounds.Outbounds {
				if spec == nil || spec.Transport == client.TransportQUIC {
					continue
				}
				if spec.Mux == 0 {
					spec.Mux = requiredMux
					continue
				}
				if spec.Mux < requiredMux {
					return fmt.Errorf(
						"outbound %q mux %d is too small for tun capacity; need at least %d",
						tag, spec.Mux, requiredMux,
					)
				}
			}
		}
	}

	applyIdleTimeout := !c.decodedFromJSON || c.idleTimeoutSet
	idleTimeoutSeconds := int64(c.IdleTimeout)
	if applyIdleTimeout {
		if idleTimeoutSeconds < 0 {
			return fmt.Errorf("idle_timeout must be non-negative: %d", c.IdleTimeout)
		}
		if idleTimeoutSeconds > maxIdleTimeoutSeconds {
			return fmt.Errorf("idle_timeout exceeds maximum duration: %d", c.IdleTimeout)
		}
	}
	// Role-check the redirect listener for the same reason as tun above: its
	// bypass mark is process-global, so a server config that merely carries the
	// setting would otherwise mark all server egress for a listener that
	// launchServer never starts.
	if c.ListenRedirect != "" && c.Role != RoleClient {
		return errors.New("listen_redirect is only valid for the client role")
	}
	// A REDIRECT listener defaults to marking Spaceship's own egress: recursive
	// self-capture is the most damaging way to misconfigure it, so protection is
	// on unless the operator disables it explicitly with bypass_mark 0.
	var redirectBypassMark uint32
	redirectMarkRequired := false
	// Explicitness decides who wins against TUN: a stated value must be honoured
	// or reported, while a merely defaulted one yields to TUN's authoritative
	// mark instead of contradicting a setting the operator never wrote.
	redirectMarkExplicit := false
	if c.Redirect != nil {
		// Settings that silently do nothing are a configuration trap: reject the
		// section outright rather than let bypass_mark or max_connections look
		// applied while no listener exists to use them.
		if c.ListenRedirect == "" {
			return errors.New("redirect requires listen_redirect")
		}
		if err := redirect.ValidateMaxConnections(c.Redirect.MaxConnections); err != nil {
			return err
		}
		if c.Redirect.BypassMark != nil {
			redirectBypassMark = *c.Redirect.BypassMark
			redirectMarkExplicit = true
			redirectMarkRequired = redirectBypassMark != 0
		}
	}
	// Mirror TUN: refuse an unsupported listener before installing process-wide
	// socket policy. Otherwise Apply can leave an explicit bypass_mark that
	// every dialer rejects on this platform, and Launch's ErrUnsupported path
	// used to return before VerifyBypassMark cleared it.
	if c.ListenRedirect != "" && !redirect.Supported() {
		return redirect.ErrUnsupported
	}
	if c.ListenRedirect != "" && !redirectMarkExplicit {
		// Default the mark only where the listener can actually run.
		redirectBypassMark = transport.DefaultBypassMark
	}

	// Role-check and validate the TPROXY listener identically to redirect: its
	// bypass mark is process-global, so a server config or an inert tproxy
	// section without listen_tproxy must be rejected before mutating globals.
	if c.ListenTPROXY != "" && c.Role != RoleClient {
		return errors.New("listen_tproxy is only valid for the client role")
	}
	var tproxyBypassMark uint32
	tproxyMarkRequired := false
	tproxyMarkExplicit := false
	if c.TPROXY != nil {
		if c.ListenTPROXY == "" {
			return errors.New("tproxy requires listen_tproxy")
		}
		if _, err := tproxy.FromClientConfig(c.TPROXY); err != nil {
			return err
		}
		if c.TPROXY.BypassMark != nil {
			tproxyBypassMark = *c.TPROXY.BypassMark
			tproxyMarkExplicit = true
			tproxyMarkRequired = tproxyBypassMark != 0
		}
	}
	if c.ListenTPROXY != "" && !tproxy.Supported() {
		return tproxy.ErrUnsupported
	}
	if c.ListenTPROXY != "" && !tproxyMarkExplicit {
		tproxyBypassMark = transport.DefaultBypassMark
	}

	c.redirectMarkRequired = redirectMarkRequired
	c.tproxyMarkRequired = tproxyMarkRequired
	c.tunMarkRequired = tunConfig != nil && tunConfig.BypassMarkRequired

	// log mode
	c.LogMode.Set()

	// Warn about capture-rule configurations whose failure mode is a silent
	// black hole rather than a startup error. Both are legitimate when the
	// operator has arranged the matching exclusion, so neither is rejected.
	if tunDNSHijackDisabled {
		// Port 53 is still forwarded, just not by the Spaceship DNS RPC.
		// Other UDP is forwarded either way, so the warning must not claim
		// that leaving the flag off disables UDP.
		log.Println(
			"tun: WARNING dns_hijack is disabled, so port 53 is an ordinary UDP flow " +
				"rather than the Spaceship DNS resolver. Enable tun.dns_hijack to answer " +
				"those queries through the authenticated DNS RPC",
		)
	}
	if c.ListenRedirect != "" && tunConfig == nil && redirectBypassMark == 0 && !tproxyMarkRequired {
		log.Println(
			"redirect: WARNING redirect.bypass_mark is disabled; an OUTPUT-chain REDIRECT " +
				"rule must exempt Spaceship's own egress by another means, such as " +
				"-m owner --uid-owner, or the listener will recursively capture it and " +
				"exhaust redirect.max_connections",
		)
	}
	if c.ListenTPROXY != "" && tunConfig == nil && tproxyBypassMark == 0 && !redirectMarkRequired {
		log.Println(
			"tproxy: WARNING tproxy.bypass_mark is disabled; an OUTPUT-chain mangle rule " +
				"must exempt Spaceship's own egress and transparent UDP replies by another " +
				"means, such as -m owner --uid-owner, or the listener will recursively " +
				"capture them",
		)
	}

	// Install the bypass mark before resolver setup. A configured DNS server may
	// itself be a hostname, and SetDefault resolves it immediately; doing that
	// with an unmarked socket can recurse into an already-installed catch-all
	// capture rule before the frontend has started. Roll back this early global
	// update if any later configuration step fails.
	//
	// TUN, REDIRECT, and TPROXY share one process-wide mark. A TUN section is
	// authoritative, including an Android mark of 0 that leaves marking off.
	// Explicit marks across frontends must agree; defaulted marks yield.
	tunMark := uint32(0)
	if tunConfig != nil {
		tunMark = tunConfig.BypassMark
	}
	bypassMark, err := resolveMarkCandidates(
		markCandidate{name: "tun.bypass_mark", present: tunConfig != nil, mark: tunMark, explicit: true},
		markCandidate{name: "redirect.bypass_mark", present: c.ListenRedirect != "", mark: redirectBypassMark, explicit: redirectMarkExplicit},
		markCandidate{name: "tproxy.bypass_mark", present: c.ListenTPROXY != "", mark: tproxyBypassMark, explicit: tproxyMarkExplicit},
	)
	if err != nil {
		return err
	}
	previousBypassMark := transport.BypassMark()
	previousOutboundResolver := transport.OutboundResolver()
	transport.SetBypassMark(bypassMark)
	// Decide a defaulted mark's fate before anything dials. Resolver setup below
	// uses a marked socket, so leaving an unusable mark installed would fail a
	// deployment that never asked for one — and startup would have dropped it
	// anyway. An explicitly configured mark, or TUN's, stays installed so
	// startup can fail with one clear error.
	if bypassMark != 0 && !c.BypassMarkRequired() {
		if err := transport.VerifyBypassMark(); err != nil {
			frontend := "redirect"
			setting := "redirect.bypass_mark"
			if c.ListenRedirect == "" && c.ListenTPROXY != "" {
				frontend = "tproxy"
				setting = "tproxy.bypass_mark"
			}
			log.Printf(
				"%s: WARNING cannot apply the default outbound socket mark %#x (%v); "+
					"continuing unmarked. An OUTPUT-chain capture rule must exempt "+
					"Spaceship's own egress by another means, such as -m owner --uid-owner. "+
					"Set %s explicitly to require it, or to 0 to silence this",
				frontend, bypassMark, err, setting,
			)
			bypassMark = 0
			transport.SetBypassMark(0)
		}
	}
	networkPolicyCommitted := false
	defer func() {
		if !networkPolicyCommitted {
			transport.SetOutboundResolver(previousOutboundResolver)
			transport.SetBypassMark(previousBypassMark)
		}
	}()

	// dns
	if c.DNS != nil {
		if err := c.DNS.SetDefault(); err != nil {
			// SetDefault resolves a hostname resolver address using an already
			// marked socket. A missing network-administration capability shows
			// up here as an opaque lookup failure, so attribute it precisely
			// instead of blaming the resolver.
			if markErr := transport.VerifyBypassMark(); markErr != nil {
				return fmt.Errorf("apply outbound socket mark %#x: %w", bypassMark, markErr)
			}
			return err
		}
	} else {
		dns.SetSystemDefault(bypassMark != 0)
	}

	// custom buffer size
	if c.Buffer > 0 {
		// A payload chunk is one full buffer wrapped in a protobuf envelope, so an
		// oversized buffer exceeds the gRPC message limit and fails every send at
		// runtime. Reject it at startup instead.
		if bufferBytes := int(c.Buffer) * 1024; bufferBytes > rpc.MaxTransportBufferSize {
			return fmt.Errorf("buffer too large: %dK exceeds maximum %dK",
				c.Buffer, rpc.MaxTransportBufferSize/1024)
		}
	}

	// socks5 udp associate relay. Applied unconditionally so a reload that drops
	// the section restores defaults, the same way ipv6 is re-enabled below —
	// otherwise a previously configured "disable" would silently persist.
	var udpSettings socks.UDPSettings
	if c.UDP != nil {
		for _, limit := range []struct {
			name  string
			value int
		}{
			{"max_associations", c.UDP.MaxAssociations},
			{"max_associations_per_client", c.UDP.MaxAssociationsPerClient},
			{"max_nat_entries", c.UDP.MaxNATEntries},
			{"max_nat_entries_total", c.UDP.MaxNATEntriesTotal},
			{"max_nat_entries_per_client", c.UDP.MaxNATEntriesPerClient},
		} {
			if limit.value < 0 {
				return fmt.Errorf("udp.%s must be non-negative: %d", limit.name, limit.value)
			}
		}
		udpSettings = socks.UDPSettings{
			Disable:                  c.UDP.Disable,
			MaxAssociations:          c.UDP.MaxAssociations,
			MaxAssociationsPerClient: c.UDP.MaxAssociationsPerClient,
			MaxNATEntries:            c.UDP.MaxNATEntries,
			MaxNATEntriesGlobal:      c.UDP.MaxNATEntriesTotal,
			MaxNATEntriesPerClient:   c.UDP.MaxNATEntriesPerClient,
		}
	}
	// client uuid. A config that only names outbounds carries the uuid on each
	// outbound. Legacy server_addr still requires the top-level uuid.
	if c.Role == RoleClient && c.UUID == "" && (c.ServerAddr != "" || normalizedOutbounds == nil) {
		return errors.New("client uuid empty")
	}
	if c.TLSFingerprint != "" {
		if c.Role != RoleClient {
			return errors.New("tls_fingerprint is only valid for the client role")
		}
		if err := rpcClient.ValidateTLSFingerprint(c.TLSFingerprint); err != nil {
			return err
		}
	}

	var poolPolicy rpcClient.PoolPolicy
	if c.Pool != nil {
		if c.Role != RoleClient {
			return errors.New("pool is only valid for the client role")
		}
		if err := validatePoolLimits("pool.", c.Pool); err != nil {
			return err
		}
		poolPolicy = rpcClient.PoolPolicy{
			DisableDegradationDetection: c.Pool.DisableDegradationDetection,
			MaxConnAge:                  time.Duration(c.Pool.MaxConnAge) * time.Second,
			MaxConnBytes:                uint64(max(0, c.Pool.MaxConnBytesMiB)) * 1024 * 1024, // #nosec G115 -- validated in [0, maxPoolConnBytesMiB]
			DrainTimeout:                time.Duration(c.Pool.DrainTimeout) * time.Second,
		}
	}

	// Forward proxy. Apply this unconditionally so a later Apply that drops the
	// setting does not retain a stale process-global dialer from the old config.
	var forwardDialer proxy.Dialer
	if c.Forward != "" {
		d, err := utils.LoadProxyWithDialer(
			c.Forward,
			transport.NewOutboundDialer(transport.GetDialTimeout()),
		)
		if err != nil {
			return err
		}
		forwardDialer = d
	}
	preparedForwardDialer, err := forward.PrepareDialer(forwardDialer)
	if err != nil {
		return fmt.Errorf("forward proxy: %w", err)
	}

	// Routes: empty list installs the role default. An explicit list is used as-is
	// (fail-closed): if it has no "default" rule, unmatched hosts are rejected.
	// Operators who want catch-all behavior must add an explicit default route.
	routes := c.Routes
	if len(routes) == 0 {
		if c.Role == RoleClient {
			// A named-outbound config with no route list catches all traffic
			// on default_outbound. Legacy configs still catch all on proxy.
			if normalizedOutbounds != nil && normalizedOutbounds.DefaultOutbound != "" &&
				normalizedOutbounds.DefaultOutbound != string(router.EgressProxy) {
				routes = router.Routes{{
					Destination: router.Egress(normalizedOutbounds.DefaultOutbound),
					MatchType:   router.TypeDefault,
				}}
			} else {
				routes = router.Routes{router.CloneRoute(router.RouteClientDefault)}
			}
		} else {
			routes = router.Routes{router.CloneRoute(router.RouteServerDefault)}
		}
	} else if !routesHasDefault(routes) {
		log.Println("warning: no default route configured; unmatched destinations will be rejected")
	}
	if !c.IPv6 {
		routes = append(router.Routes{router.RouteBlockIPv6}, routes...)
	}
	ruleSets, err := client.NormalizeRuleSets(c.RuleSets)
	if err != nil {
		return err
	}
	if err := validateRuleSetOutbounds(ruleSets, c.ServerAddr, normalizedOutbounds); err != nil {
		return err
	}
	previousSets := router.CatalogSnapshot()
	if err := router.LoadRuleSets(context.Background(), ruleSets); err != nil {
		return err
	}
	if err := router.SetRoutes(routes); err != nil {
		router.RestoreCatalog(previousSets)
		return err
	}
	if normalizedOutbounds != nil {
		specs := make([]router.GroupSpec, 0, len(normalizedOutbounds.Groups))
		for tag, group := range normalizedOutbounds.Groups {
			specs = append(specs, router.GroupSpec{
				Tag:           tag,
				Kind:          group.Type,
				Members:       group.Members,
				ProbeInterval: time.Duration(group.ProbeIntervalSeconds) * time.Second,
				FailThreshold: group.FailThreshold,
				Tolerance:     time.Duration(group.ToleranceMS) * time.Millisecond,
			})
		}
		router.SetOutboundGroups(specs)
		router.SetDefaultOutbound(normalizedOutbounds.DefaultOutbound)
	} else if c.Role == RoleClient {
		router.SetOutboundGroups(nil)
		router.SetDefaultOutbound("")
	}

	// No fallible preparation remains. Rejected configurations must not change
	// UDP admission, the RPC identity/service, or transport buffer settings.
	socks.SetUDPSettings(udpSettings)
	if udpSettings.Disable {
		log.Println("socks5 udp associate disabled")
	}
	bufferKiB := c.Buffer
	if bufferKiB == 0 {
		bufferKiB = transport.DefaultBufferSizeKiB
	}
	transport.SetBufferSize(bufferKiB)
	rpc.SetServiceName(c.Path)
	if c.Role == RoleClient {
		rpcClient.SetUUID(c.UUID)
		rpcClient.SetPoolPolicy(poolPolicy)
	}

	// Activate the prepared dialer only after route installation succeeds. A
	// rejected reload must leave both the live route table and its forward egress
	// unchanged.
	preparedForwardDialer.Activate()
	if forwardDialer != nil {
		log.Println("forward-proxy attached")
	}

	// IPv6 dial preference must be set both ways so a later Apply/reload can
	// re-enable dual-stack after a previous DisableIPv6. Route validation and
	// installation happen first, so a rejected reload leaves this mode intact.
	if !c.IPv6 {
		transport.DisableIPv6()
		log.Println("ipv6 disabled")
	} else {
		transport.EnableIPv6()
		log.Println("ipv6 enabled")
	}

	// idle timeout: omitted/null -> reset to transport default (30m);
	// 0 -> disable; n > 0 -> n seconds.
	if applyIdleTimeout {
		log.Printf("custom idle timeout: %ds", c.IdleTimeout)
		transport.SetIdleTimeout(time.Duration(idleTimeoutSeconds) * time.Second)
	} else {
		transport.SetIdleTimeout(transport.DefaultIdleTimeout)
	}

	// Applied unconditionally so a reload that drops the section stops
	// tracking, the same way udp settings are reset above.
	transport.ConfigureTracker(flowTracker.Enabled, flowTracker.MaxActive, flowTracker.Recent)
	if c.FlowTracker != nil {
		c.FlowTracker = &flowTracker
	}

	c.Mux = effectiveMux
	transportPlan.commit(c)
	if normalizedDNSExchange != nil {
		c.DNSExchange = normalizedDNSExchange
	}
	if normalizedProxySessions != nil {
		c.ProxySessions = normalizedProxySessions
	}
	if normalizedDNSSplit != nil {
		c.DNSSplit = normalizedDNSSplit
	}
	if normalizedFallback != nil {
		c.Fallback = normalizedFallback
	}
	if normalizedOutbounds != nil {
		c.Outbounds = normalizedOutbounds.Outbounds
		c.OutboundGroups = normalizedOutbounds.Groups
		c.DefaultOutbound = normalizedOutbounds.DefaultOutbound
	}
	networkPolicyCommitted = true
	return nil
}

type markCandidate struct {
	name     string
	present  bool
	mark     uint32
	explicit bool
}

// resolveMarkCandidates chooses the single process-wide SO_MARK across all
// enabled transparent frontends. Explicit marks (and TUN when present) are
// authoritative and must agree; defaulted marks yield to them.
func resolveMarkCandidates(candidates ...markCandidate) (uint32, error) {
	var (
		hasExplicit bool
		chosen      markCandidate
	)
	for _, cand := range candidates {
		if !cand.present || !cand.explicit {
			continue
		}
		if !hasExplicit {
			chosen = cand
			hasExplicit = true
			continue
		}
		if cand.mark == chosen.mark {
			continue
		}
		if chosen.mark != 0 && cand.mark == 0 {
			return 0, fmt.Errorf(
				"%s 0 cannot disable marking while %s %#x requires it: "+
					"a process has exactly one outbound socket mark",
				cand.name,
				chosen.name,
				chosen.mark,
			)
		}
		return 0, fmt.Errorf(
			"%s %#x conflicts with %s %#x: "+
				"a process has exactly one outbound socket mark",
			cand.name,
			cand.mark,
			chosen.name,
			chosen.mark,
		)
	}
	if hasExplicit {
		return chosen.mark, nil
	}
	for _, cand := range candidates {
		if cand.present {
			return cand.mark, nil
		}
	}
	return 0, nil
}

// resolveOutboundBypassMark chooses the process-wide SO_MARK for TUN and
// redirect. Kept for direct unit test coverage alongside resolveMarkCandidates.
func resolveOutboundBypassMark(tunPresent bool, tunMark, redirectMark uint32, redirectExplicit bool) (uint32, error) {
	return resolveMarkCandidates(
		markCandidate{name: "tun.bypass_mark", present: tunPresent, mark: tunMark, explicit: true},
		markCandidate{name: "redirect.bypass_mark", present: true, mark: redirectMark, explicit: redirectExplicit},
	)
}

// routesHasDefault reports whether any route is a catch-all default rule.
func routesHasDefault(routes router.Routes) bool {
	for _, r := range routes {
		if r != nil && r.MatchType == router.TypeDefault {
			return true
		}
	}
	return false
}
