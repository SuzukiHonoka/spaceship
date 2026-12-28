package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	quictransport "github.com/SuzukiHonoka/spaceship/v2/internal/transport/quic"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	rpcutils "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/utils"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
	"github.com/miekg/dns"
	utls "github.com/refraction-networking/utls"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

const TransportName = "rpc"

var (
	clientMu   sync.Mutex
	uuidPtr    atomic.Pointer[string]
	poolPolicy atomic.Pointer[PoolPolicy]
)

type Client struct {
	proto.ProxyClient
	DoneFunc func() error
	wrapper  *ConnWrapper
	quic     *quictransport.Pool
	// tag names the outbound pool; empty or ProxyPool is the legacy pool.
	tag string
}

// SetPoolPolicy installs the process-wide gRPC pool health and rotation policy
// used by subsequent Init calls.
func SetPoolPolicy(policy PoolPolicy) {
	p := policy
	poolPolicy.Store(&p)
}

// GetPoolPolicy returns the configured pool policy, or the zero value (defaults)
// when none has been installed.
func GetPoolPolicy() PoolPolicy {
	if p := poolPolicy.Load(); p != nil {
		return *p
	}
	return PoolPolicy{}
}

// Compile-time guarantee that the proxy transport can carry UDP. router's
// Egress.SupportsUDP claims this for EgressProxy without being able to construct
// one cheaply, so the assertion lives here.
var _ transport.PacketDialer = (*Client)(nil)
var _ transport.PacketSessionDialer = (*Client)(nil)

func SetUUID(uid string) {
	uuidPtr.Store(&uid)
}

func getQueue() *ConnQueue {
	pool := lookupPool(ProxyPool)
	if pool == nil {
		return nil
	}
	return pool.queue
}

func getUUID() string {
	if p := uuidPtr.Load(); p != nil {
		return *p
	}
	return ""
}

// newCredentialFactory parses the TLS/uTLS configuration and loads CA bundles
// once, returning a per-wrapper credential builder. When fresh is true, TLS
// session ticket caching is disabled so a replacement TCP connection performs a
// clean full handshake that stateful DPI cannot correlate to a prior 5-tuple.
func newCredentialFactory(tlsEnabled bool, hostName, tlsFingerprint string, customCA ...string) (func(fresh bool) credentials.TransportCredentials, error) {
	if !tlsEnabled {
		return func(bool) credentials.TransportCredentials {
			return insecure.NewCredentials()
		}, nil
	}

	spec, err := parseTLSFingerprintSpec(tlsFingerprint)
	if err != nil {
		return nil, err
	}

	pool, err := x509.SystemCertPool()
	if err != nil {
		if len(customCA) == 0 {
			return nil, fmt.Errorf("addtional ca not found while system cert pool can not be copied: %w", err)
		}
		log.Println("copy system cert pool failed, creating new empty pool")
		pool = x509.NewCertPool()
	}

	// load custom cas if exist
	if err = loadCertificateAuthorities(pool, customCA); err != nil {
		return nil, fmt.Errorf("load custom ca failed: %w", err)
	}

	if spec.useUTLS {
		sharedCache := utls.NewLRUClientSessionCache(128)
		return func(fresh bool) credentials.TransportCredentials {
			cfg := buildClientUTLSConfig(pool, hostName)
			if fresh {
				cfg.ClientSessionCache = nil
			} else {
				cfg.ClientSessionCache = sharedCache
			}
			return newUTLSCredentials(cfg, spec)
		}, nil
	}

	sharedCache := tls.NewLRUClientSessionCache(128)
	return func(fresh bool) credentials.TransportCredentials {
		cfg, _ := buildClientTLSConfig(pool, hostName)
		if fresh {
			cfg.ClientSessionCache = nil
		} else {
			cfg.ClientSessionCache = sharedCache
		}
		return credentials.NewTLS(cfg)
	}, nil
}

func loadCertificateAuthorities(pool *x509.CertPool, customCAList []string) error {
	for _, path := range customCAList {
		// Clean the path to remove any directory traversal attempts
		cleanPath := filepath.Clean(path)

		// Read the CA file
		cert, err := os.ReadFile(cleanPath)
		if err != nil {
			return err
		}

		if !pool.AppendCertsFromPEM(cert) {
			return fmt.Errorf("failed to append %s to CA certificates", cleanPath)
		}
	}
	return nil
}

func buildClientTLSConfig(cp *x509.CertPool, serverNameOverride string) (*tls.Config, error) {
	tlsConfig := &tls.Config{
		ServerName:         serverNameOverride,
		RootCAs:            cp,
		ClientSessionCache: tls.NewLRUClientSessionCache(128),
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   rpc.DefaultCurvePreferences,
	}

	return tlsConfig, nil
}

func buildClientUTLSConfig(cp *x509.CertPool, serverNameOverride string) *utls.Config {
	return &utls.Config{
		ServerName:         serverNameOverride,
		RootCAs:            cp,
		ClientSessionCache: utls.NewLRUClientSessionCache(128),
		MinVersion:         utls.VersionTLS12,
		NextProtos:         []string{alpnH2, "http/1.1"},
	}
}

func Init(server, hostName string, tls bool, mux uint8, cas []string, tlsFingerprint ...string) error {
	var fp string
	if len(tlsFingerprint) > 0 {
		fp = tlsFingerprint[0]
	}
	// Legacy server_addr and uuid are the pool tagged "proxy". SetUUID still
	// supplies that pool's identity on each RPC.
	pool, err := openPool(ProxyPool, OutboundSpec{
		ServerAddr:     server,
		Host:           hostName,
		TLS:            tls,
		TLSFingerprint: fp,
		Mux:            mux,
		CAs:            cas,
		Policy:         GetPoolPolicy(),
	})
	if err != nil {
		return err
	}
	swapRegistry(map[string]*OutboundPool{ProxyPool: pool})
	resetEarlyAdmitLegacy()
	resetPacketSessionLegacy()
	return nil
}

func Destroy() {
	swapRegistry(nil)
	resetEarlyAdmitLegacy()
	resetPacketSessionLegacy()
}

// GetConnectionStatus returns the current connection pool status. One legacy
// proxy pool keeps the historical text. Named pools are labeled by tag.
func GetConnectionStatus() string {
	pools := snapshotPools()
	if len(pools) == 0 {
		return "Connection pool not initialized"
	}
	if len(pools) == 1 && pools[0].tag == ProxyPool {
		return poolStatus(pools[0])
	}
	parts := make([]string, len(pools))
	for i, pool := range pools {
		parts[i] = pool.tag + ": " + poolStatus(pool)
	}
	return strings.Join(parts, "; ")
}

// GetConnectionSummary returns connection pool statistics across every named pool.
func GetConnectionSummary() (total, active int, currentLoad uint32) {
	for _, pool := range snapshotPools() {
		if pool.quic != nil {
			st := pool.quic.Stats()
			if st.Connected {
				total++
				if st.ActiveStreams > 0 {
					active++
					currentLoad += uint32(min(st.ActiveStreams, int64(^uint32(0)))) // #nosec G115 -- bounded to (0, MaxUint32]
				}
			}
			continue
		}
		n, busy, load := pool.queue.GetConnectionSummary()
		total += n
		active += busy
		currentLoad += load
	}
	return total, active, currentLoad
}

// LogConnectionStatus logs detailed connection status for every pool.
func LogConnectionStatus() {
	pools := snapshotPools()
	if len(pools) == 0 {
		log.Println("gRPC connection queue is not initialized")
		return
	}
	if len(pools) == 1 && pools[0].tag == ProxyPool {
		logPoolStatus(pools[0])
		return
	}
	for _, pool := range pools {
		log.Printf("pool %s:", pool.tag)
		logPoolStatus(pool)
	}
}

// GetConnectionDetails returns individual connection information for web display.
// Each row names the pool it belongs to.
func GetConnectionDetails() []ConnectionDetail {
	pools := snapshotPools()
	if len(pools) == 0 {
		return nil
	}
	details := make([]ConnectionDetail, 0)
	for _, pool := range pools {
		var part []ConnectionDetail
		if pool.quic != nil {
			part = quicConnectionDetail(pool.quic)
		} else {
			part = pool.queue.GetConnectionDetails()
		}
		for i := range part {
			part[i].Tag = pool.tag
		}
		details = append(details, part...)
	}
	return details
}

// GetDrainingCount returns the number of rotated connections still waiting for
// in-flight streams to complete before closing, across every pool.
func GetDrainingCount() int {
	n := 0
	for _, pool := range snapshotPools() {
		if pool.quic != nil {
			n += pool.quic.Stats().Draining
			continue
		}
		n += pool.queue.GetDrainingCount()
	}
	return n
}

func poolStatus(pool *OutboundPool) string {
	if pool.quic != nil {
		return quicConnectionStatus(pool.quic)
	}
	return pool.queue.GetConnectionStatus()
}

func logPoolStatus(pool *OutboundPool) {
	if pool.quic != nil {
		logQUICStatus(pool.quic)
		return
	}
	pool.queue.LogConnectionStatus()
}

// Example usage and explanation of connection status display:
// If you have 8 gRPC connections to server, and they are being used by external clients:
// - Connection 1 has 10 external clients using it
// - Connection 2 has 11 external clients using it
// - Connection 3 has 5 external clients using it
// - etc.
//
// The status display will show: "1(10) 2(11) 3(5) 4(0) 5(2) 6(0) 7(8) 8(1)"
// Format: ConnectionID(CurrentExternalConnections)

func (c *Client) Dial(_, _ string) (net.Conn, error) {
	return nil, fmt.Errorf("%s: dial not implemented", c.String())
}

func New() (*Client, error) {
	return NewNamed(ProxyPool)
}

// String names the egress: TransportName for the legacy pool, and the tag for a
// named outbound, so logs and UDP session keys tell outbounds apart.
func (c *Client) String() string {
	if c == nil || c.tag == "" || c.tag == ProxyPool {
		return TransportName
	}
	return c.tag
}

func (c *Client) Close() error {
	return c.DoneFunc()
}

func (c *Client) DialPacket(network, addr string) (net.PacketConn, error) {
	return c.DialPacketContext(context.Background(), network, addr)
}

func (c *Client) DialPacketContext(parent context.Context, network, addr string) (net.PacketConn, error) {
	if network != "udp" && network != "udp4" && network != "udp6" {
		return nil, fmt.Errorf("rpc client: unsupported packet network %s", network)
	}

	ctx, cancelCause := context.WithCancelCause(parent)
	cancel := func() { cancelCause(context.Canceled) }
	// Bound stream creation too (it may wait for HTTP/2 quota or connection
	// readiness). Stop the setup timer before returning a long-lived stream.
	timeout := transport.GetDialTimeout()
	setupTimer := time.AfterFunc(timeout, func() { cancelCause(context.DeadlineExceeded) })
	defer setupTimer.Stop()
	setupError := func(err error) error {
		cause := context.Cause(ctx)
		cancel()
		if errors.Is(cause, context.DeadlineExceeded) {
			return fmt.Errorf("rpc client: UDP setup to %s timed out: %w", addr, context.DeadlineExceeded)
		}
		return fmt.Errorf("rpc client: UDP setup to %s: %w", addr, err)
	}
	stream, err := c.ProxyClient.Proxy(ctx)
	if err != nil {
		return nil, setupError(err)
	}

	// Send the handshake header, selecting UDP via the typed Network field.
	req := &proto.ProxySRC{
		HeaderOrPayload: &proto.ProxySRC_Header{
			Header: &proto.ProxySRC_ProxyHeader{
				Addr:    addr,
				Network: proto.Network_UDP,
			},
		},
	}

	// One timer covers both stream creation and its opening Send. gRPC observes
	// context cancellation, so neither a second timer nor a sender goroutine is
	// needed. Stopping it leaves the returned stream governed by its owner.
	if err := stream.Send(req); err != nil {
		return nil, setupError(err)
	}
	if !setupTimer.Stop() {
		cancelCause(context.DeadlineExceeded)
		return nil, setupError(context.DeadlineExceeded)
	}
	if err := ctx.Err(); err != nil {
		return nil, setupError(err)
	}

	return NewStreamPacketConn(ctx, stream, cancel, addr), nil
}

func (c *Client) Proxy(ctx context.Context, addr string, localAddr chan<- string, w io.Writer, r io.Reader) error {
	defer close(localAddr)

	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		probeActive bool
		probeGen    uint64
		probeStart  time.Time
		tracker     *connTracker
	)
	if c.wrapper != nil && c.wrapper.tracker != nil {
		tracker = c.wrapper.tracker
		probeGen, probeStart, probeActive = tracker.tryStartHeaderProbe(50 * time.Millisecond)
	}

	// rpc client stream
	stream, err := c.ProxyClient.Proxy(sessionCtx)
	if err != nil {
		if probeActive {
			tracker.finishHeaderProbe()
		}
		return err
	}
	if probeActive {
		// Observe the server's pre-dial admission header asynchronously (at most
		// one in-flight probe per connection) so data-plane Send/Recv pays zero
		// per-message stats.Handler overhead.
		go func() {
			defer tracker.finishHeaderProbe()
			if md, hErr := stream.Header(); hErr == nil && md != nil {
				tracker.observeAdmissionHeader(probeGen, md, tracker.now().Sub(probeStart))
			}
		}()
	}
	return c.proxyStream(sessionCtx, cancel, stream, addr, localAddr, w, r, transport.FlowFromContext(ctx))
}

func (c *Client) proxyStream(ctx context.Context, cancel context.CancelFunc, stream proto.Proxy_ProxyClient, addr string, localAddr chan<- string, w io.Writer, r io.Reader, flow *transport.Flow) error {
	start := time.Now()

	//log.Printf("sending proto to rpc: %s", req.Host)
	f := NewForwarder(ctx, cancel, stream, w, r)
	// An admitted session's stream context predates the flow; the caller's
	// context carries it.
	if flow != nil {
		f.flow = flow
		if c.wrapper != nil {
			flow.SetPoolConn(c.wrapper.ID)
		}
	}
	if err := f.Start(addr, localAddr); err != nil && !errors.Is(err, context.Canceled) {
		// Pass the forwarder error through; outer layers (http/socks) add the
		// front-end context. Avoid "rpc client: proto failed: rpc: …" chains.
		return err
	}

	log.Printf("session: %s duration %v, %s sent, %s received",
		addr, time.Since(start).Round(time.Millisecond),
		utils.PrettyByteSize(float64(f.Statistic.Tx.Load())), utils.PrettyByteSize(float64(f.Statistic.Rx.Load())))
	return nil
}

type DnsRequest struct {
	Fqdn      string
	QType     uint16
	BlockIPv6 bool
}

func (c *Client) DnsResolve(ctx context.Context, requests []*DnsRequest) ([]dns.RR, int, error) {
	if len(requests) == 0 {
		return nil, dns.RcodeSuccess, nil
	}

	// Create gRPC request
	req := &proto.DnsRequest{}

	for i, request := range requests {
		if request == nil {
			return nil, dns.RcodeFormatError, fmt.Errorf("dns request %d is nil", i)
		}
		dnsReq := &proto.DnsRequestItem{
			Fqdn:      request.Fqdn,
			QType:     uint32(request.QType),
			BlockIpv6: request.BlockIPv6,
		}
		req.Items = append(req.Items, dnsReq)
	}

	// Make gRPC call
	resp, err := c.ProxyClient.DnsResolve(ctx, req)
	if err != nil {
		return nil, dns.RcodeServerFailure, fmt.Errorf("rpc dns: %w", err)
	}
	return decodeDNSResponse(resp)
}

func decodeDNSResponse(resp *proto.DnsResponse) ([]dns.RR, int, error) {
	if resp == nil {
		return nil, dns.RcodeServerFailure, errors.New("gRPC DNS resolve returned a nil response")
	}

	// Process results
	results := make([]dns.RR, 0, len(resp.Result))
	rcode := dns.RcodeSuccess

	for index, item := range resp.Result {
		if item == nil {
			continue
		}
		// This proxy transports the base DNS header but not an EDNS OPT record,
		// so only the header's four-bit RCODE can be represented safely.
		if item.Rcode > 0xF {
			return nil, dns.RcodeServerFailure, fmt.Errorf(
				"dns: invalid response code %d at result %d",
				item.Rcode,
				index,
			)
		}
		if rcode == dns.RcodeSuccess && item.Rcode != dns.RcodeSuccess {
			rcode = int(item.Rcode)
		}
		// Convert protobuf records back to DNS RR records using the new format
		if len(item.Records) == 0 {
			continue
		}

		// Use new complete record format
		records, err := rpcutils.ConvertProtoToRRSlice(item.Records)
		if err != nil {
			return nil, dns.RcodeServerFailure, fmt.Errorf(
				"dns: convert records at result %d: %w",
				index,
				err,
			)
		}

		results = append(results, records...)
	}

	return results, rcode, nil
}
