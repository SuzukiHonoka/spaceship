package client

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync/atomic"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	quictransport "github.com/SuzukiHonoka/spaceship/v2/internal/transport/quic"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/status"
)

// ProxyPool is the tag legacy server_addr and uuid register under.
// New is NewNamed(ProxyPool).
const ProxyPool = "proxy"

// OutboundSpec is one named pool, already validated by config apply.
type OutboundSpec struct {
	ServerAddr     string
	Host           string
	UUID           string
	TLS            bool
	TLSFingerprint string
	Mux            uint8
	CAs            []string
	Policy         PoolPolicy
	// Transport selects the carrier: "" or TransportGRPC, or TransportQUIC.
	Transport string
	QUIC      QUICOptions
}

// OutboundPool is one named outbound. Exactly one of queue (gRPC) and quic is
// set.
type OutboundPool struct {
	tag   string
	uuid  string
	queue *ConnQueue
	quic  *quictransport.Pool
}

func (p *OutboundPool) live() bool { return p != nil && (p.queue != nil || p.quic != nil) }

func (p *OutboundPool) close() {
	if p == nil {
		return
	}
	if p.queue != nil {
		p.queue.Destroy()
	}
	if p.quic != nil {
		_ = p.quic.Close()
	}
}

type poolRegistry struct {
	pools map[string]*OutboundPool
}

var registry atomic.Pointer[poolRegistry]

func (r *poolRegistry) get(tag string) *OutboundPool {
	if r == nil {
		return nil
	}
	return r.pools[tag]
}

func (r *poolRegistry) destroy() {
	if r == nil {
		return
	}
	for _, pool := range r.pools {
		pool.close()
	}
}

func swapRegistry(pools map[string]*OutboundPool) {
	var next *poolRegistry
	if pools != nil {
		next = &poolRegistry{pools: pools}
	}
	clientMu.Lock()
	old := registry.Swap(next)
	clientMu.Unlock()
	if old != nil {
		old.destroy()
	}
}

func lookupPool(tag string) *OutboundPool {
	return registry.Load().get(tag)
}

// NewNamed checks a connection out of the named pool. The legacy pool is "proxy".
func NewNamed(tag string) (*Client, error) {
	pool := lookupPool(tag)
	if !pool.live() {
		return nil, fmt.Errorf("connection pool %q is not initialized", tag)
	}
	if pool.quic != nil {
		return &Client{ProxyClient: pool.quic, DoneFunc: noopDone, quic: pool.quic, tag: tag}, nil
	}
	conn, done, err := pool.queue.GetConn()
	if err != nil {
		return nil, err
	}
	return &Client{ProxyClient: conn.proxyClient(), DoneFunc: done, wrapper: conn, tag: tag}, nil
}

// EnsureReady reports whether a checked-out client can carry an RPC. A dead
// server fails here, before the caller starts a request. New itself stays
// lazy so the legacy proxy checkout does not wait on the hot path.
func EnsureReady(c *Client) error {
	return EnsureReadyContext(context.Background(), c)
}

// EnsureReadyContext is EnsureReady bounded by ctx as well as the ready-wait
// timeout.
func EnsureReadyContext(ctx context.Context, c *Client) error {
	if c != nil && c.quic != nil {
		return ensureQUICReadyContext(ctx, c.quic)
	}
	if c == nil || c.wrapper == nil {
		return fmt.Errorf("nil client")
	}
	if c.wrapper.getState() == connectivity.Ready {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, defaultReadyWaitTimeout)
	defer cancel()
	return waitForWrapperReady(ctx, c.wrapper)
}

// snapshotPools returns the live pools in tag order. A nil registry is an
// empty list, which telemetry reports as "not initialized".
func snapshotPools() []*OutboundPool {
	reg := registry.Load()
	if reg == nil || len(reg.pools) == 0 {
		return nil
	}
	tags := make([]string, 0, len(reg.pools))
	for tag, pool := range reg.pools {
		if pool.live() {
			tags = append(tags, tag)
		}
	}
	sort.Strings(tags)
	out := make([]*OutboundPool, len(tags))
	for i, tag := range tags {
		out[i] = reg.pools[tag]
	}
	return out
}

// Probe dials the named pool and waits until it is ready. A pooled connection
// that is only reconnecting is not treated as healthy.
func Probe(tag string) error {
	client, err := NewNamed(tag)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	return EnsureReady(client)
}

// ProbeContext is Probe that stops waiting once ctx is done.
func ProbeContext(ctx context.Context, tag string) error {
	client, err := NewNamed(tag)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	return EnsureReadyContext(ctx, client)
}

// PingContext performs a real authenticated round trip to the server behind
// tag. Unlike ProbeContext (which returns immediately when a pooled connection
// already appears Ready/alive), PingContext actually exchanges frames with the
// server, catching dead/half-open connections and auth rejections.
//
// Against older servers that do not implement Ping (codes.Unimplemented), it
// falls back to an authenticated early-admission round trip (Admit), and
// finally to EnsureReadyContext for servers predating early admission.
func PingContext(ctx context.Context, tag string) error {
	c, err := NewNamed(tag)
	if err != nil {
		return err
	}
	_, err = c.Ping(ctx, &proto.PingRequest{})
	if err == nil {
		_ = c.Close()
		return nil
	}
	if status.Code(err) != codes.Unimplemented {
		_ = c.Close()
		return err
	}
	// Fallback for servers that predate Ping: Admit takes ownership of c and
	// releases it on failure or when the returned session is closed.
	sess, admitErr := c.Admit(ctx)
	if admitErr == nil {
		_ = sess.Close()
		return nil
	}
	if errors.Is(admitErr, ErrEarlyAdmitUnavailable) {
		// Admit already released c; check out a fresh handle for the legacy
		// transport-readiness fallback.
		c2, err2 := NewNamed(tag)
		if err2 != nil {
			return err2
		}
		defer func() { _ = c2.Close() }()
		return EnsureReadyContext(ctx, c2)
	}
	return admitErr
}

// InitOutbounds replaces every named pool. On failure the previous registry
// is left in place and any pool opened for this call is closed.
func InitOutbounds(specs map[string]OutboundSpec) error {
	if len(specs) == 0 {
		return fmt.Errorf("no outbounds to initialize")
	}
	opened := make(map[string]*OutboundPool, len(specs))
	for tag, spec := range specs {
		pool, err := openPool(tag, spec)
		if err != nil {
			for _, pool := range opened {
				pool.close()
			}
			return fmt.Errorf("init outbound %q: %w", tag, err)
		}
		opened[tag] = pool
	}
	swapRegistry(opened)
	resetEarlyAdmitLegacy()
	resetPacketSessionLegacy()
	return nil
}

func openPool(tag string, spec OutboundSpec) (*OutboundPool, error) {
	pool := &OutboundPool{tag: tag, uuid: spec.UUID}
	getID := func() string { return pool.uuid }
	if tag == ProxyPool && spec.UUID == "" {
		getID = getUUID
	}
	switch spec.Transport {
	case "", TransportGRPC:
	case TransportQUIC:
		qp, err := openQUICPool(spec, getID)
		if err != nil {
			return nil, fmt.Errorf("setup quic transport failed: %w", err)
		}
		pool.quic = qp
		return pool, nil
	default:
		return nil, fmt.Errorf("unknown transport %q", spec.Transport)
	}
	factory, err := newCredentialFactory(spec.TLS, spec.Host, spec.TLSFingerprint, spec.CAs...)
	if err != nil {
		return nil, fmt.Errorf("setup grpc credential failed: %w", err)
	}
	idle := transport.GetIdleTimeout()
	params := NewParams(spec.ServerAddr, append(rpc.DialOptions(),
		grpc.WithIdleTimeout(idle),
		grpc.WithUnaryInterceptor(rpc.UnaryClientAuthInterceptor(getID)),
		grpc.WithStreamInterceptor(rpc.StreamClientAuthInterceptor(getID)),
	)...)
	params.Dialer = rpc.DialContext
	params.CredentialsFactory = factory
	params.IdleTimeout = idle
	params.Policy = spec.Policy
	queue := NewConnQueue(int(spec.Mux), params)
	if err := queue.Init(); err != nil {
		return nil, err
	}
	pool.queue = queue
	return pool, nil
}
