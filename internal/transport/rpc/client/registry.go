package client

import (
	"context"
	"fmt"
	"sort"
	"sync/atomic"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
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
}

type OutboundPool struct {
	tag   string
	uuid  string
	queue *ConnQueue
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
		if pool != nil && pool.queue != nil {
			pool.queue.Destroy()
		}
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
	if pool == nil || pool.queue == nil {
		return nil, fmt.Errorf("connection pool %q is not initialized", tag)
	}
	conn, done, err := pool.queue.GetConn()
	if err != nil {
		return nil, err
	}
	return &Client{ProxyClient: conn.proxyClient(), DoneFunc: done, wrapper: conn}, nil
}

// EnsureReady reports whether a checked-out client can carry an RPC. A dead
// server fails here, before the caller starts a request. New itself stays
// lazy so the legacy proxy checkout does not wait on the hot path.
func EnsureReady(c *Client) error {
	if c == nil || c.wrapper == nil {
		return fmt.Errorf("nil client")
	}
	if c.wrapper.getState() == connectivity.Ready {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultReadyWaitTimeout)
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
		if pool != nil && pool.queue != nil {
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
				if pool.queue != nil {
					pool.queue.Destroy()
				}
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
