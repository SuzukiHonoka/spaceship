package router

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/blackhole"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/direct"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/forward"
	rpcClient "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
)

type Egress string

const (
	EgressUnknown   Egress = ""
	EgressDirect    Egress = "direct"
	EgressProxy     Egress = "proxy"
	EgressForward   Egress = "forward"
	EgressBlock     Egress = "block"
	EgressBlackHole Egress = "blackhole"
)

// IsTunnel reports whether this egress carries traffic through a Spaceship
// pool. Proxy and every named outbound or group do. Direct, forward, block,
// and blackhole do not.
func (e Egress) IsTunnel() bool {
	switch e {
	case EgressDirect, EgressForward, EgressBlock, EgressBlackHole, EgressUnknown:
		return false
	default:
		return true
	}
}

// SupportsUDP reports whether this egress can carry packet-oriented traffic.
//
// Determined statically because constructing an EgressProxy transport checks out
// a pooled gRPC connection, which is far too side-effecting for a capability
// probe. TestEgressSupportsUDPMatchesTransports keeps this in sync with the
// transports that actually implement transport.PacketDialer.
func (e Egress) SupportsUDP() bool {
	switch e {
	case EgressDirect, EgressProxy:
		return true
	case EgressBlock, EgressBlackHole, EgressForward, EgressUnknown:
		return false
	default:
		// Named outbounds and groups are tunnel pools, which carry UDP.
		return true
	}
}

// DialHost is the host to pass to route.Proxy. Direct and blackhole keep the
// IP the client resolved. Every other egress receives a recovered hostname so
// that egress resolves it: a proxy route uses the Spaceship server's DNS. An
// empty name keeps the IP.
func DialHost(route transport.Transport, ip, name string) string {
	if name == "" || resolvesLocally(route) {
		return ip
	}
	return name
}

func resolvesLocally(route transport.Transport) bool {
	switch route.(type) {
	case nil, *direct.Direct, *blackhole.BlackHole:
		return true
	default:
		return false
	}
}

// HostForEgress is the host DialHost selects for a transport built from egress.
func HostForEgress(egress Egress, ip, name string) string {
	if name == "" || egress == EgressDirect || egress == EgressBlackHole {
		return ip
	}
	return name
}

// TransportName is the String of the transport egress constructs.
func (e Egress) TransportName() string {
	switch e {
	case EgressDirect:
		return direct.TransportName
	case EgressProxy:
		return rpcClient.TransportName
	case EgressForward:
		return forward.TransportName
	case EgressBlackHole:
		return blackhole.TransportName
	default:
		return string(e)
	}
}

type proxyAdmitter interface {
	Admit(context.Context) (transport.AdmittedSession, error)
}

// AdmitProxy checks a pooled tunnel connection out and waits until the server
// has authenticated and admitted the session. The caller closes the session,
// which returns the connection to the pool. A nil session and a nil error mean
// the server does not admit before the target address; the caller dials with
// GetTransport after answering its own client.
func AdmitProxy(ctx context.Context) (transport.AdmittedSession, error) {
	return admitEgress(ctx, EgressProxy)
}

// AdmitIfSettled checks out the tunnel ip already selects when a recovered
// name cannot choose a different egress. A nil session means the front end
// should dial after it answers its own client.
func AdmitIfSettled(ctx context.Context, ip string) (transport.AdmittedSession, error) {
	egress, ok := tunnelToAdmit(ip)
	if !ok {
		return nil, nil
	}
	return admitEgress(ctx, egress)
}

func admitEgress(ctx context.Context, egress Egress) (transport.AdmittedSession, error) {
	tr, err := egress.GetTransport()
	if err != nil {
		return nil, err
	}
	admitter, ok := tr.(proxyAdmitter)
	if !ok {
		utils.Close(tr)
		return nil, errors.New("proxy egress cannot admit a session")
	}
	session, err := admitter.Admit(ctx)
	if errors.Is(err, rpcClient.ErrEarlyAdmitUnavailable) {
		// Admit already released the pooled connection.
		return nil, nil
	}
	return session, err
}

// DialEgress carries addr on an admitted proxy session when egress is the
// tunnel, so a second connection is not taken from the pool. Any other egress
// closes that session and dials on its own transport.
func DialEgress(ctx context.Context, admitted transport.AdmittedSession, egress Egress, addr string, localAddr chan<- string, w io.Writer, r io.Reader) error {
	if admitted != nil && egress.IsTunnel() {
		return admitted.Proxy(ctx, addr, localAddr, w, r)
	}
	utils.Close(admitted)
	tr, err := egress.GetTransport()
	if err != nil {
		return err
	}
	defer utils.Close(tr)
	return tr.Proxy(ctx, addr, localAddr, w, r)
}

func (e Egress) GetTransport() (transport.Transport, error) {
	switch e {
	case EgressUnknown:
		return nil, fmt.Errorf("unknown transport")
	case EgressDirect:
		return direct.New(), nil
	case EgressProxy:
		return rpcClient.New()
	case EgressForward:
		return forward.New(), nil
	case EgressBlackHole:
		return blackhole.New(), nil
	case EgressBlock:
		return nil, transport.ErrBlocked
	default:
		return dialNamed(context.Background(), e)
	}
}

// dialNamed checks out the pool egress names and waits until it is ready.
// Ending ctx stops the wait and is not counted as a failure of the outbound.
func dialNamed(ctx context.Context, egress Egress) (transport.Transport, error) {
	name := string(egress)
	leaf, failoverGroup, failoverMember, isGroup, err := groupTarget(name)
	if err != nil {
		return nil, err
	}
	target := name
	if isGroup {
		target = leaf
	}
	client, err := dialReady(ctx, target)
	if err != nil && ctx.Err() != nil {
		return nil, err
	}
	if err != nil && failoverGroup != "" {
		// Count the failure on the innermost failover group. One extra dial
		// covers a threshold of 1, so a dead primary still completes.
		next, switched := noteGroupDial(failoverGroup, failoverMember, err)
		if switched && next != failoverMember {
			retry, rerr := resolveDialTag(next)
			if rerr != nil {
				return nil, rerr
			}
			if retry != target {
				return dialReady(ctx, retry)
			}
		}
		return nil, err
	}
	if failoverGroup != "" {
		noteGroupDial(failoverGroup, failoverMember, nil)
	}
	return client, err
}

// dialReady checks a pool out and waits until the transport is ready. A
// refused server is an error the failover group can count.
func dialReady(ctx context.Context, tag string) (transport.Transport, error) {
	client, err := rpcClient.NewNamed(tag)
	if err != nil {
		return nil, err
	}
	if err := rpcClient.EnsureReadyContext(ctx, client); err != nil {
		_ = client.Close()
		return nil, err
	}
	return client, nil
}
