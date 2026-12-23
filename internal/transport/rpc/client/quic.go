package client

import (
	"context"
	"crypto/x509"
	"fmt"
	"log"
	"strings"
	"time"

	quictransport "github.com/SuzukiHonoka/spaceship/v2/internal/transport/quic"
)

// Outbound carriers.
const (
	TransportGRPC = "grpc"
	TransportQUIC = "quic"
)

// QUICOptions tunes an outbound carried over QUIC. Zero values take the
// carrier's defaults.
type QUICOptions struct {
	EnableDatagrams bool
	KeepAlive       time.Duration
	MaxIdleTimeout  time.Duration
	ALPN            string
}

func noopDone() error { return nil }

// openQUICPool builds the QUIC carrier for an outbound. It does not dial;
// the first request or Probe does.
func openQUICPool(spec OutboundSpec, getID func() string) (*quictransport.Pool, error) {
	if !spec.TLS {
		return nil, fmt.Errorf("quic transport requires tls")
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		if len(spec.CAs) == 0 {
			return nil, fmt.Errorf("system cert pool unavailable and no ca configured: %w", err)
		}
		roots = x509.NewCertPool()
	}
	if err := loadCertificateAuthorities(roots, spec.CAs); err != nil {
		return nil, fmt.Errorf("load custom ca failed: %w", err)
	}
	tlsConf, err := buildClientTLSConfig(roots, spec.Host)
	if err != nil {
		return nil, err
	}
	return quictransport.NewPool(quictransport.ClientConfig{
		Addr:            spec.ServerAddr,
		TLS:             tlsConf,
		ALPN:            spec.QUIC.ALPN,
		UserID:          getID,
		EnableDatagrams: spec.QUIC.EnableDatagrams,
		KeepAlive:       spec.QUIC.KeepAlive,
		MaxIdleTimeout:  spec.QUIC.MaxIdleTimeout,
	})
}

func ensureQUICReadyContext(ctx context.Context, p *quictransport.Pool) error {
	ctx, cancel := context.WithTimeout(ctx, defaultReadyWaitTimeout)
	defer cancel()
	return p.Ready(ctx)
}

// ResetNetwork tells every QUIC outbound the host network changed, so new
// streams move to a connection from a fresh socket while open ones drain.
// gRPC outbounds already recover through their health checks.
func ResetNetwork() {
	for _, pool := range snapshotPools() {
		if pool.quic != nil {
			pool.quic.ResetNetwork()
		}
	}
}

func quicConnectionStatus(p *quictransport.Pool) string {
	st := p.Stats()
	if !st.Connected {
		if st.LastError != "" {
			return "QUIC: not connected (" + st.LastError + ")"
		}
		return "QUIC: not connected"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "QUIC: connected to %s, %d active stream(s), rtt %s", st.Target, st.ActiveStreams, st.RTT.Round(time.Millisecond))
	if st.Datagrams {
		b.WriteString(", datagrams")
	}
	if st.Draining > 0 {
		fmt.Fprintf(&b, ", %d draining", st.Draining)
	}
	return b.String()
}

func quicConnectionDetail(p *quictransport.Pool) []ConnectionDetail {
	st := p.Stats()
	d := ConnectionDetail{
		Transport:         TransportQUIC,
		Status:            "idle",
		ConnectivityState: "IDLE",
		HealthStatus:      "idle",
		Draining:          st.Draining > 0,
	}
	if st.Connected {
		d.ConnectivityState = "READY"
		d.HealthStatus = "healthy"
		if st.ActiveStreams > 0 {
			d.Load = uint32(min(st.ActiveStreams, int64(^uint32(0)))) // #nosec G115 -- bounded to (0, MaxUint32]
			d.Status = "active"
		}
		d.AgeSeconds = int64(st.Age / time.Second)
		d.BytesTx = st.BytesSent
		d.BytesRx = st.BytesReceived
		d.RTTMs = float64(st.RTT) / float64(time.Millisecond)
	} else if st.LastError != "" {
		d.ConnectivityState = "TRANSIENT_FAILURE"
		d.HealthStatus = "unhealthy"
	}
	return []ConnectionDetail{d}
}

func logQUICStatus(p *quictransport.Pool) {
	log.Println(quicConnectionStatus(p))
}
