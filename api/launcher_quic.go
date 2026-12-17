package api

import (
	"crypto/tls"
	"log"
	"time"

	quictransport "github.com/SuzukiHonoka/spaceship/v2/internal/transport/quic"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/server"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/config"
	clientcfg "github.com/SuzukiHonoka/spaceship/v2/pkg/config/client"
)

// newQUICServer builds the optional QUIC listener over the gRPC server's
// handlers, so both carriers enforce one set of users, limits and counters.
func newQUICServer(s *server.Server, cfg *config.MixedConfig) (*quictransport.Server, error) {
	q := cfg.Server.QUIC
	cert, err := tls.LoadX509KeyPair(cfg.SSL.PublicKey, cfg.SSL.PrivateKey)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(cfg.Users))
	for _, u := range cfg.Users {
		if u != nil {
			ids = append(ids, u.UUID)
		}
	}
	users, skipped := quictransport.UserTable(ids)
	if len(skipped) > 0 {
		log.Printf("quic: %d user id(s) are not UUIDs and can only use gRPC", len(skipped))
	}
	return quictransport.NewServer(quictransport.ServerConfig{
		Handler:            s,
		Users:              users,
		TLS:                &tls.Config{Certificates: []tls.Certificate{cert}},
		ALPN:               q.ALPN,
		MaxIdleTimeout:     time.Duration(q.MaxIdleTimeoutSeconds) * time.Second,
		MaxIncomingStreams: int64(q.MaxIncomingStreams),
		MaxConnections:     q.MaxConnections,
		EnableDatagrams:    q.DatagramsEnabled(),
	})
}

// quicOptions converts a normalized client quic section.
func quicOptions(q *clientcfg.QUIC) client.QUICOptions {
	if q == nil {
		return client.QUICOptions{EnableDatagrams: true}
	}
	return client.QUICOptions{
		EnableDatagrams: q.DatagramsEnabled(),
		KeepAlive:       time.Duration(q.KeepaliveSeconds) * time.Second,
		MaxIdleTimeout:  time.Duration(q.MaxIdleTimeoutSeconds) * time.Second,
		ALPN:            q.ALPN,
	}
}
