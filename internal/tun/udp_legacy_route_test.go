package tun

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/sniff"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

// recordingPacketRoute is an egress with only the legacy PacketDialer, so UDP
// through it always takes the 4-tuple path. It records every target dialed.
type recordingPacketRoute struct {
	name string

	mu      sync.Mutex
	targets []string
}

func (r *recordingPacketRoute) String() string { return r.name }

func (r *recordingPacketRoute) Proxy(context.Context, string, chan<- string, io.Writer, io.Reader) error {
	return errors.New("test: TCP not supported")
}

func (r *recordingPacketRoute) Dial(string, string) (net.Conn, error) {
	return nil, errors.New("test: TCP not supported")
}

func (r *recordingPacketRoute) Close() error { return nil }

func (r *recordingPacketRoute) DialPacket(network, addr string) (net.PacketConn, error) {
	r.mu.Lock()
	r.targets = append(r.targets, addr)
	r.mu.Unlock()
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
}

func (r *recordingPacketRoute) dialed() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.targets...)
}

var _ transport.PacketDialer = (*recordingPacketRoute)(nil)

// TestUDPLegacyPathKeepsQUICSNIRoute verifies that a flow on the 4-tuple path
// (APD mapping, or an egress without packet sessions under EIM) uses the
// egress chosen from the QUIC Initial's SNI rather than re-routing by IP.
func TestUDPLegacyPathKeepsQUICSNIRoute(t *testing.T) {
	for _, mapping := range []UDPMappingMode{UDPMappingAPD, UDPMappingEIM} {
		t.Run(string(mapping), func(t *testing.T) {
			proxyRoute := &recordingPacketRoute{name: "rpc"}
			directRoute := &recordingPacketRoute{name: "direct"}
			service, peer, peerNIC := newLinkedService(t, Config{
				MaxConnections: 8,
				MaxUDPSessions: 4,
				UDPMapping:     mapping,
				UDPFiltering:   UDPFilteringEIF,
				UDPIdleTimeout: 5 * time.Second,
			})
			var (
				mu   sync.Mutex
				keys []string
			)
			service.setResolveRoute(func(key string) (transport.Transport, error) {
				mu.Lock()
				keys = append(keys, key)
				mu.Unlock()
				if key == "http3.example.org" {
					return proxyRoute, nil
				}
				return directRoute, nil
			})

			initial, err := sniff.BuildQUICInitial("http3.example.org", sniff.QUICVersion1)
			if err != nil {
				t.Fatalf("BuildQUICInitial: %v", err)
			}
			virtualIP := netip.MustParseAddr("198.51.100.46")
			client := dialTUNClient(t, peer, peerNIC, 48200)
			if _, err := client.WriteTo(initial, &net.UDPAddr{IP: net.IP(virtualIP.AsSlice()), Port: 443}); err != nil {
				t.Fatalf("write Initial: %v", err)
			}

			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) && len(proxyRoute.dialed())+len(directRoute.dialed()) == 0 {
				time.Sleep(5 * time.Millisecond)
			}
			if got := directRoute.dialed(); len(got) != 0 {
				t.Fatalf("direct dialed %v; the flow must use the SNI-selected egress", got)
			}
			if got := proxyRoute.dialed(); len(got) != 1 || got[0] != "198.51.100.46:443" {
				t.Fatalf("proxy dials = %v, want [198.51.100.46:443]", got)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(keys) != 1 || keys[0] != "http3.example.org" {
				t.Fatalf("route lookups = %v, want only the sniffed name", keys)
			}
		})
	}
}
