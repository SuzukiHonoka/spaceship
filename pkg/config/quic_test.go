package config

import (
	"strings"

	"github.com/SuzukiHonoka/spaceship/v2/internal/tun"
	"testing"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
)

const quicClientBase = `"role":"client","log":"skip","uuid":"3a1f6c2e-9b4d-4e8a-b7c5-1d2e3f4a5b6c","server_addr":"example.com:443"`
const quicServerBase = `"role":"server","log":"skip","listen":"127.0.0.1:8443","users":[{"uuid":"3a1f6c2e-9b4d-4e8a-b7c5-1d2e3f4a5b6c"}]`

func TestServerQUICDefaultsAndValidation(t *testing.T) {
	cfg, err := NewFromString("{" + quicServerBase + `,"ssl":{"cert":"c.pem","key":"k.pem"},"quic":{"enabled":true}}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); err != nil {
		t.Fatal(err)
	}
	q := cfg.Server.QUIC
	if q == nil || !q.Enabled || q.Listen != "127.0.0.1:8443" || q.MaxIdleTimeoutSeconds != 60 ||
		q.MaxIncomingStreams != 1024 || q.MaxConnections != 4096 || q.ALPN != "h3" || !q.DatagramsEnabled() {
		t.Fatalf("server quic defaults = %+v", q)
	}
	if cfg.Client.QUIC != nil {
		t.Fatal("server quic decoded into the client section")
	}

	for _, section := range []string{
		`"quic":{"enabled":true}`, // no ssl
		`"ssl":{"cert":"c","key":"k"},"quic":{"enabled":true,"max_incoming_streams":70000}`,
		`"ssl":{"cert":"c","key":"k"},"quic":{"enabled":true,"max_connections":-1}`,
		`"ssl":{"cert":"c","key":"k"},"quic":{"enabled":true,"max_idle_timeout_seconds":601}`,
		`"ssl":{"cert":"c","key":"k"},"quic":{"enabled":true,"alpn":" h3"}`,
		`"ssl":{"cert":"c","key":"k"},"quic":{"enabled":true,"listen":"no-port"}`,
		`"ssl":{"cert":"c","key":"k"},"transport":"quic"`,
	} {
		cfg, err := NewFromString("{" + quicServerBase + "," + section + "}")
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Apply(); err == nil {
			t.Errorf("accepted server config with %s", section)
		}
	}
	// A client-only field in the server's quic section is a decode error.
	if _, err := NewFromString("{" + quicServerBase + `,"quic":{"enabled":true,"keepalive_seconds":5}}`); err == nil {
		t.Error("server quic accepted keepalive_seconds")
	}
}

func TestClientQUICTransportValidation(t *testing.T) {
	cfg, err := NewFromString("{" + quicClientBase + `,"tls":true,"transport":"quic","quic":{"keepalive_seconds":10,"enable_datagrams":false}}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); err != nil {
		t.Fatal(err)
	}
	q := cfg.Client.QUIC
	if cfg.Transport != "quic" || q == nil || q.KeepaliveSeconds != 10 || q.MaxIdleTimeoutSeconds != 60 ||
		q.ALPN != "h3" || q.DatagramsEnabled() {
		t.Fatalf("client quic = %q %+v", cfg.Transport, q)
	}
	if cfg.Server.QUIC != nil {
		t.Fatal("client quic decoded into the server section")
	}

	for _, fields := range []string{
		`"transport":"quic"`, // no tls
		`"tls":true,"transport":"quic","tls_fingerprint":"chrome"`,
		`"tls":true,"transport":"quic","quic":{"keepalive_seconds":60}`,
		`"tls":true,"transport":"quic","quic":{"max_idle_timeout_seconds":-5}`,
		`"tls":true,"transport":"http3"`,
		`"tls":true,"quic":{"keepalive_seconds":5}`, // quic without transport quic
	} {
		cfg, err := NewFromString("{" + quicClientBase + "," + fields + "}")
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Apply(); err == nil {
			t.Errorf("accepted client config with %s", fields)
		}
	}
	if _, err := NewFromString("{" + quicClientBase + `,"tls":true,"transport":"quic","quic":{"enabled":true}}`); err == nil {
		t.Error("client quic accepted the server-only enabled field")
	}
	noAddr, err := NewFromString(`{"role":"client","log":"skip","uuid":"valid","transport":"quic"}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := noAddr.Apply(); err == nil {
		t.Error("accepted transport without server_addr")
	}
}

func TestOutboundQUICUsesTopLevelDefaults(t *testing.T) {
	const ob = `"outbounds":{"q":{"server_addr":"q.example:443","uuid":"3a1f6c2e-9b4d-4e8a-b7c5-1d2e3f4a5b6c","tls":true,"transport":"quic"},` +
		`"own":{"server_addr":"o.example:443","uuid":"3a1f6c2e-9b4d-4e8a-b7c5-1d2e3f4a5b6c","tls":true,"transport":"quic","quic":{"keepalive_seconds":3}},` +
		`"g":{"server_addr":"g.example:443","uuid":"3a1f6c2e-9b4d-4e8a-b7c5-1d2e3f4a5b6c","tls":true}}`
	cfg, err := NewFromString("{" + quicClientBase + `,"quic":{"keepalive_seconds":7},` + ob + "}")
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != "grpc" {
		t.Fatalf("legacy transport = %q, want grpc", cfg.Transport)
	}
	if q := cfg.Outbounds["q"]; q.Transport != "quic" || q.QUIC == nil || q.QUIC.KeepaliveSeconds != 7 {
		t.Fatalf("outbound q = %+v / %+v", q, q.QUIC)
	}
	if o := cfg.Outbounds["own"]; o.QUIC == nil || o.QUIC.KeepaliveSeconds != 3 {
		t.Fatalf("outbound own quic = %+v", o.QUIC)
	}
	if g := cfg.Outbounds["g"]; g.Transport != "grpc" || g.QUIC != nil {
		t.Fatalf("outbound g = %+v", g)
	}

	bad, err := NewFromString("{" + quicClientBase + `,"outbounds":{"q":{"server_addr":"q.example:443","uuid":"3a1f6c2e-9b4d-4e8a-b7c5-1d2e3f4a5b6c","tls":true,"transport":"quic","pool":{"max_conn_age":60}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.Apply(); err == nil || !strings.Contains(err.Error(), "pool") {
		t.Fatalf("pool on a quic outbound = %v, want rejection", err)
	}
}

// TestRejectedQUICPreservesPolicy is the release-checklist rollback test: a
// bad quic section must leave process policy and the config value untouched.
func TestRejectedQUICPreservesPolicy(t *testing.T) {
	buffer, service := transport.GetBufferSize(), rpc.GetServiceName()
	for _, body := range []string{
		quicClientBase + `,"buffer":128,"path":"rejected-service","transport":"quic"`,
		quicClientBase + `,"buffer":128,"path":"rejected-service","tls":true,"transport":"quic","quic":{"keepalive_seconds":999}`,
		quicServerBase + `,"buffer":128,"path":"rejected-service","quic":{"enabled":true}`,
	} {
		cfg, err := NewFromString("{" + body + "}")
		if err != nil {
			t.Fatal(err)
		}
		before := cfg.Transport
		if err := cfg.Apply(); err == nil {
			t.Fatalf("accepted %s", body)
		}
		if transport.GetBufferSize() != buffer || rpc.GetServiceName() != service {
			t.Fatalf("failed Apply changed process policy: %s", body)
		}
		if cfg.Transport != before {
			t.Fatalf("failed Apply rewrote transport to %q", cfg.Transport)
		}
		if cfg.Server.QUIC != nil && cfg.Server.QUIC.MaxIncomingStreams != 0 {
			t.Fatal("failed Apply committed server quic defaults")
		}
	}
}

func TestTUNMuxRequirementSkipsQUICOutbounds(t *testing.T) {
	if !tun.Supported() {
		t.Skip("TUN is not supported on this platform")
	}
	const tunSection = `"tun":{"name":"spaceship0","dns_hijack":{"enabled":true}}`
	apply := func(fields string) (*MixedConfig, error) {
		mux := `"mux":1,`
		if strings.Contains(fields, "outbounds") {
			mux = ""
		}
		cfg, err := NewFromString("{" + quicClientBase + `,"tls":true,` + mux + tunSection + fields + "}")
		if err != nil {
			return nil, err
		}
		return cfg, cfg.Apply()
	}
	if _, err := apply(""); err == nil || !strings.Contains(err.Error(), "too small for tun capacity") {
		t.Fatalf("gRPC mux 1 with TUN = %v, want the capacity rejection", err)
	}
	cfg, err := apply(`,"transport":"quic"`)
	if err != nil {
		t.Fatalf("QUIC mux 1 with TUN = %v", err)
	}
	if cfg.Mux != 1 {
		t.Fatalf("QUIC mux = %d, want it left at 1", cfg.Mux)
	}

	const obs = `,"outbounds":{"q":{"server_addr":"q.example:443","uuid":"3a1f6c2e-9b4d-4e8a-b7c5-1d2e3f4a5b6c","tls":true,"transport":"quic","mux":1},` +
		`"g":{"server_addr":"g.example:443","uuid":"3a1f6c2e-9b4d-4e8a-b7c5-1d2e3f4a5b6c","tls":true}}`
	cfg, err = apply(obs)
	if err != nil {
		t.Fatalf("QUIC outbound mux 1 with TUN = %v", err)
	}
	if q := cfg.Outbounds["q"]; q.Mux != 1 {
		t.Fatalf("QUIC outbound mux = %d, want 1", q.Mux)
	}
	if g := cfg.Outbounds["g"]; g.Mux < 2 {
		t.Fatalf("gRPC outbound mux = %d, want it raised for TUN", g.Mux)
	}
	if _, err := apply(`,"outbounds":{"g":{"server_addr":"g.example:443","uuid":"3a1f6c2e-9b4d-4e8a-b7c5-1d2e3f4a5b6c","tls":true,"mux":1}}`); err == nil ||
		!strings.Contains(err.Error(), `outbound "g" mux 1`) {
		t.Fatalf("gRPC outbound mux 1 with TUN = %v, want the capacity rejection", err)
	}
}
