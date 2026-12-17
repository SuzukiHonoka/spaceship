package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	rpcclient "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/config"
)

func writeLoopbackCert(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "spaceship.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"spaceship.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// TestLaunchServesQUICForAQUICClient launches a server with quic enabled and a
// client with transport quic from JSON, and checks the client's legacy outbound
// reaches the server over QUIC.
func TestLaunchServesQUICForAQUICClient(t *testing.T) {
	t.Cleanup(transport.EnableIPv6)
	certPath, keyPath := writeLoopbackCert(t)
	addr := pickFreeAddr(t)

	serverCfg, err := config.NewFromString(fmt.Sprintf(`{"role":"server","log":"skip","listen":%q,
		"ssl":{"cert":%q,"key":%q},"users":[{"uuid":%q}],"quic":{"enabled":true}}`, addr, certPath, keyPath, testUserUUID))
	if err != nil {
		t.Fatal(err)
	}
	srv := NewLauncher()
	srv.SkipInternalLogging()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.Launch(serverCfg) }()
	t.Cleanup(func() {
		srv.Stop()
		select {
		case err := <-srvDone:
			if err != nil {
				t.Errorf("server Launch() = %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("server did not stop")
		}
	})
	waitDialable(t, addr)

	socks := pickFreeAddr(t)
	clientCfg, err := config.NewFromString(fmt.Sprintf(`{"role":"client","log":"skip","server_addr":%q,"host":"spaceship.test",
		"uuid":%q,"tls":true,"transport":"quic","quic":{"keepalive_seconds":5},"listen_socks":%q,"cas":[%q]}`, addr, testUserUUID, socks, certPath))
	if err != nil {
		t.Fatal(err)
	}
	cl := NewLauncher()
	cl.SkipInternalLogging()
	clDone := make(chan error, 1)
	go func() { clDone <- cl.Launch(clientCfg) }()
	t.Cleanup(func() {
		cl.Stop()
		select {
		case <-clDone:
		case <-time.After(10 * time.Second):
			t.Error("client did not stop")
		}
	})
	waitDialable(t, socks)

	if err := rpcclient.Probe(rpcclient.ProxyPool); err != nil {
		t.Fatalf("Probe over QUIC = %v", err)
	}
	details := rpcclient.GetConnectionDetails()
	if len(details) != 1 || details[0].Transport != rpcclient.TransportQUIC || details[0].ConnectivityState != "READY" {
		t.Fatalf("connection details = %+v", details)
	}
}
