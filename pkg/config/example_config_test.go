package config

import (
	"path/filepath"
	"testing"
)

func TestExampleConfigs(t *testing.T) {
	client := loadExample(t, filepath.Join("..", "..", "config-client-example.json"))
	if client.Role != RoleClient {
		t.Fatalf("client role = %q", client.Role)
	}
	if client.ServerAddr == "" || client.UUID == "" {
		t.Fatal("client example is missing server_addr or uuid")
	}
	if !client.EnableTLS {
		t.Fatal("client example must enable tls")
	}
	if client.TLSFingerprint == "" {
		t.Fatal("client example must set tls_fingerprint")
	}
	if len(client.Routes) < 2 || !routesHasDefault(client.Routes) {
		t.Fatalf("client example routes = %#v, want a specific rule and a default", client.Routes)
	}
	if err := client.Apply(); err != nil {
		t.Fatalf("client example Apply() = %v", err)
	}

	server := loadExample(t, filepath.Join("..", "..", "config-server-example.json"))
	if server.Role != RoleServer {
		t.Fatalf("server role = %q", server.Role)
	}
	if server.Listen == "" {
		t.Fatal("server example is missing listen")
	}
	if server.SSL == nil || server.SSL.PublicKey == "" || server.SSL.PrivateKey == "" {
		t.Fatal("server example must set ssl.cert and ssl.key")
	}
	if len(server.Users) == 0 || server.Users[0] == nil || server.Users[0].UUID == "" {
		t.Fatal("server example must declare at least one user uuid")
	}
	if err := server.Apply(); err != nil {
		t.Fatalf("server example Apply() = %v", err)
	}
}

func loadExample(t *testing.T, path string) *MixedConfig {
	t.Helper()
	cfg, err := NewFromConfigFile(path)
	if err != nil {
		t.Fatalf("load %s: %v", path, err)
	}
	if cfg == nil {
		t.Fatalf("load %s: nil config", path)
	}
	return cfg
}
