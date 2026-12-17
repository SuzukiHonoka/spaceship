package sniff

import (
	"bytes"
	"io"
	"testing"
)

func TestPeekProto(t *testing.T) {
	tests := []struct {
		name  string
		data  []byte
		proto string
	}{
		{"http", []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), ProtoHTTP},
		{"tls", BuildClientHello("example.com"), ProtoTLS},
		{"other", bytes.Repeat([]byte{0x42}, 64), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, proto, replay := PeekProto(bytes.NewReader(tt.data), 0, true)
			if proto != tt.proto {
				t.Fatalf("proto = %q, want %q", proto, tt.proto)
			}
			got, err := io.ReadAll(replay)
			if err != nil || !bytes.Equal(got, tt.data) {
				t.Fatalf("replay = %d bytes, %v", len(got), err)
			}
			if _, proto, _ := PeekProto(bytes.NewReader(tt.data), 0, false); proto != "" {
				t.Fatalf("proto without wantProto = %q", proto)
			}
		})
	}
}
