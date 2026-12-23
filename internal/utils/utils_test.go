package utils

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
)

type mockCloser struct {
	err error
}

func (m *mockCloser) Close() error {
	return m.err
}

func TestClose(t *testing.T) {
	// Should not panic
	Close(nil)
	Close(&mockCloser{nil})
	Close(&mockCloser{errors.New("fail")})
}

func TestIsBenignCloseError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, true},
		{"net.ErrClosed", net.ErrClosed, true},
		{"wrapped net.ErrClosed", errors.Join(errors.New("wrap"), net.ErrClosed), true},
		{"io.EOF", io.EOF, true},
		{"io.ErrClosedPipe", io.ErrClosedPipe, true},
		{"os.ErrClosed", os.ErrClosed, true},
		{"string use of closed", errors.New("close tcp 127.0.0.1:1->127.0.0.1:2: use of closed network connection"), true},
		{"connection reset", errors.New("read: connection reset by peer"), true},
		{"broken pipe", errors.New("write: broken pipe"), true},
		{"real failure", errors.New("permission denied"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isBenignCloseError(tt.err); got != tt.want {
				t.Fatalf("isBenignCloseError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestIsPeerReset(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"ECONNRESET", syscall.ECONNRESET, true},
		{"wrapped ECONNRESET", fmt.Errorf("read tcp: %w", syscall.ECONNRESET), true},
		{"EPIPE", syscall.EPIPE, true},
		{"wrapped EPIPE", fmt.Errorf("write tcp: %w", syscall.EPIPE), true},
		{"string reset", errors.New("read: connection reset by peer"), true},
		{"string broken pipe", errors.New("write: broken pipe"), true},
		{"io.EOF", io.EOF, false},
		{"other error", errors.New("i/o timeout"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsPeerReset(tt.err); got != tt.want {
				t.Fatalf("IsPeerReset(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestPrettyByteSize(t *testing.T) {
	tests := []struct {
		b    float64
		want string
	}{
		{512, "512B"},
		{1024, "1.00KiB"},
		{1024 * 1024, "1.00MiB"},
		{1.5 * 1024 * 1024 * 1024, "1.50GiB"},
	}
	for _, tt := range tests {
		if got := PrettyByteSize(tt.b); got != tt.want {
			t.Errorf("PrettyByteSize(%v) = %v, want %v", tt.b, got, tt.want)
		}
	}
}

func TestSplitHostPort(t *testing.T) {
	tests := []struct {
		s       string
		wantH   string
		wantP   uint16
		wantErr bool
	}{
		{"localhost:80", "localhost", 80, false},
		{"127.0.0.1:443", "127.0.0.1", 443, false},
		{"[::1]:8080", "::1", 8080, false},
		{"localhost:99999", "", 0, true},
		{"localhost", "", 0, true},
		{"localhost:abc", "", 0, true},
	}
	for _, tt := range tests {
		h, p, err := SplitHostPort(tt.s)
		if (err != nil) != tt.wantErr {
			t.Errorf("SplitHostPort(%q) error = %v, wantErr %v", tt.s, err, tt.wantErr)
			continue
		}
		if !tt.wantErr {
			if h != tt.wantH || p != tt.wantP {
				t.Errorf("SplitHostPort(%q) = %v, %v; want %v, %v", tt.s, h, p, tt.wantH, tt.wantP)
			}
		}
	}
}
