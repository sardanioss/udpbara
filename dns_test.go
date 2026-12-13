package udpbara

import (
	"context"
	"net"
	"testing"
)

func TestDialContextLocalDNS(t *testing.T) {
	tests := []struct {
		name        string
		disable     bool
		wantLookups int
		wantKeys    []string
	}{
		{"default resolves locally", false, 1, []string{"example.com:443", "192.0.2.1:443"}},
		{"DisableLocalDNS skips the lookup", true, 0, []string{"example.com:443"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookups := 0
			orig := lookupIPAddr
			lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
				lookups++
				return []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}}, nil
			}
			defer func() { lookupIPAddr = orig }()

			cfg := DefaultConfig()
			cfg.DisableLocalDNS = tt.disable
			tunnel := &Tunnel{
				config:  cfg,
				conns:   make(map[string][]*tunnelConn),
				closeCh: make(chan struct{}),
			}
			tunnel.running.Store(true)
			defer tunnel.Close()

			conn, err := tunnel.DialContext(context.Background(), "example.com:443")
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			defer conn.Close()

			if lookups != tt.wantLookups {
				t.Errorf("lookups = %d, want %d", lookups, tt.wantLookups)
			}
			tunnel.connsMu.RLock()
			defer tunnel.connsMu.RUnlock()
			if len(tunnel.conns) != len(tt.wantKeys) {
				t.Errorf("dispatch keys = %v, want %v", tunnel.conns, tt.wantKeys)
			}
			for _, key := range tt.wantKeys {
				if len(tunnel.conns[key]) != 1 {
					t.Errorf("no connection under key %q", key)
				}
			}
		})
	}
}
