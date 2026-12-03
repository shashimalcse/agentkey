package main

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"testing"

	"github.com/shashimalcse/agentkey/internal/paths"
)

func TestOlderVersion(t *testing.T) {
	for _, c := range []struct {
		a, b  string
		older bool
	}{
		{"0.6.0", "0.7.0", true},
		{"0.6.9", "0.7.0", true},
		{"0.9.0", "0.10.0", true}, // numeric, not string, order
		{"v1.2.3", "1.2.4", true},
		{"0.7.0", "0.7.0", false},
		{"0.8.0", "0.7.0", false},
		{"1.0.0", "0.99.99", false},
		{"", "0.7.0", false}, // unknown: leave the daemon running
		{"0.7", "0.7.0", false},
		{"0.7.0-dev", "0.7.1", false},
	} {
		if got := olderVersion(c.a, c.b); got != c.older {
			t.Errorf("olderVersion(%q, %q) = %v, want %v", c.a, c.b, got, c.older)
		}
	}
}

func TestDaemonVersion(t *testing.T) {
	data := shortTempDir(t)
	c := &cli{data: data}
	if v := c.daemonVersion(); v != "" {
		t.Fatalf("no daemon, got version %q", v)
	}
	l, err := net.Listen("unix", paths.Socket(data))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"version": "0.1.0"})
	})}
	go srv.Serve(l)
	defer srv.Close()
	if v := c.daemonVersion(); v != "0.1.0" {
		t.Fatalf("daemonVersion = %q", v)
	}
}

// shortTempDir is a temp dir short enough for a unix socket path (104 bytes on macOS).
func shortTempDir(t *testing.T) string {
	d, err := os.MkdirTemp("/tmp", "ak")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}
