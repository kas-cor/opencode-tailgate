package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestGateway(t *testing.T) {
	var hits int
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		u, p, ok := r.BasicAuth()
		if !ok || u != "opencode" || p != "fixture" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Forwarded-For") != "" {
			t.Error("unsafe upstream headers")
		}
		w.Header().Set("Set-Cookie", "test=1")
		w.WriteHeader(204)
	}))
	defer app.Close()
	sock := filepath.Join(t.TempDir(), "who.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	who := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/localapi/v0/whois" || r.URL.Query().Get("addr") != "100.64.0.1:1234" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"Node":{"StableID":"test-device"}}`)
	})}
	go who.Serve(l)
	defer who.Close()
	c := config{Host: "demo.example:8443", Upstream: app.URL, Devices: []string{"test-device"}}
	gate, err := gateway(c, sock, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	check := func(ip, site, origin string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/info", nil)
		r.RemoteAddr = ip + ":1234"
		r.Host = c.Host
		r.TLS = &tls.ConnectionState{ServerName: "demo.example"}
		r.Header.Set("X-Forwarded-For", "100.64.0.1")
		r.Header.Set("Cookie", "old=1")
		r.Header.Set("Sec-Fetch-Site", site)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("got %d want %d", w.Code, want)
		}
	}
	check("100.64.0.1", "same-origin", "", 204)
	check("100.64.0.2", "same-origin", "", 403)
	check("100.64.0.1", "cross-site", "", 403)
	check("100.64.0.1", "same-origin", "https://other.example", 403)
	c.Devices = []string{"different"}
	gate, err = gateway(c, sock, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	check("100.64.0.1", "same-origin", "", 403)
	c.Devices = []string{"test-device"}
	gate, err = gateway(c, sock, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	who.Close()
	check("100.64.0.1", "same-origin", "", 403)
	if hits != 1 {
		t.Fatal(hits)
	}
}
func TestRejectConfig(t *testing.T) {
	c := config{Host: "demo.example:8443", Devices: []string{"fixture"}}
	for _, s := range []string{"http://example.com:80", "http://0.0.0.0:8080", "http://100.64.0.2:4096", "http://localhost:0", "http://127.0.0.1:4096/path"} {
		c.Upstream = s
		if _, err := gateway(c, "", "fixture"); err == nil {
			t.Fatal(s)
		}
	}
	c.Upstream = "http://127.0.0.1:4096"
	c.Devices = nil
	if _, err := gateway(c, "", "fixture"); err == nil {
		t.Fatal("empty list")
	}
}
