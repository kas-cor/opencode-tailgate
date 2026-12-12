package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestWebAppName(t *testing.T) {
	for _, x := range []struct{ path, kind, body string }{
		{"/", "text/html; charset=utf-8", `<head><title data-sm>OpenCode</title><link rel="manifest" href="/site.webmanifest" crossorigin="use-credentials" /></head>`},
		{"/site.webmanifest", "application/manifest+json", `{"name":"OpenCode","short_name":"OpenCode","id":"/","start_url":"/"}`},
		{"/api/info", "application/json", `{"name":"OpenCode"}`},
	} {
		r := httptest.NewRequest("GET", x.path, nil)
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", x.kind)
		w.Header().Set("ETag", "old")
		io.WriteString(w, x.body)
		resp := w.Result()
		resp.Request = r
		if err := brand(resp, "studio.example.test"); err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		switch x.path {
		case "/":
			if !strings.Contains(string(b), `<title data-sm>studio - OpenCode</title>`) || !strings.Contains(string(b), `/tailgate-title.js`) {
				t.Fatal(string(b))
			}
		case "/site.webmanifest":
			var m map[string]string
			if json.Unmarshal(b, &m) != nil || m["name"] != "studio - OpenCode" || m["short_name"] != m["name"] || m["id"] != "/" || m["start_url"] != "/" {
				t.Fatal(string(b))
			}
		default:
			if string(b) != x.body {
				t.Fatal("API changed")
			}
			continue
		}
		if resp.Header.Get("ETag") != "" || resp.ContentLength != int64(len(b)) {
			t.Fatal("stale headers")
		}
	}
}

func TestBrandPreservesHTML(t *testing.T) {
	const title = `<title data-sm>OpenCode</title>`
	const link = `<link rel="manifest" href="/site.webmanifest">`
	for _, x := range []struct{ name, body, disposition string }{
		{"unrelated", `<head><title>Other</title></head>`, ""},
		{"plain title", `<head><title>OpenCode</title>` + link + `</head>`, ""},
		{"path only", `<head>` + title + `<script>"/site.webmanifest"</script></head>`, ""},
		{"outside head", `<head>` + title + `</head><body>` + link + `</body>`, ""},
		{"attachment", `<head>` + title + link + `</head>`, "attachment"},
	} {
		t.Run(x.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("ETag", "old")
			w.Header().Set("Accept-Ranges", "bytes")
			if x.disposition != "" {
				w.Header().Set("Content-Disposition", x.disposition)
			}
			io.WriteString(w, x.body)
			resp := w.Result()
			resp.Request = httptest.NewRequest("GET", "/", nil)
			headers, length := resp.Header.Clone(), resp.ContentLength
			if err := brand(resp, "studio.example.test"); err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(resp.Body)
			if err != nil || string(b) != x.body || resp.ContentLength != length || !reflect.DeepEqual(resp.Header, headers) {
				t.Fatalf("unexpected response: %q %v length=%d err=%v", b, resp.Header, resp.ContentLength, err)
			}
		})
	}
}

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
	for _, path := range []string{"/sw.js", "/tailgate-title.js"} {
		for ip, want := range map[string]int{"100.64.0.1": 200, "100.64.0.2": 403} {
			r := httptest.NewRequest("GET", path, nil)
			r.Host, r.RemoteAddr = c.Host, ip+":1234"
			r.TLS = &tls.ConnectionState{ServerName: "demo.example"}
			w := httptest.NewRecorder()
			gate.ServeHTTP(w, r)
			if w.Code != want || want == 200 && w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s: status %d, want %d", path, w.Code, want)
			}
			if path == "/sw.js" && want == 200 && !strings.Contains(w.Body.String(), "skipWaiting") {
				t.Fatal("stale worker not superseded")
			}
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
