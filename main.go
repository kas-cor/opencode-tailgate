package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type config struct {
	Host      string   `json:"host"`
	Listen    []string `json:"listen"`
	Upstream  string   `json:"upstream"`
	BackendID string   `json:"backend_id"`
	Devices   []string `json:"devices"`
}

func tailIP(ip netip.Addr) bool {
	return netip.MustParsePrefix("100.64.0.0/10").Contains(ip) || netip.MustParsePrefix("fd7a:115c:a1e0::/48").Contains(ip)
}

// Query the host daemon, never an identity supplied by the browser.
func identity(ctx context.Context, client *http.Client, addr string) string {
	req, err := http.NewRequestWithContext(ctx, "GET", "http://local-tailscaled.sock/localapi/v0/whois?proto=tcp&addr="+url.QueryEscape(addr), nil)
	if err != nil {
		return ""
	}
	res, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	var who struct{ Node struct{ StableID string } }
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&who) != nil {
		return ""
	}
	return who.Node.StableID
}

func browserOK(r *http.Request, host, name string) bool {
	if r.TLS == nil || r.TLS.ServerName != name || r.Host != host || r.URL.IsAbs() || !strings.HasPrefix(r.RequestURI, "/") || r.Method == "CONNECT" || r.Method == "TRACE" {
		return false
	}
	origin := r.Header.Get("Origin")
	if len(r.Header.Values("Origin")) > 1 || origin != "" && origin != "https://"+host {
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	if site != "" && site != "none" && site != "same-origin" {
		return r.Method == "GET" && r.RequestURI == "/" && r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
	}
	return origin == "https://"+host || (r.Method == "GET" || r.Method == "HEAD") && r.Header.Get("Upgrade") == ""
}

var quiet = log.New(io.Discard, "", 0)

func gateway(c config, socket, password string) (http.Handler, error) {
	bad := errors.New("invalid host, upstream, credentials or device list")
	name, port, e := net.SplitHostPort(c.Host)
	n, _ := strconv.Atoi(port)
	if e != nil || name == "" || n < 1024 || n > 65535 || len(c.Devices) == 0 || password == "" {
		return nil, bad
	}
	target, e := url.Parse(c.Upstream)
	if e != nil || target.Scheme != "http" || target.User != nil || target.RequestURI() != "/" || target.Fragment != "" {
		return nil, bad
	}
	addr, e := netip.ParseAddrPort(target.Host)
	if e != nil || addr.Port() == 0 || addr.Addr().Zone() != "" {
		return nil, bad
	}
	remote := !addr.Addr().IsLoopback()
	if remote && (!tailIP(addr.Addr()) || strings.TrimSpace(c.BackendID) == "") {
		return nil, bad
	}
	allowed := map[string]bool{}
	for _, id := range c.Devices {
		if strings.TrimSpace(id) == "" || id == "*" {
			return nil, bad
		}
		allowed[id] = true
	}
	who := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
	proxy := httputil.ReverseProxy{Transport: &http.Transport{ResponseHeaderTimeout: 90 * time.Second, DialContext: (&net.Dialer{Timeout: 8 * time.Second}).DialContext}, ErrorLog: quiet, FlushInterval: -1, Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(target)
		p.Out.Host = c.Host
		if p.In.URL.Path == "/" || p.In.URL.Path == "/site.webmanifest" || strings.Contains(p.In.Header.Get("Accept"), "text/html") || p.In.Header.Get("Sec-Fetch-Dest") == "document" {
			p.Out.Header.Set("Accept-Encoding", "identity")
			p.Out.Header.Del("If-None-Match")
			p.Out.Header.Del("If-Modified-Since")
		}
		p.Out.Header.Del("Cookie")
		p.Out.Header.Del("Proxy-Authorization")
		p.Out.SetBasicAuth("opencode", password)
	}, ModifyResponse: func(resp *http.Response) error {
		h := resp.Header
		h.Del("Set-Cookie")
		h.Del("WWW-Authenticate")
		h.Del("Access-Control-Allow-Origin")
		h.Set("X-Frame-Options", "DENY")
		h.Add("Content-Security-Policy", "frame-ancestors 'none'")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		return brand(resp, name)
	}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, e := netip.ParseAddrPort(r.RemoteAddr)
		if e != nil || !tailIP(peer.Addr()) || !browserOK(r, c.Host, name) || !allowed[identity(r.Context(), who, r.RemoteAddr)] {
			http.Error(w, "Forbidden", 403)
			return
		}
		if remote && identity(r.Context(), who, target.Host) != c.BackendID {
			http.Error(w, "Backend identity unavailable", 502)
			return
		}
		if r.Method == "GET" && (r.URL.Path == "/tailgate-title.js" || r.URL.Path == "/sw.js") {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if r.URL.Path == "/sw.js" {
				io.WriteString(w, networkWorker)
			} else {
				io.WriteString(w, titleJS)
			}
			return
		}
		proxy.ServeHTTP(w, r)
	}), nil
}

// Workbox pins the original HTML and manifest by integrity hash. Replace its
// registration at the same URL so old installs stop serving the unbranded
// shell. No fetch handler: use the network without clearing any user data.
const networkWorker = `self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));`

// OpenCode replaces its preload title during hydration and on session changes.
// Serve this script from the same origin to preserve the upstream CSP.
const titleJS = `(() => {
  const prefix = location.hostname.split('.')[0] + ' - ';
  function update() {
    const title = document.querySelector('head > title');
    if (title && title.textContent && !title.textContent.startsWith(prefix)) {
      title.textContent = prefix + title.textContent;
    }
  }
  new MutationObserver(update).observe(document.head, {childList:true, subtree:true, characterData:true});
  update();
})();`

func brand(resp *http.Response, name string) error {
	r, h := resp.Request, resp.Header
	if r.Method != "GET" || resp.StatusCode != 200 || h.Get("Content-Encoding") != "" || h.Values("Content-Disposition") != nil {
		return nil
	}
	typ, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	manifest := r.URL.Path == "/site.webmanifest" && (typ == "application/manifest+json" || typ == "application/json")
	if !manifest && typ != "text/html" {
		return nil
	}
	const limit = 1 << 20
	if resp.ContentLength > limit {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if len(b) > limit {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(b), resp.Body), resp.Body}
		return nil
	}
	resp.Body.Close()
	label, _, _ := strings.Cut(name, ".")
	app := label + " - OpenCode"
	if manifest {
		var m map[string]json.RawMessage
		if json.Unmarshal(b, &m) == nil && m != nil {
			title, _ := json.Marshal(app)
			m["name"] = title
			m["short_name"] = title
			b, err = json.Marshal(m)
			if err != nil {
				return err
			}
		}
	} else {
		before, rest, opened := bytes.Cut(b, []byte("<head>"))
		head, after, closed := bytes.Cut(rest, []byte("</head>"))
		title := []byte(`<title data-sm>OpenCode</title>`)
		link := []byte(`<link rel="manifest" href="/site.webmanifest"`)
		if !opened || !closed || !bytes.Contains(head, title) || !bytes.Contains(head, link) {
			resp.Body = io.NopCloser(bytes.NewReader(b))
			return nil
		}
		head = bytes.Replace(head, title, []byte("<title data-sm>"+html.EscapeString(app)+"</title>"), 1)
		script := []byte(`<script defer src="/tailgate-title.js"></script></head>`)
		b = bytes.Join([][]byte{before, []byte("<head>"), head, script, after}, nil)
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	h.Set("Content-Length", strconv.Itoa(len(b)))
	h.Del("ETag")
	h.Del("Last-Modified")
	h.Del("Accept-Ranges")
	return nil
}

func main() {
	f, e := os.Open("/private/config.json")
	if e != nil {
		log.Fatal("missing config")
	}
	defer f.Close()
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	var c config
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF || len(c.Listen) == 0 {
		log.Fatal("invalid config")
	}
	secret, e := os.ReadFile("/private/password")
	if e != nil {
		log.Fatal("missing password file")
	}
	handler, e := gateway(c, "/run/tailscaled.sock", strings.TrimRight(string(secret), "\r\n"))
	if e != nil {
		log.Fatal(e)
	}
	name, port, _ := net.SplitHostPort(c.Host)
	pair, e := tls.LoadX509KeyPair("/private/tls.crt", "/private/tls.key")
	if e != nil || pair.Leaf == nil || pair.Leaf.VerifyHostname(name) != nil || time.Now().After(pair.Leaf.NotAfter) || time.Now().Before(pair.Leaf.NotBefore) {
		log.Fatal("invalid TLS certificate or key")
	}
	for _, s := range c.Listen {
		ip, e := netip.ParseAddr(s)
		if e != nil || !tailIP(ip) || ip.Zone() != "" {
			log.Fatal("expected Tailscale listener IP")
		}
	}
	for _, s := range c.Listen {
		go func() {
			srv := http.Server{Addr: net.JoinHostPort(s, port), Handler: handler, ErrorLog: quiet, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}}
			if srv.ListenAndServeTLS("", "") != nil {
				log.Fatal("listener failed")
			}
		}()
	}
	select {}
}
