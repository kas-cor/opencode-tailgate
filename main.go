package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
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
		return nil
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
		proxy.ServeHTTP(w, r)
	}), nil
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
