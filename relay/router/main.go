package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Route struct {
	Base  int    `json:"base"`
	Label string `json:"label"`
}
type lookup func(context.Context, string) (Route, error)

var invalid = errors.New("invalid route or handshake")
var valid = regexp.MustCompile("^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$")
var generated = regexp.MustCompile("^[a-f0-9]{16}$")
var apiClient = &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func resolver(endpoint string) lookup {
	return func(ctx context.Context, name string) (Route, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(name))
		if err != nil {
			return Route{}, err
		}
		req.Header.Set("Content-Type", "text/plain")
		res, err := apiClient.Do(req)
		if err != nil {
			return Route{}, err
		}
		defer res.Body.Close()
		var r Route
		if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 512)).Decode(&r) != nil ||
			!generated.MatchString(r.Label) || r.Base < 30000 || r.Base > 59994 || r.Base%6 != 0 {
			return Route{}, invalid
		}
		return r, nil
	}
}

func label(host, domain string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	name, ok := strings.CutSuffix(host, "."+domain)
	if !ok || !valid.MatchString(name) {
		return ""
	}
	return name
}

func readVar(r io.Reader) (uint32, error) {
	var n uint32
	var b [1]byte
	for i := 0; i < 5; i++ {
		if _, e := io.ReadFull(r, b[:]); e != nil {
			return 0, e
		}
		if i == 4 && b[0] > 15 {
			return 0, invalid
		}
		n |= uint32(b[0]&127) << (7 * i)
		if b[0] < 128 {
			return n, nil
		}
	}
	return 0, invalid
}

func handshake(src io.Reader, domain string) (string, []byte, error) {
	var raw bytes.Buffer
	in := io.TeeReader(src, &raw)
	var first [1]byte
	if _, err := io.ReadFull(in, first[:]); err != nil {
		return "", nil, err
	}
	if first[0] == 2 {
		return legacyLogin(in, &raw, domain)
	}
	if first[0] == 0xfe {
		var next [2]byte
		if _, err := io.ReadFull(in, next[:]); err != nil {
			return "", nil, err
		}
		if next == [2]byte{1, 0xfa} {
			return legacyPing(in, &raw, domain)
		}
	}
	replay := io.MultiReader(bytes.NewReader(raw.Bytes()), in)
	length, err := readVar(replay)
	if err != nil || length < 7 || length > 65536 {
		return "", nil, invalid
	}
	packet := &io.LimitedReader{R: replay, N: int64(length)}
	id, err := readVar(packet)
	if err != nil || id != 0 {
		return "", nil, invalid
	}
	if _, err = readVar(packet); err != nil {
		return "", nil, invalid
	}
	size, err := readVar(packet)
	if err != nil || size == 0 || size > 32767 || int64(size) > packet.N-3 {
		return "", nil, invalid
	}
	addr := make([]byte, size)
	if _, err = io.ReadFull(packet, addr); err != nil {
		return "", nil, invalid
	}
	var port uint16
	if binary.Read(packet, binary.BigEndian, &port) != nil {
		return "", nil, invalid
	}
	state, err := readVar(packet)
	if err != nil || state < 1 || state > 3 || packet.N != 0 {
		return "", nil, invalid
	}
	host, _, _ := strings.Cut(string(addr), "\x00")
	name := label(host, domain)
	if name == "" {
		return "", nil, invalid
	}
	return name, raw.Bytes(), nil
}

func serveGame(c net.Conn, domain string, resolve lookup) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	name, prefix, e := handshake(c, domain)
	if e != nil {
		return
	}
	r, e := resolve(context.Background(), name)
	if e != nil {
		return
	}
	upstream, e := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(r.Base), 3*time.Second)
	if e != nil {
		return
	}
	defer upstream.Close()
	upstream.SetWriteDeadline(time.Now().Add(4 * time.Second))
	if _, e = upstream.Write(prefix); e != nil {
		return
	}
	c.SetDeadline(time.Time{})
	upstream.SetDeadline(time.Time{})
	go func() { io.Copy(upstream, c); upstream.Close() }()
	io.Copy(c, upstream)
}

func browser(domain string, origin *url.URL, resolve lookup) http.Handler {
	proxy := &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(origin)
		p.Out.Host = p.In.Host
		p.Out.Header.Set("X-Forwarded-Proto", "https")
	}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		name := label(host, domain)
		if name == "" {
			http.NotFound(w, r)
			return
		}
		if !generated.MatchString(name) {
			result, err := resolve(r.Context(), name)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			name = result.Label
		}
		if r.Header.Get("Origin") == "https://"+r.Host {
			r.Header.Set("Origin", "https://"+name+"."+domain)
		}
		r.Host = name + "." + domain
		proxy.ServeHTTP(w, r)
	})
}

func main() {
	addr := flag.String("listen", "0.0.0.0:25565", "Java listener")
	game := flag.String("game", "mc.jessipro.men", "Java zone")
	web := flag.String("web", "eaglercraft.jessipro.men", "browser zone")
	endpoint := flag.String("lookup", "https://baconium.dev/jessi/pro/api/route", "route lookup URL")
	flag.Parse()
	resolve := resolver(*endpoint)
	ln, err := net.Listen("tcp4", *addr)
	if err != nil {
		log.Fatal(err)
	}
	origin, _ := url.Parse("http://127.0.0.1:18080")
	server := &http.Server{Addr: "127.0.0.1:18081", Handler: browser(*web, origin, resolve), ReadHeaderTimeout: 8 * time.Second, IdleTimeout: 60 * time.Second}
	go func() { log.Fatal(server.ListenAndServe()) }()
	slots := make(chan struct{}, 4096)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); serveGame(c, *game, resolve) }()
		default:
			c.Close()
		}
	}
}
