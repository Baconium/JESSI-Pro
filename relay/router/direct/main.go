package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const leaseTime = 90 * time.Second

var labelRE = regexp.MustCompile("^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$")
var ticketRE = regexp.MustCompile("^[a-f0-9]{64}$")
var denied = errors.New("unavailable")
var client = &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type request struct {
	Name   string
	Base   int
	Ticket string
	Action string
}
type destination struct {
	Name, IP string
	Base     int
}
type lease struct {
	destination
	owner   [32]byte
	expires time.Time
}
type broker struct {
	relayIP string
	mu      sync.Mutex
	leases  map[string]lease
	auth    func(context.Context, request) bool
	verify  func(context.Context, string, request) bool
	set     func(context.Context, string, *destination) error
}

func validIP(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, block := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2002::/16", "2001::/32"} {
		if netip.MustParsePrefix(block).Contains(ip) {
			return false
		}
	}
	return true
}

func authorize(api string) func(context.Context, request) bool {
	return func(ctx context.Context, q request) bool {
		post := func(path string, body []byte, out any) bool {
			r, err := http.NewRequestWithContext(ctx, "POST", api+path, bytes.NewReader(body))
			if err != nil {
				return false
			}
			r.Header.Set("Content-Type", "application/json")
			if path == "/route" {
				r.Header.Set("Content-Type", "text/plain")
			}
			res, err := client.Do(r)
			if err != nil {
				return false
			}
			defer res.Body.Close()
			return res.StatusCode == 200 && json.NewDecoder(io.LimitReader(res.Body, 1024)).Decode(out) == nil
		}
		event, _ := json.Marshal(map[string]any{"op": "NewProxy", "content": map[string]any{
			"user":       map[string]any{"metas": map[string]string{"ticket": q.Ticket}},
			"proxy_type": "tcp", "proxy_name": "jessi-" + strconv.Itoa(q.Base) + "-tcp", "remote_port": q.Base,
		}})
		var decision struct {
			Reject   *bool
			Unchange bool
		}
		var route struct{ Base int }
		return post("/relay", event, &decision) && decision.Reject != nil && !*decision.Reject && decision.Unchange &&
			post("/route", []byte(q.Name), &route) && route.Base == q.Base
	}
}

func verify(ctx context.Context, ip string, q request) bool {
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(q.Base)))
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	return challenge(c, q.Ticket)
}
func challenge(c io.ReadWriter, ticket string) bool {
	var nonce [33]byte
	if _, err := rand.Read(nonce[1:]); err != nil {
		return false
	}
	if _, err := c.Write(nonce[:]); err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(ticket))
	mac.Write(nonce[:])
	var response [32]byte
	_, err := io.ReadFull(c, response[:])
	return err == nil && hmac.Equal(response[:], mac.Sum(nil))
}

func (b *broker) handle(ctx context.Context, ip string, q request) int {
	if !labelRE.MatchString(q.Name) || q.Name == "relay" || strings.HasPrefix(q.Name, "xn--") || !ticketRE.MatchString(q.Ticket) || q.Base < 30000 || q.Base > 59994 || q.Base%6 != 0 {
		return http.StatusForbidden
	}
	owner := sha256.Sum256([]byte(q.Ticket))
	if q.Action == "withdraw" {
		b.mu.Lock()
		defer b.mu.Unlock()
		old, ok := b.leases[q.Name]
		if !ok || old.owner != owner {
			return http.StatusNoContent
		}
		if !b.remove(ctx, q.Name) {
			return http.StatusServiceUnavailable
		}
		return http.StatusNoContent
	}
	if q.Action != "publish" && q.Action != "relay" && q.Action != "relay-srv" {
		return http.StatusForbidden
	}
	if q.Action == "relay" {
		b.mu.Lock()
		_, present := b.leases[q.Name]
		b.mu.Unlock()
		if !present {
			return http.StatusNoContent
		}
	}
	if q.Action == "relay-srv" {
		ip = b.relayIP
	}
	if !validIP(ip) || !b.auth(ctx, q) {
		return http.StatusForbidden
	}
	if q.Action == "publish" && !b.verify(ctx, ip, q) {
		return http.StatusConflict
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	old, exists := b.leases[q.Name]
	if q.Action == "relay" {
		if exists && !b.remove(ctx, q.Name) {
			return http.StatusServiceUnavailable
		}
		return http.StatusNoContent
	}
	dest := destination{q.Name, ip, q.Base}
	if !exists || old.destination != dest || old.expires.IsZero() {
		if b.set(ctx, q.Name, &dest) != nil {
			b.leases[q.Name] = lease{destination: dest, owner: owner}
			return http.StatusServiceUnavailable
		}
	}
	b.leases[q.Name] = lease{dest, owner, time.Now().Add(leaseTime)}
	return http.StatusNoContent
}

func (b *broker) remove(ctx context.Context, name string) bool {
	if b.set(ctx, name, nil) != nil {
		l := b.leases[name]
		l.expires = time.Time{}
		b.leases[name] = l
		return false
	}
	delete(b.leases, name)
	return true
}
func (b *broker) sweep(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for name, l := range b.leases {
		if !now.Before(l.expires) && !b.remove(context.Background(), name) {
			log.Print("DNS cleanup pending")
		}
	}
}

func (b *broker) handler() http.Handler {
	slots := make(chan struct{}, 16)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "POST" || r.URL.Path != "/direct" {
			http.NotFound(w, r)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(503)
			return
		}
		var q request
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&q) != nil {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(b.handle(ctx, r.Header.Get("X-Jessi-Peer"), q))
	})
}

func main() {
	relayIP := flag.String("relay-ip", "", "public relay IP for Minecraft SRV routing")
	zone := flag.String("zone", "jessipro.men", "Cloudflare zone")
	api := flag.String("api", "https://baconium.dev/jessi/pro/api", "JESSI API")
	flag.Parse()
	dns, err := openDNS(*zone)
	if err != nil {
		log.Fatal("Could not load DNS zone: ", err)
	}
	b := &broker{relayIP: *relayIP, leases: map[string]lease{}, auth: authorize(*api), verify: verify, set: dns.set}
	for name := range dns.owned {
		b.leases[name] = lease{}
	}
	b.sweep(time.Now())
	go func() {
		for t := range time.Tick(10 * time.Second) {
			b.sweep(t)
		}
	}()
	srv := http.Server{Addr: "127.0.0.1:18082", Handler: b.handler(), ReadTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
