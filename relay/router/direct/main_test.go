package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestChallenge(t *testing.T) {
	for _, ok := range []bool{true, false} {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			var n [33]byte
			if _, err := io.ReadFull(b, n[:]); err != nil || n[0] != 0 {
				return
			}
			mac := hmac.New(sha256.New, []byte("test"))
			mac.Write(n[:])
			b.Write(mac.Sum(nil))
		}()
		ticket := "test"
		if !ok {
			ticket = "wrong"
		}
		if challenge(a, ticket) != ok {
			t.Fatal("verification", ok)
		}
		a.Close()
	}
}

func TestLease(t *testing.T) {
	ctx := context.Background()
	ip := "8.8.8.8"
	q := request{"world", 30000, strings.Repeat("a", 64), "publish"}
	auth, proof := false, false
	var writes, removes, checks int
	b := broker{leases: map[string]lease{},
		auth:   func(context.Context, request) bool { return auth },
		verify: func(context.Context, string, request) bool { checks++; return proof },
		set: func(_ context.Context, n string, d *destination) error {
			if d == nil {
				removes++
			} else {
				writes++
			}
			return nil
		}}
	if b.handle(ctx, ip, q) != 403 || checks != 0 {
		t.Fatal("unauthenticated")
	}
	auth = true
	if b.handle(ctx, ip, q) != 409 || writes != 0 {
		t.Fatal("unreachable")
	}
	proof = true
	for _, bad := range []string{"127.0.0.1", "192.168.0.1", "::1", "169.254.169.254", "100.64.12.34", "fe80::1"} {
		if b.handle(ctx, bad, q) != 403 {
			t.Error(bad)
		}
	}
	if b.handle(ctx, ip, q) != 204 || b.handle(ctx, ip, q) != 204 || writes != 1 {
		t.Fatal("publish/renew")
	}
	q.Action = "withdraw"
	q.Ticket = strings.Repeat("b", 64)
	if b.handle(ctx, ip, q) != 204 || removes > 0 {
		t.Fatal("foreign withdrawal")
	}
	q.Action = "relay"
	if b.handle(ctx, ip, q) != 204 || removes != 1 {
		t.Fatal("relay reset")
	}
	q.Action = "publish"
	if b.handle(ctx, ip, q) != 204 {
		t.Fatal("republish")
	}
	b.sweep(time.Now().Add(leaseTime + time.Second))
	if removes != 2 || len(b.leases) > 0 {
		t.Fatal("expired")
	}
}

func TestAPI(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/relay":
			var event struct {
				Op      string
				Content struct {
					User struct{ Metas map[string]string }
					Port int `json:"remote_port"`
				}
			}
			if json.NewDecoder(r.Body).Decode(&event) != nil || event.Op != "NewProxy" || event.Content.User.Metas["ticket"] != "valid" || event.Content.Port != 30000 {
				fmt.Fprint(w, `{"reject":true}`)
				return
			}
			fmt.Fprint(w, `{"reject":false,"unchange":true}`)
		case "/route":
			name, _ := io.ReadAll(r.Body)
			if string(name) == "world" {
				fmt.Fprint(w, `{"base":30000}`)
			} else {
				fmt.Fprint(w, `{"base":30006}`)
			}
		}
	}))
	defer server.Close()
	for _, test := range []struct {
		name, ticket string
		ok           bool
	}{{"world", "valid", true}, {"world", "other", false}, {"other", "valid", false}} {
		if authorize(server.URL)(context.Background(), request{Name: test.name, Ticket: test.ticket, Base: 30000}) != test.ok {
			t.Fatal(test)
		}
	}
}

func TestScopedDNS(t *testing.T) {
	host := "world.mc.example.org"
	srv := "_minecraft._tcp." + host
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			n := r.URL.Query().Get("name")
			switch n {
			case host:
				fmt.Fprintf(w, `{"success":true,"result":[{"id":"abc","type":"A","name":%q,"comment":%q}]}`, n, marker)
			case srv:
				fmt.Fprint(w, `{"success":true,"result":[]}`)
			default:
				fmt.Fprintf(w, `{"success":true,"result":[{"id":"other","type":"A","name":%q}]}`, n)
			}
			return
		}
		calls++
		var batch struct {
			Deletes []record
			Posts   []struct {
				Name, Type, Content, Comment string
				Data                         struct {
					Port   int
					Target string
				}
			}
		}
		if json.NewDecoder(r.Body).Decode(&batch) != nil || len(batch.Deletes) != 1 || batch.Deletes[0].ID != "abc" {
			t.Error("foreign delete")
		}
		if calls == 1 {
			p := batch.Posts
			if len(p) != 2 || p[0].Name != host || p[0].Type != "A" || p[0].Comment != marker || p[1].Name != srv || p[1].Data.Port != 30000 || p[1].Data.Target != host {
				t.Error("bad batch")
			}
		} else if len(batch.Posts) != 0 {
			t.Error("unexpected DNS update")
		}
		fmt.Fprint(w, `{"success":true}`)
	}))
	defer server.Close()
	d := dnsService{endpoint: server.URL, domain: "mc.example.org"}
	ctx := context.Background()
	dest := destination{"world", "8.8.8.8", 30000}
	if d.set(ctx, "world", &dest) != nil || d.set(ctx, "world", nil) != nil || d.set(ctx, "other", &dest) == nil || calls != 2 {
		t.Fatal("DNS lifecycle", calls)
	}
}

func TestRelaySRVUsesOnlyAssignedEndpoint(t *testing.T) {
	ctx := context.Background()
	const relay = "216.250.115.7"
	const host = "8.8.8.8"
	q := request{"world", 30000, strings.Repeat("1", 64), "relay-srv"}
	var writes []destination
	auth := false
	b := broker{relayIP: relay, leases: map[string]lease{},
		auth: func(context.Context, request) bool { return auth },
		verify: func(_ context.Context, ip string, r request) bool {
			if r.Action != "publish" || ip != host {
				t.Fatal("unexpected direct probe")
			}
			return true
		},
		set: func(_ context.Context, _ string, d *destination) error {
			if d != nil {
				writes = append(writes, *d)
			}
			return nil
		},
	}
	if b.handle(ctx, host, q) != 403 || len(writes) != 0 {
		t.Fatal("anonymous DNS change")
	}
	auth = true
	for _, action := range []string{"relay-srv", "relay-srv", "publish", "relay-srv"} {
		q.Action = action
		if b.handle(ctx, host, q) != 204 {
			t.Fatal(action)
		}
	}
	if len(writes) != 3 || writes[0].IP != relay || writes[1].IP != host || writes[2].IP != relay {
		t.Fatal(writes)
	}
	for _, w := range writes {
		if w.Name != q.Name || w.Base != q.Base {
			t.Fatal(w)
		}
	}
	q.Action = "withdraw"
	if b.handle(ctx, host, q) != 204 || len(b.leases) != 0 {
		t.Fatal("lease was not cleared")
	}
}
