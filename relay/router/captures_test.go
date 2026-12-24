package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestCapturedLegacyTraffic(t *testing.T) {
	var pairs []struct {
		Versions             []string
		Action, Amber, Cedar string
	}
	raw, err := os.ReadFile("testdata/legacy.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &pairs); err != nil {
		t.Fatal(err)
	}
	if len(pairs) == 0 {
		t.Fatal("no capture pairs")
	}
	for _, p := range pairs {
		t.Run(strings.Join(p.Versions, "-")+"/"+p.Action, func(t *testing.T) {
			for _, c := range []struct{ label, wire string }{{"amber", p.Amber}, {"cedar", p.Cedar}} {
				packet, err := hex.DecodeString(c.wire)
				if err != nil {
					t.Fatal(err)
				}
				name, raw, err := handshake(iotest.OneByteReader(bytes.NewReader(packet)), "mc.example.test")
				if p.Amber == p.Cedar {
					if err == nil || name != "" {
						t.Fatal("routed an ambiguous packet", name)
					}
					continue
				}
				if err != nil || name != c.label || !bytes.Equal(packet, raw) {
					t.Fatalf("route %q: got %q, %x, %v", c.label, name, raw, err)
				}
				checkForwarding(t, c.label, packet)
			}
		})
	}
}

func checkForwarding(t *testing.T, want string, packet []byte) {
	t.Helper()
	backend, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	deadline := time.Now().Add(3 * time.Second)
	backend.SetDeadline(deadline)
	player, router := net.Pipe()
	defer player.Close()
	player.SetDeadline(deadline)
	go serveGame(router, "mc.example.test", func(_ context.Context, host string) (Route, error) {
		if host != want {
			return Route{}, invalid
		}
		return Route{Base: backend.Addr().(*net.TCPAddr).Port}, nil
	})
	if _, err = player.Write(packet); err != nil {
		t.Fatal(err)
	}
	server, err := backend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.SetDeadline(deadline)
	data := make([]byte, len(packet))
	if _, err = io.ReadFull(server, data); err != nil || !bytes.Equal(data, packet) {
		t.Fatalf("changed data: %x, %v", data, err)
	}
	if _, err = server.Write([]byte{0xff}); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(player, data[:1]); err != nil || data[0] != 0xff {
		t.Fatalf("return path: %x, %v", data[:1], err)
	}
}
