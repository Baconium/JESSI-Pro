package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
	"testing/iotest"
	"unicode/utf16"
)

func old(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := binary.BigEndian.AppendUint16(nil, uint16(len(u)))
	for _, v := range u {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	return b
}
func TestVersionRouting(t *testing.T) {
	const host = "World.mc.example.org"
	addr := binary.BigEndian.AppendUint32(old(host), 25565)
	ping := append([]byte{254, 1, 250}, old("MC|PingHost")...)
	ping = binary.BigEndian.AppendUint16(ping, uint16(len(addr)+1))
	ping = append(append(ping, 78), addr...)
	packets := [][]byte{ping, append(append([]byte{2, 78}, old("alex")...), addr...), append([]byte{2}, old("alex;"+host+":25565")...)}
	for _, v := range []uint64{4, 47, 754, 765, 766} {
		for _, h := range []string{host, host + "\x00" + string(bytes.Repeat([]byte{'x'}, 254-7-len(binary.AppendUvarint(nil, v))-len(host)))} {
			frame := binary.AppendUvarint([]byte{0}, v)
			frame = append(binary.AppendUvarint(frame, uint64(len(h))), h...)
			frame = append(frame, 99, 221, 2)
			packets = append(packets, append(binary.AppendUvarint(nil, uint64(len(frame))), frame...))
		}
	}
	for _, p := range packets {
		r := iotest.OneByteReader(bytes.NewReader(append(bytes.Clone(p), 1, 2, 3)))
		name, b, err := handshake(r, "mc.example.org")
		rest, _ := io.ReadAll(r)
		if err != nil || name != "world" || !bytes.Equal(p, b) || !bytes.Equal(rest, []byte{1, 2, 3}) {
			t.Fatalf("failed for %x: %v", p, err)
		}
	}
	for _, p := range [][]byte{{254}, {254, 1}, {2, 78, 255, 255}, ping[:len(ping)-1], append([]byte{2}, old("alex")...), append([]byte{2}, old("alex;other.org:25565")...)} {
		if _, _, err := handshake(bytes.NewReader(p), "mc.example.org"); err == nil {
			t.Fatal("accepted", p)
		}
	}
}
