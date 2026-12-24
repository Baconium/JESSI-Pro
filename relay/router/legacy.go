package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
)

func legacyText(in io.Reader, limit int) (string, error) {
	var n uint16
	if binary.Read(in, binary.BigEndian, &n) != nil || n == 0 || int(n) > limit {
		return "", invalid
	}
	units := make([]uint16, n)
	if binary.Read(in, binary.BigEndian, units) != nil {
		return "", invalid
	}
	return string(utf16.Decode(units)), nil
}

func legacyAddress(in io.Reader, raw *bytes.Buffer, domain string) (string, []byte, error) {
	host, err := legacyText(in, 255)
	var port int32
	if err != nil || binary.Read(in, binary.BigEndian, &port) != nil || port < 1 || port > 65535 {
		return "", nil, invalid
	}
	name := label(host, domain)
	if name == "" {
		return "", nil, invalid
	}
	return name, raw.Bytes(), nil
}

func legacyLogin(in io.Reader, raw *bytes.Buffer, domain string) (string, []byte, error) {
	var version byte
	if binary.Read(in, binary.BigEndian, &version) != nil {
		return "", nil, invalid
	}
	if version == 0 {
		s, err := legacyText(io.MultiReader(bytes.NewReader([]byte{0}), in), 255)
		user, addr, ok := strings.Cut(s, ";")
		host, p, _ := strings.Cut(addr, ":")
		port, e := strconv.ParseUint(p, 10, 16)
		name := label(host, domain)
		if err != nil || !ok || user == "" || e != nil || port == 0 || name == "" {
			return "", nil, invalid
		}
		return name, raw.Bytes(), nil
	}
	if _, err := legacyText(in, 64); err != nil {
		return "", nil, invalid
	}
	return legacyAddress(in, raw, domain)
}

func legacyPing(in io.Reader, raw *bytes.Buffer, domain string) (string, []byte, error) {
	channel, err := legacyText(in, 32)
	var n uint16
	if err != nil || channel != "MC|PingHost" || binary.Read(in, binary.BigEndian, &n) != nil || n < 9 || n > 517 {
		return "", nil, invalid
	}
	payload := &io.LimitedReader{R: in, N: int64(n)}
	if _, err = io.CopyN(io.Discard, payload, 1); err != nil {
		return "", nil, invalid
	}
	name, data, err := legacyAddress(payload, raw, domain)
	if payload.N != 0 {
		return "", nil, invalid
	}
	return name, data, err
}
