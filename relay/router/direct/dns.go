package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const marker = "jessi-managed-direct-v1"

type dnsService struct {
	token, endpoint, domain string
	owned                   map[string]bool
}
type record struct {
	ID      string
	Type    string
	Name    string
	Comment string
}
type result struct {
	Success bool
	Result  json.RawMessage
	Info    struct {
		Total int `json:"total_pages"`
	} `json:"result_info"`
}

func (d *dnsService) call(ctx context.Context, path string, body any) (result, error) {
	var res result
	var req *http.Request
	var err error
	if body != nil {
		data, e := json.Marshal(body)
		if e != nil {
			return res, e
		}
		req, err = http.NewRequestWithContext(ctx, "POST", d.endpoint+path, bytes.NewReader(data))
	} else {
		req, err = http.NewRequestWithContext(ctx, "GET", d.endpoint+path, nil)
	}
	if err != nil {
		return res, err
	}
	req.Header.Set("Authorization", "Bearer "+d.token)
	req.Header.Set("Content-Type", "application/json")
	r, err := client.Do(req)
	if err != nil {
		return res, denied
	}
	defer r.Body.Close()
	if r.StatusCode != 200 || json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&res) != nil || !res.Success {
		return res, denied
	}
	return res, nil
}
func openDNS(zone string) (*dnsService, error) {
	path := filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), "cloudflare.ini")
	conf, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d := &dnsService{endpoint: "https://api.cloudflare.com/client/v4/zones", domain: "mc." + zone, owned: map[string]bool{}}
	for _, line := range strings.Split(string(conf), "\n") {
		k, v, _ := strings.Cut(line, "=")
		if strings.TrimSpace(k) == "dns_cloudflare_api_token" {
			d.token = strings.TrimSpace(v)
		}
	}
	if d.token == "" {
		return nil, denied
	}
	ctx := context.Background()
	z, err := d.call(ctx, "?name="+zone, nil)
	var zones []struct{ ID string }
	if err != nil || json.Unmarshal(z.Result, &zones) != nil || len(zones) != 1 {
		return nil, denied
	}
	d.endpoint += "/" + zones[0].ID + "/dns_records"
	for page := 1; ; page++ {
		res, err := d.call(ctx, "?comment.exact="+marker+"&per_page=100&page="+strconv.Itoa(page), nil)
		var records []record
		if err != nil || json.Unmarshal(res.Result, &records) != nil {
			return nil, denied
		}
		for _, r := range records {
			host := strings.TrimPrefix(r.Name, "_minecraft._tcp.")
			label, ok := strings.CutSuffix(host, "."+d.domain)
			if ok && r.Comment == marker && labelRE.MatchString(label) && label != "relay" {
				d.owned[label] = true
			}
		}
		if page >= res.Info.Total {
			break
		}
	}
	return d, nil
}

func (d *dnsService) set(ctx context.Context, label string, dest *destination) error {
	host := label + "." + d.domain
	service := "_minecraft._tcp." + host
	var deletes []map[string]string
	for _, name := range []string{host, service} {
		res, err := d.call(ctx, "?name="+name, nil)
		var records []record
		if err != nil || json.Unmarshal(res.Result, &records) != nil || res.Info.Total > 1 {
			return denied
		}
		for _, r := range records {
			if r.Name != name {
				return denied
			}
			if r.Comment != marker || (r.Type != "A" && r.Type != "AAAA" && r.Type != "SRV") {
				if dest != nil && (r.Type == "A" || r.Type == "AAAA" || r.Type == "SRV" || r.Type == "CNAME") {
					return denied
				}
				continue
			}
			deletes = append(deletes, map[string]string{"id": r.ID})
		}
	}
	batch := map[string]any{}
	if len(deletes) > 0 {
		batch["deletes"] = deletes
	}
	if dest != nil {
		kind := "A"
		if strings.Contains(dest.IP, ":") {
			kind = "AAAA"
		}
		batch["posts"] = []map[string]any{
			{"name": host, "type": kind, "content": dest.IP, "ttl": 60, "proxied": false, "comment": marker},
			{"name": service, "type": "SRV", "ttl": 60, "comment": marker, "data": map[string]any{"target": host, "port": dest.Base, "priority": 0, "weight": 0}},
		}
	}
	if len(batch) == 0 {
		return nil
	}
	_, err := d.call(ctx, "/batch", batch)
	return err
}
