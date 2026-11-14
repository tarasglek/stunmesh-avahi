// SPDX-License-Identifier: LGPL-3.0-or-later

// Package lan is a stunmesh-go plugin that wraps another and lets peers
// behind the same NAT use LAN addresses, without mDNS. Set adds our LAN
// ip:port to the record we publish, as "lan" next to the core's "ipv4".
// Get answers with the peer's "lan" when the peer's public IPv4 is ours.
// Fields the core does not know are ignored by it, so peers without this
// plugin read the record as before.
//
// The same public IP does not prove the same LAN (carrier-grade NAT, guest
// Wi-Fi, client isolation). If no handshake followed our last LAN answer,
// Get answers with the public record instead, and tries LAN again after
// retry or when our public IP changes. That needs persistent keepalive, so
// a LAN answer brings a handshake by the next lookup.
//
// The core hands plugins sealed records only, so this opens and reseals
// them with the device's private key, read through wgdev.
//
//	plugins:
//	  dht:
//	    type: builtin
//	    name: opendht
//	    endpoints: ["http://dhtproxy2.jami.net"]
//	  mesh:
//	    type: builtin
//	    name: lan
//	    next: dht
package lan

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/tjjh89017/stunmesh-go/pluginapi"
	"github.com/tjjh89017/stunmesh-go/pluginapi/endpoint"

	"github.com/tarasglek/stunmesh-avahi/wgdev"
)

// retry is how long a LAN answer that brought no handshake is not repeated.
const retry = 10 * time.Minute

func init() { pluginapi.RegisterWithStores("lan", New) }

type config struct {
	Next string `mapstructure:"next"`
}

// New builds the store from its config: next, the plugin instance it wraps.
func New(ctx context.Context, raw pluginapi.PluginConfig, stores pluginapi.PluginStores) (pluginapi.Store, error) {
	var cfg config
	if err := pluginapi.DecodeConfig(ctx, raw, &cfg); err != nil {
		return nil, err
	}
	if cfg.Next == "" {
		return nil, errors.New("lan: next is required")
	}
	inner, err := stores.Lookup(cfg.Next)
	if err != nil {
		return nil, err
	}
	// Wall time, as in lease: the monotonic clock stops in suspend.
	return newStore(inner, wgdev.Read, localIP, func() time.Time { return time.Now().Round(0) }), nil
}

type Store struct {
	inner  pluginapi.Store
	device func(string) (wgdev.Device, error)
	local  func() netip.Addr
	now    func() time.Time
	mu     sync.Mutex
	public map[string]string // per device: our public host, from our last Set
	tried  map[string]try    // per key: Get's last LAN answer
}

type try struct {
	at     time.Time
	failed bool // no handshake followed
}

func newStore(inner pluginapi.Store, device func(string) (wgdev.Device, error), local func() netip.Addr, now func() time.Time) *Store {
	return &Store{inner: inner, device: device, local: local, now: now, public: map[string]string{}, tried: map[string]try{}}
}

// localIP is the source address of the default IPv4 route. Connecting a
// UDP socket picks the route and sends nothing.
func localIP() netip.Addr {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

// Set adds "lan" to our record when our address is private. Anything that
// does not open is passed on as it is.
func (s *Store) Set(ctx context.Context, req pluginapi.PluginRequest) error {
	d, _, ok := wgdev.Lookup(s.device, req)
	if !ok {
		return s.inner.Set(ctx, req)
	}
	msg, err := endpoint.Open(req.Value, req.PeerPublicKey, d.PrivateKey)
	var rec map[string]json.RawMessage // keeps fields we do not know
	if err != nil || json.Unmarshal(msg, &rec) != nil {
		return s.inner.Set(ctx, req)
	}
	var ipv4 string
	_ = json.Unmarshal(rec["ipv4"], &ipv4)
	if host := host(ipv4); host != "" {
		s.mu.Lock()
		if s.public[req.Device] != host {
			clear(s.tried) // a new network: failed tries say nothing about it
		}
		s.public[req.Device] = host
		s.mu.Unlock()
	}
	ip := s.local()
	if !ip.Is4() || !ip.IsPrivate() {
		return s.inner.Set(ctx, req)
	}
	rec["lan"], _ = json.Marshal(net.JoinHostPort(ip.String(), strconv.Itoa(d.ListenPort)))
	msg, _ = json.Marshal(rec)
	if sealed, err := endpoint.Seal(msg, req.PeerPublicKey, d.PrivateKey); err == nil {
		req.Value = sealed
	}
	return s.inner.Set(ctx, req)
}

// Get answers with the peer's LAN endpoint when it shares our public IP,
// unless the last LAN answer brought no handshake within retry.
func (s *Store) Get(ctx context.Context, req pluginapi.PluginRequest) (string, error) {
	record, err := s.inner.Get(ctx, req)
	if err != nil || record == "" {
		return record, err
	}
	d, peer, ok := wgdev.Lookup(s.device, req)
	if !ok {
		return record, nil
	}
	msg, err := endpoint.Open(record, req.PeerPublicKey, d.PrivateKey)
	var rec struct {
		IPv4 string `json:"ipv4"`
		LAN  string `json:"lan"`
	}
	if err != nil || json.Unmarshal(msg, &rec) != nil {
		return record, nil
	}
	// Only a private address: a mesh member must not point us elsewhere.
	if lan, err := netip.ParseAddrPort(rec.LAN); err != nil || !lan.Addr().Is4() || !lan.Addr().IsPrivate() {
		return record, nil
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := host(rec.IPv4); h == "" || h != s.public[req.Device] {
		return record, nil
	}
	t := s.tried[req.Key]
	if !t.at.IsZero() && !t.failed && peer.LastHandshake.Before(t.at) {
		t.failed = true
		s.tried[req.Key] = t
	}
	// A negative age is a clock stepped back: try again.
	if age := now.Sub(t.at); t.failed && age >= 0 && age < retry {
		return record, nil
	}
	msg, _ = json.Marshal(map[string]string{"ipv4": rec.LAN})
	sealed, err := endpoint.Seal(msg, req.PeerPublicKey, d.PrivateKey)
	if err != nil {
		return record, nil
	}
	s.tried[req.Key] = try{at: now}
	return sealed, nil
}

func host(hostport string) string {
	h, _, _ := net.SplitHostPort(hostport)
	return h
}
