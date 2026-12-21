// SPDX-License-Identifier: LGPL-3.0-or-later

// Package wgdev reads what plugins need from a WireGuard device that the
// core's PluginRequest does not carry: the private key, to open and seal
// records with pluginapi/endpoint, and each peer's live state. As the
// maintainer suggested on stunmesh-go #320, a plugin reads the private key
// itself. A kernel device is read over netlink, which needs the privileges
// the daemon runs with; a device that lives in the plugin's own process,
// such as wireguard-go in a userspace client, registers a Backend instead.
package wgdev

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/tjjh89017/stunmesh-go/pluginapi"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type Peer struct {
	PublicKey     [32]byte
	Endpoint      string // host:port WireGuard currently sends to, "" if none
	LastHandshake time.Time
	Keepalive     time.Duration // persistent keepalive interval, 0 if off
	Bytes         int64         // received plus transmitted
}

type Device struct {
	PrivateKey, PublicKey [32]byte
	ListenPort            int
	Peers                 []Peer
}

// Backend is a WireGuard device in this process, answering for it in place
// of the kernel.
type Backend interface {
	Read() (Device, error)
	SetKeepalive(peer [32]byte, interval time.Duration) error
	SetEndpoint(peer [32]byte, endpoint string) error
}

var (
	backendsMu sync.Mutex
	backends   = map[string]Backend{}
)

// Register makes Read and SetKeepalive for name use b rather than the
// kernel, until unregister is called. name is the device name plugins see
// in PluginRequest.Device. A name can have one backend at a time.
func Register(name string, b Backend) (unregister func(), err error) {
	backendsMu.Lock()
	defer backendsMu.Unlock()
	if _, ok := backends[name]; ok {
		return nil, fmt.Errorf("wgdev: device %q already registered", name)
	}
	backends[name] = b
	var once sync.Once
	return func() {
		once.Do(func() {
			backendsMu.Lock()
			defer backendsMu.Unlock()
			delete(backends, name)
		})
	}, nil
}

func backend(name string) Backend {
	backendsMu.Lock()
	defer backendsMu.Unlock()
	return backends[name]
}

// Read returns the named device's keys and peers: from its registered
// Backend, or else from the kernel over netlink, on every call.
func Read(name string) (Device, error) {
	if b := backend(name); b != nil {
		return b.Read()
	}
	c, err := wgctrl.New()
	if err != nil {
		return Device{}, err
	}
	defer c.Close()
	d, err := c.Device(name)
	if err != nil {
		return Device{}, err
	}
	// wgtypes.Key is a [32]byte, so it assigns to our unnamed [32]byte fields.
	dev := Device{PrivateKey: d.PrivateKey, PublicKey: d.PublicKey, ListenPort: d.ListenPort}
	for _, p := range d.Peers {
		peer := Peer{PublicKey: p.PublicKey, LastHandshake: p.LastHandshakeTime, Keepalive: p.PersistentKeepaliveInterval, Bytes: p.ReceiveBytes + p.TransmitBytes}
		if p.Endpoint != nil {
			peer.Endpoint = p.Endpoint.String()
		}
		dev.Peers = append(dev.Peers, peer)
	}
	return dev, nil
}

// Lookup reads the request's device with read and finds the request's peer
// on it. It is false when the request names no device or peer, the device
// cannot be read, or the peer is not on it: the call is not ours to handle.
func Lookup(read func(string) (Device, error), req pluginapi.PluginRequest) (Device, Peer, bool) {
	if req.Device == "" || req.PeerPublicKey == (pluginapi.Key{}) {
		return Device{}, Peer{}, false
	}
	d, err := read(req.Device)
	if err != nil {
		return Device{}, Peer{}, false
	}
	for _, p := range d.Peers {
		if p.PublicKey == req.PeerPublicKey {
			return d, p, true
		}
	}
	return Device{}, Peer{}, false
}

// Kick points one peer at endpoint ("ip:port") and makes WireGuard send
// to it now. Setting an endpoint alone sends nothing; WireGuard sends a
// keepalive, or a handshake initiation without a session, only when the
// keepalive goes from off to on (kernel netlink.c, wireguard-go uapi.go).
// So: keepalive off, then endpoint, then keepalive on. A peer behind a NAT
// with no port forward can only reach us on a new port once we have sent
// to it from ours.
func Kick(name string, peer [32]byte, endpoint string, interval time.Duration) error {
	if b := backend(name); b != nil {
		if err := b.SetKeepalive(peer, 0); err != nil {
			return err
		}
		if err := b.SetEndpoint(peer, endpoint); err != nil {
			return err
		}
		return b.SetKeepalive(peer, interval)
	}
	ep, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil {
		return err
	}
	c, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer c.Close()
	off := time.Duration(0)
	if err := c.ConfigureDevice(name, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		PublicKey: peer, UpdateOnly: true, PersistentKeepaliveInterval: &off,
	}}}); err != nil {
		return err
	}
	// One message: the kernel applies the endpoint before the keepalive.
	return c.ConfigureDevice(name, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		PublicKey: peer, UpdateOnly: true, Endpoint: ep, PersistentKeepaliveInterval: &interval,
	}}})
}

// SetKeepalive sets one peer's persistent keepalive interval, 0 to turn it
// off, leaving the rest of the device as it is: through the device's
// registered Backend, or else the kernel.
func SetKeepalive(name string, peer [32]byte, interval time.Duration) error {
	if b := backend(name); b != nil {
		return b.SetKeepalive(peer, interval)
	}
	c, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer c.Close()
	return c.ConfigureDevice(name, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		PublicKey:                   peer,
		UpdateOnly:                  true,
		PersistentKeepaliveInterval: &interval,
	}}})
}
