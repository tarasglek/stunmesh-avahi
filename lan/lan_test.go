// SPDX-License-Identifier: LGPL-3.0-or-later

package lan

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/tjjh89017/stunmesh-go/pluginapi"
	"github.com/tjjh89017/stunmesh-go/pluginapi/endpoint"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/tarasglek/stunmesh-avahi/wgdev"
)

func keypair(t *testing.T) (pub, priv [32]byte) {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey(), k
}

type fakeStore struct {
	data map[string]string
	sets int
}

func (f *fakeStore) Get(_ context.Context, req pluginapi.PluginRequest) (string, error) {
	v, ok := f.data[req.Key]
	if !ok {
		return "", errors.New("no value")
	}
	return v, nil
}

func (f *fakeStore) Set(_ context.Context, req pluginapi.PluginRequest) error {
	f.sets++
	f.data[req.Key] = req.Value
	return nil
}

// node is node a with one peer b, both keypairs known to the test.
type node struct {
	t                        *testing.T
	aPub, aPriv, bPub, bPriv [32]byte
	backend                  *fakeStore
	local                    netip.Addr
	handshake, now           time.Time
	store                    *Store
}

func newNode(t *testing.T) *node {
	n := &node{t: t, backend: &fakeStore{data: map[string]string{}}, local: netip.MustParseAddr("192.168.1.10"), now: time.Unix(1_800_000_000, 0)}
	n.aPub, n.aPriv = keypair(t)
	n.bPub, n.bPriv = keypair(t)
	n.store = newStore(n.backend,
		func(string) (wgdev.Device, error) {
			return wgdev.Device{PrivateKey: n.aPriv, PublicKey: n.aPub, ListenPort: 51820, Peers: []wgdev.Peer{{PublicKey: n.bPub, LastHandshake: n.handshake}}}, nil
		},
		func() netip.Addr { return n.local },
		func() time.Time { return n.now })
	return n
}

func (n *node) seal(msg string, pub, priv [32]byte) string {
	n.t.Helper()
	rec, err := endpoint.Seal([]byte(msg), pub, priv)
	if err != nil {
		n.t.Fatal(err)
	}
	return rec
}

func (n *node) open(rec string, pub, priv [32]byte) string {
	n.t.Helper()
	msg, err := endpoint.Open(rec, pub, priv)
	if err != nil {
		n.t.Fatal(err)
	}
	return string(msg)
}

// publish runs our Set and returns what b reads from the backend.
func (n *node) publish(msg string) string {
	n.t.Helper()
	key := endpoint.Key(n.aPub, n.bPub)
	req := pluginapi.PluginRequest{Device: "wgmesh", LocalPublicKey: n.aPub, PeerPublicKey: n.bPub, Key: key, Value: n.seal(msg, n.bPub, n.aPriv)}
	if err := n.store.Set(context.Background(), req); err != nil {
		n.t.Fatal(err)
	}
	return n.open(n.backend.data[key], n.aPub, n.bPriv)
}

// peerPublishes stores b's record for us, as b would.
func (n *node) peerPublishes(msg string) {
	n.backend.data[endpoint.Key(n.bPub, n.aPub)] = n.seal(msg, n.aPub, n.bPriv)
}

// get runs our Get and returns the opened answer.
func (n *node) get() string {
	n.t.Helper()
	rec, err := n.store.Get(context.Background(), pluginapi.PluginRequest{Device: "wgmesh", LocalPublicKey: n.aPub, PeerPublicKey: n.bPub, Key: endpoint.Key(n.bPub, n.aPub)})
	if err != nil {
		n.t.Fatal(err)
	}
	return n.open(rec, n.bPub, n.aPriv)
}

const (
	public = `{"ipv4":"203.0.113.1:40000"}`
	peer   = `{"ipv4":"203.0.113.1:40001","lan":"192.168.1.20:51820"}`
	lanAns = `{"ipv4":"192.168.1.20:51820"}`
)

func TestSetAddsLANAndKeepsFields(t *testing.T) {
	n := newNode(t)
	got := n.publish(`{"ipv4":"203.0.113.1:40000","x":1}`)
	if want := `{"ipv4":"203.0.113.1:40000","lan":"192.168.1.10:51820","x":1}`; got != want {
		t.Fatalf("published %s, want %s", got, want)
	}
}

func TestSetSkipsPublicAddress(t *testing.T) {
	n := newNode(t)
	n.local = netip.MustParseAddr("198.51.100.7")
	if got := n.publish(public); got != public {
		t.Fatalf("published %s, want %s", got, public)
	}
}

func TestGetSamePublicIPAnswersLAN(t *testing.T) {
	n := newNode(t)
	n.publish(public)
	n.peerPublishes(peer)
	if got := n.get(); got != lanAns {
		t.Fatalf("got %s, want %s", got, lanAns)
	}
}

func TestGetOtherPublicIPPassesThrough(t *testing.T) {
	n := newNode(t)
	n.publish(`{"ipv4":"198.51.100.1:40000"}`)
	n.peerPublishes(peer)
	if got := n.get(); got != peer {
		t.Fatalf("got %s, want %s", got, peer)
	}
}

func TestGetBeforeOurFirstSetPassesThrough(t *testing.T) {
	n := newNode(t)
	n.peerPublishes(peer)
	if got := n.get(); got != peer {
		t.Fatalf("got %s, want %s", got, peer)
	}
}

func TestGetNoLANPassesThrough(t *testing.T) {
	n := newNode(t)
	n.publish(public)
	n.peerPublishes(`{"ipv4":"203.0.113.1:40001"}`)
	if got := n.get(); got != `{"ipv4":"203.0.113.1:40001"}` {
		t.Fatalf("got %s", got)
	}
}

// A LAN answer that brought no handshake falls back to the public record
// until retry has passed.
func TestGetFallsBackWithoutHandshake(t *testing.T) {
	n := newNode(t)
	n.publish(public)
	n.peerPublishes(peer)
	n.get()
	n.now = n.now.Add(time.Minute)
	if got := n.get(); got != peer {
		t.Fatalf("after a failed LAN try got %s, want public %s", got, peer)
	}
	n.now = n.now.Add(retry)
	if got := n.get(); got != lanAns {
		t.Fatalf("after retry got %s, want %s", got, lanAns)
	}
}

func TestGetKeepsLANAfterHandshake(t *testing.T) {
	n := newNode(t)
	n.publish(public)
	n.peerPublishes(peer)
	n.get()
	n.handshake = n.now.Add(time.Second)
	n.now = n.now.Add(time.Minute)
	if got := n.get(); got != lanAns {
		t.Fatalf("got %s, want %s", got, lanAns)
	}
}

func TestUnopenableRecordPassesThrough(t *testing.T) {
	n := newNode(t)
	n.publish(public)
	n.backend.data[endpoint.Key(n.bPub, n.aPub)] = "junk"
	rec, err := n.store.Get(context.Background(), pluginapi.PluginRequest{Device: "wgmesh", PeerPublicKey: n.bPub, Key: endpoint.Key(n.bPub, n.aPub)})
	if err != nil || rec != "junk" {
		t.Fatalf("got %q, %v", rec, err)
	}
}

// A handshake over the public path after a failed LAN try does not make
// the next lookup try LAN again before retry.
func TestGetPublicHandshakeKeepsFallback(t *testing.T) {
	n := newNode(t)
	n.publish(public)
	n.peerPublishes(peer)
	n.get()
	n.now = n.now.Add(time.Minute)
	n.get() // public
	n.handshake = n.now.Add(time.Second)
	n.now = n.now.Add(4 * time.Minute)
	if got := n.get(); got != peer {
		t.Fatalf("got %s, want public %s", got, peer)
	}
}

func TestGetClockSteppedBackRetries(t *testing.T) {
	n := newNode(t)
	n.publish(public)
	n.peerPublishes(peer)
	n.get()
	n.now = n.now.Add(time.Minute)
	n.get() // public
	n.now = n.now.Add(-time.Hour)
	if got := n.get(); got != lanAns {
		t.Fatalf("got %s, want %s", got, lanAns)
	}
}

func TestNewPublicIPForgetsFailedTries(t *testing.T) {
	n := newNode(t)
	n.publish(public)
	n.peerPublishes(peer)
	n.get()
	n.now = n.now.Add(time.Minute)
	n.get() // public
	n.publish(`{"ipv4":"198.51.100.1:40000"}`)
	n.publish(public)
	if got := n.get(); got != lanAns {
		t.Fatalf("got %s, want %s", got, lanAns)
	}
}

func TestGetIgnoresNonPrivateLAN(t *testing.T) {
	n := newNode(t)
	n.publish(public)
	for _, lan := range []string{"8.8.8.8:53", "host.example:51820", "junk"} {
		rec := `{"ipv4":"203.0.113.1:40001","lan":"` + lan + `"}`
		n.peerPublishes(rec)
		if got := n.get(); got != rec {
			t.Errorf("lan %s: got %s, want %s", lan, got, rec)
		}
	}
}

func TestSetUnknownPeerPassesThrough(t *testing.T) {
	n := newNode(t)
	other, _ := keypair(t)
	req := pluginapi.PluginRequest{Device: "wgmesh", PeerPublicKey: other, Key: "k", Value: "v"}
	if err := n.store.Set(context.Background(), req); err != nil || n.backend.data["k"] != "v" {
		t.Fatalf("stored %q, %v", n.backend.data["k"], err)
	}
}

func TestLocalIP(t *testing.T) {
	if ip := localIP(); ip.IsValid() && !ip.Is4() {
		t.Fatalf("localIP() = %s, want IPv4 or none", ip)
	}
}
