// SPDX-License-Identifier: LGPL-3.0-or-later

package lan

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/tjjh89017/stunmesh-go/pluginapi"
	"github.com/tjjh89017/stunmesh-go/pluginapi/endpoint"

	_ "github.com/tarasglek/stunmesh-avahi/lease"
	"github.com/tarasglek/stunmesh-avahi/wgdev"
)

type backend struct{ dev *wgdev.Device }

func (b backend) Read() (wgdev.Device, error)                { return *b.dev, nil }
func (b backend) SetKeepalive([32]byte, time.Duration) error { return nil }
func (b backend) SetEndpoint([32]byte, string) error         { return nil }

type stores struct{ s pluginapi.Store }

func (s stores) Lookup(string) (pluginapi.Store, error) { return s.s, nil }

// lan over the real lease: lease dedups on lan's plaintext, and lease's
// live answer for a fresh handshake passes lan untouched.
func TestChainOverLease(t *testing.T) {
	aPub, aPriv := keypair(t)
	bPub, bPriv := keypair(t)
	dev := &wgdev.Device{PrivateKey: aPriv, PublicKey: aPub, ListenPort: 51820, Peers: []wgdev.Peer{{PublicKey: bPub}}}
	unregister, err := wgdev.Register("wgchain", backend{dev})
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	fake := &fakeStore{data: map[string]string{}}
	factory, _ := pluginapi.LookupFactory("lease")
	leased, err := factory(context.Background(), pluginapi.PluginConfig{"next": "dht"}, stores{fake})
	if err != nil {
		t.Fatal(err)
	}
	local := netip.MustParseAddr("192.168.1.10")
	s := newStore(leased, wgdev.Read, func() netip.Addr { return local }, time.Now)
	ctx := context.Background()

	set := func() {
		t.Helper()
		v, _ := endpoint.Seal([]byte(public), bPub, aPriv)
		if err := s.Set(ctx, pluginapi.PluginRequest{Device: "wgchain", LocalPublicKey: aPub, PeerPublicKey: bPub, Key: endpoint.Key(aPub, bPub), Value: v}); err != nil {
			t.Fatal(err)
		}
	}
	set()
	set()
	if fake.sets != 1 {
		t.Fatalf("same LAN IP: backend sets = %d, want 1", fake.sets)
	}
	local = netip.MustParseAddr("192.168.1.11")
	set()
	if fake.sets != 2 {
		t.Fatalf("new LAN IP: backend sets = %d, want 2", fake.sets)
	}

	fake.data[endpoint.Key(bPub, aPub)], _ = endpoint.Seal([]byte(peer), aPub, bPriv)
	dev.Peers[0].LastHandshake = time.Now().Add(-time.Minute)
	dev.Peers[0].Endpoint = "198.51.100.9:1234"
	rec, err := s.Get(ctx, pluginapi.PluginRequest{Device: "wgchain", LocalPublicKey: aPub, PeerPublicKey: bPub, Key: endpoint.Key(bPub, aPub)})
	if err != nil {
		t.Fatal(err)
	}
	if msg, _ := endpoint.Open(rec, bPub, aPriv); string(msg) != `{"ipv4":"198.51.100.9:1234"}` {
		t.Fatalf("fresh handshake: got %s, want lease's live endpoint", msg)
	}
}
