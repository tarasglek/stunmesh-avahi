// SPDX-License-Identifier: LGPL-3.0-or-later

package wgdev

import (
	"strings"
	"testing"
	"time"
)

type fakeBackend struct {
	dev  Device
	peer [32]byte
	set  time.Duration
	ops  []string // SetKeepalive and SetEndpoint calls, in order
}

func (f *fakeBackend) Read() (Device, error) { return f.dev, nil }
func (f *fakeBackend) SetKeepalive(peer [32]byte, d time.Duration) error {
	f.peer, f.set = peer, d
	f.ops = append(f.ops, "keepalive "+d.String())
	return nil
}
func (f *fakeBackend) SetEndpoint(peer [32]byte, ep string) error {
	f.ops = append(f.ops, "endpoint "+ep)
	return nil
}

// Kick turns the keepalive off before setting the endpoint and on after:
// only the off-to-on edge makes WireGuard send, and it must go to the new
// endpoint.
func TestKickOrder(t *testing.T) {
	const name = "wgdev-test1"
	f := &fakeBackend{}
	unregister, err := Register(name, f)
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	if err := Kick(name, key(2), "198.51.100.9:40000", 25*time.Second); err != nil {
		t.Fatal(err)
	}
	want := []string{"keepalive 0s", "endpoint 198.51.100.9:40000", "keepalive 25s"}
	if strings.Join(f.ops, "|") != strings.Join(want, "|") {
		t.Errorf("ops = %q, want %q", f.ops, want)
	}
}

// A registered device is served by its backend, never by netlink, and only
// until it is unregistered.
func TestRegister(t *testing.T) {
	const name = "wgdev-test0"
	f := &fakeBackend{dev: Device{ListenPort: 51820}}
	unregister, err := Register(name, f)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := Read(name); err != nil || d.ListenPort != 51820 {
		t.Errorf("Read = %+v, %v", d, err)
	}
	if err := SetKeepalive(name, key(2), 25*time.Second); err != nil || f.peer != key(2) || f.set != 25*time.Second {
		t.Errorf("SetKeepalive reached backend as %x %v, err %v", f.peer, f.set, err)
	}
	if _, err := Register(name, f); err == nil {
		t.Error("second Register of one name accepted")
	}

	unregister()
	unregister() // idempotent
	// Any error means the backend no longer answers: the kernel has no such
	// device, or netlink is refused to this process. Do not tighten this to
	// one error string; which one depends on the host.
	if _, err := Read(name); err == nil {
		t.Error("Read after unregister still answered")
	}
	again, err := Register(name, f)
	if err != nil {
		t.Fatalf("Register after unregister: %v", err)
	}
	again()
}
